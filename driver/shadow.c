// SPDX-License-Identifier: GPL-2.0
/*
 * 影子页执行断点，以及硬件断点/观察点的命中处理(寄存器部分见 hwbp.c)。
 *
 * 给断点所在代码页做一份副本，在副本里写 BRK。页表在两种视图间切换：
 *
 *   EXEC  副本，只可执行      读取它会缺页 -> DATA
 *   DATA  原页，只读不可执行  取指会缺页 -> EXEC
 *
 * 因此目标读自己的代码总是得到原始字节，而执行到的永远是副本：任何时刻都没有
 * "可执行的原页"，多线程并发也不会漏过断点。
 *
 * 越过断点时，原指令优先在内核里模拟，否则挪到槽位执行(XOL)：槽位内容为
 * [指令][BRK]，执行完再次陷入，由驱动把 pc 改回原处。槽位放在 vDSO 代码页尾部
 * 的空白里，且只写进它的影子副本，所以 maps 和 vDSO 的可读内容都不变。槽位只与
 * 指令内容有关，返回地址记在每个线程自己的 struct xol 里，多线程可共用。
 *
 * 观察点在访问发生之前触发。上报后把该指令放进槽位执行，期间只对这个线程停用
 * 观察点，其他线程照常触发。
 *
 * 挂接点：
 *   缺页入口(kprobe)     切换视图
 *   BRK                  register_user_break_hook；6.17 起该接口被移除，改用
 *                        kprobe 截获 arm64_force_sig_fault
 *   get_signal(kprobe)   投递信号前把槽位里的 pc 改回原处
 *   __get_user_pages     (kprobe) 让 /proc/pid/mem 等也读到原页
 *
 * 副本不归 mm 管理(没有 rmap 和 rss 记账)，绝不能被内核的其他路径碰到。为此用
 * mmu_notifier：内核要改动映射(munmap/mprotect/回收/fork/退出...)之前先放回
 * 原页，结束后再重新安装。
 *
 * 不变式：sp->shadow 非空(已安装) 且持有 sh_lock 时，对应页表不会被释放，因为
 * 释放页表前必须先经过 notifier，而它要拿 sh_lock。
 *
 * 锁顺序：session.lock -> sh_mutex -> mmap_lock -> sh_lock -> 页表锁
 */
#include <linux/version.h>
#include <linux/delay.h>
#include <linux/kprobes.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/traps.h>

#include "ctfdbg.h"

#define BRK_IMM		0x6ad0
#define SHADOW_BRK	(0xd4200000u | BRK_IMM << 5)
#define IS_BRK(insn)	(((insn) & 0xffe0001f) == 0xd4200000)

#define MAX_SLOTS	96
#define SLOT_SIZE	8
/* 留给临时用途(代码读同页数据)的槽位，不给断点预留 */
#define SPARE_SLOTS	8

enum view { VIEW_EXEC, VIEW_DATA };

struct slot {
	u32 insn;		/* 0 为空闲 */
	int pins;		/* 预留它的断点数 */
	int users;		/* 正在里面的线程数 */
};

struct shadow_mm {
	struct mmu_notifier mn;
	struct list_head node;		/* sh_mms */
	struct list_head pages;
	struct mm_struct *mm;
	int invalidating;		/* 进行中的 invalidate 区间数 */
	bool released;
	bool rearm;			/* 有页被 notifier 卸下，待重装 */

	struct list_head hwbps;		/* 硬件断点和观察点，shadow_bp.node */
	struct shadow_page *xol;	/* vDSO 代码页，也在 pages 里 */
	unsigned int slot_off;		/* 首个槽位的页内偏移 */
	int nslots;
	struct slot slots[MAX_SLOTS];
};

struct shadow_page {
	struct list_head node;		/* shadow_mm.pages */
	struct list_head bps;
	struct shadow_mm *sm;
	unsigned long va;
	struct page *orig;		/* 持有引用 */
	struct page *shadow;		/* 非空表示已安装 */
	pte_t orig_pte;
	enum view view;
	unsigned long rd_last;		/* 判断是不是在顺序扫描本页 */
	int rd_run;
};

struct shadow_bp {
	struct list_head node;		/* shadow_page.bps 或 shadow_mm.hwbps */
	struct kref ref;
	struct session *s;
	struct shadow_mm *sm;
	struct shadow_page *sp;		/* 硬件断点和观察点为 NULL */
	struct hwbp hw;		/* 仅硬件断点和观察点 */
	struct ctfdbg_bp info;
	u64 serial;			/* 全局唯一，供遍历时续接 */
	int slot;			/* 预留的槽位，-1 为无 */
	atomic_t skipped;
	atomic64_t hits, reported;
	bool dead;
};

/* 线程越过断点途中的状态 */
enum xol_state {
	XOL_IN_SLOT,		/* 正在槽位里 */
	XOL_REWOUND,		/* 被信号打断并退回原处，再次命中时不重复上报 */
	XOL_PASS_BRK,		/* 目标自己的 BRK，下次命中放行给内核 */
	XOL_IN_PLACE,		/* 正在原地执行，仅硬件执行断点会用到 */
};

struct xol {
	struct list_head node;		/* sh_xols */
	struct task_struct *task;
	struct shadow_mm *sm;		/* 仅 XOL_IN_SLOT 有效 */
	enum xol_state state;
	int slot;
	unsigned long pc, sp;		/* 原指令地址及当时的 sp */
	struct insn_plan plan;
	u64 saved;			/* scratch 的原值 */
	bool watched;			/* 这条指令的观察点命中已上报 */
	bool retried;			/* 槽位里的指令已因未定义指令异常重试过 */
	struct hwbp_supp supp;		/* 在槽位里且 watched，或正原地执行 */
};

/* 从 kprobe 推迟到目标线程可睡眠上下文的工作 */
struct deferred {
	struct callback_head work;
	struct list_head node;		/* sh_deferred */
	struct task_struct *task;	/* 即将运行它的线程自身，无需引用 */
	bool in_signal;			/* 排队后又进入了 get_signal() */
	unsigned long pc;
	bool hit;			/* 命中断点；与 nr_watch 都为 0 时只需越过该指令 */
	bool hw;			/* 由硬件执行断点触发 */
	unsigned long rd_va;		/* 非零：读这一页缺页，代为执行读它的指令 */
	u64 t0;				/* 供计时补偿 */
	int nr_watch;			/* 同一次访问命中的观察点 */
	struct {
		u64 serial;
		unsigned long addr;
	} watch[4];
};

static DEFINE_MUTEX(sh_mutex);		/* 串行化增删和重装 */
static DEFINE_SPINLOCK(sh_lock);	/* 保护以下全部状态 */
static LIST_HEAD(sh_mms);
static LIST_HEAD(sh_xols);
static LIST_HEAD(sh_deferred);
static u64 sh_serial;
static int sh_nr_bps;			/* 仅由 sh_mutex 保护 */
static bool sh_hooked;			/* 同上 */

/* ---- 页表操作，均持有 sh_lock ---- */

/* 返回已加锁的 PTE；没有 4K 级映射时返回 NULL */
static pte_t *pte_lock(struct mm_struct *mm, unsigned long va, spinlock_t **ptlp)
{
	pgd_t *pgdp = pgd_offset(mm, va);
	p4d_t *p4dp;
	pud_t *pudp;
	pmd_t *pmdp, pmd;

	if (pgd_none(READ_ONCE(*pgdp)))
		return NULL;
	p4dp = p4d_offset(pgdp, va);
	if (p4d_none(READ_ONCE(*p4dp)))
		return NULL;
	pudp = pud_offset(p4dp, va);
	if (!pud_present(READ_ONCE(*pudp)) || pud_leaf(READ_ONCE(*pudp)))
		return NULL;
	pmdp = pmd_offset(pudp, va);
	pmd = READ_ONCE(*pmdp);
	if (!pmd_present(pmd) || pmd_leaf(pmd))
		return NULL;

	*ptlp = pte_lockptr(mm, pmdp);
	spin_lock(*ptlp);
	if (pmd_val(READ_ONCE(*pmdp)) != pmd_val(pmd)) {
		spin_unlock(*ptlp);
		return NULL;
	}
	return pte_offset_kernel(pmdp, va);
}

/* 换物理页必须 break-before-make */
static void pte_replace(struct mm_struct *mm, unsigned long va, pte_t *ptep,
			pte_t pte)
{
	unsigned long arg = __TLBI_VADDR(va, ASID(mm));

#ifdef CONFIG_ARM64_CONTPTE
	ptep_get_and_clear(mm, va, ptep);	/* 顺带拆开连续映射 */
#else
	/* 6.1 GKI 的 ptep_get_and_clear 引用了未导出符号 */
	xchg_relaxed(&pte_val(*ptep), 0);
#endif
	dsb(ishst);
	__tlbi(vale1is, arg);
	__tlbi_user(vale1is, arg);
	dsb(ish);
	/* 不用 set_pte_at：它在旧内核里引用未导出的 mte_sync_tags */
	if (!(pte_val(pte) & PTE_UXN))
		sym_sync_icache(pte);
	set_pte(ptep, pte);
	dsb(ishst);
	isb();
}

static pte_t view_pte(struct shadow_page *sp, enum view view)
{
	/* 除页帧号外的全部属性位 */
	pteval_t v = pte_val(sp->orig_pte) ^
		     pte_val(pfn_pte(pte_pfn(sp->orig_pte), __pgprot(0)));

	/* 安装期间不允许经此映射写入，写访问会先触发卸下 */
	v = (v & ~(PTE_WRITE | PTE_CONT)) | PTE_RDONLY;
	switch (view) {
	case VIEW_EXEC:
		v &= ~(PTE_USER | PTE_UXN);
		return pfn_pte(page_to_pfn(sp->shadow), __pgprot(v));
	case VIEW_DATA:
		v |= PTE_USER | PTE_UXN;
		break;
	}
	return pfn_pte(page_to_pfn(sp->orig), __pgprot(v));
}

static struct page *view_page(struct shadow_page *sp)
{
	return sp->view == VIEW_EXEC ? sp->shadow : sp->orig;
}

static void set_view(struct shadow_page *sp, enum view view)
{
	struct mm_struct *mm = sp->sm->mm;
	spinlock_t *ptl;
	pte_t *ptep;

	if (!sp->shadow || sp->view == view)
		return;
	ptep = pte_lock(mm, sp->va, &ptl);
	if (WARN_ON_ONCE(!ptep))
		return;
	pte_replace(mm, sp->va, ptep, view_pte(sp, view));
	sp->view = view;
	spin_unlock(ptl);
}

/* 放回原页并释放副本 */
static void disarm(struct shadow_page *sp)
{
	struct mm_struct *mm = sp->sm->mm;
	spinlock_t *ptl;
	pte_t *ptep;

	if (!sp->shadow)
		return;
	ptep = pte_lock(mm, sp->va, &ptl);
	if (ptep) {
		pte_t cur = READ_ONCE(*ptep);

		if (!WARN_ON_ONCE(!pte_present(cur) ||
				  pte_pfn(cur) != page_to_pfn(view_page(sp))))
			pte_replace(mm, sp->va, ptep, sp->orig_pte);
		spin_unlock(ptl);
	}
	put_page(sp->shadow);
	put_page(sp->orig);
	sp->shadow = NULL;
	sp->orig = NULL;
}

static struct shadow_mm *find_mm(struct mm_struct *mm)
{
	struct shadow_mm *sm;

	list_for_each_entry(sm, &sh_mms, node)
		if (sm->mm == mm)
			return sm;
	return NULL;
}

static struct shadow_page *find_page_in(struct shadow_mm *sm, unsigned long va)
{
	struct shadow_page *sp;

	if (sm)
		list_for_each_entry(sp, &sm->pages, node)
			if (sp->va == (va & PAGE_MASK))
				return sp;
	return NULL;
}

static u32 page_insn(struct page *page, unsigned long pc)
{
	return le32_to_cpu(*(__le32 *)(page_address(page) + offset_in_page(pc)));
}

/* ---- XOL 槽位，均持有 sh_lock ---- */

static unsigned long slot_va(struct shadow_mm *sm, int i)
{
	return sm->xol->va + sm->slot_off + i * SLOT_SIZE;
}

static void slot_write(struct shadow_mm *sm, struct page *page, int i)
{
	__le32 *p = page_address(page) + sm->slot_off + i * SLOT_SIZE;

	p[0] = cpu_to_le32(sm->slots[i].insn);
	p[1] = cpu_to_le32(SHADOW_BRK);
}

/* 找到或新建内容为 insn 的槽位，没有空位返回 -1 */
static int slot_get(struct shadow_mm *sm, u32 insn, bool pin)
{
	int i, empty = -1, pinned = 0;
	void *p;

	for (i = 0; i < sm->nslots; i++) {
		struct slot *sl = &sm->slots[i];

		if (sl->insn == insn)
			break;
		if (sl->pins)
			pinned++;
		else if (!sl->users && empty < 0)
			empty = i;
	}
	if (i == sm->nslots) {
		if (empty < 0 || (pin && pinned >= sm->nslots - SPARE_SLOTS))
			return -1;
		i = empty;
		sm->slots[i].insn = insn;
		if (sm->xol->shadow) {
			slot_write(sm, sm->xol->shadow, i);
			p = page_address(sm->xol->shadow) + sm->slot_off +
			    i * SLOT_SIZE;
			/* 槽位可能跨缓存行，逐条指令清理 */
			asm volatile("dc cvau, %0\n dc cvau, %1\n dsb ish\n"
				     "ic ialluis\n dsb ish\n isb"
				     : : "r" (p), "r" (p + 4) : "memory");
		}
	}
	if (pin)
		sm->slots[i].pins++;
	return i;
}

static void xol_free(struct xol *x)
{
	hwbp_suppress(&x->supp, x->task, false, 0);
	if (x->state == XOL_IN_SLOT && x->sm)
		x->sm->slots[x->slot].users--;
	list_del(&x->node);
	put_task_struct(x->task);
	kfree(x);
}

/* 当前线程停在 pc 处的槽位里(指令前或指令后)时返回其记录 */
static struct xol *xol_at(unsigned long pc)
{
	struct xol *x;

	list_for_each_entry(x, &sh_xols, node)
		if (x->task == current && x->state == XOL_IN_SLOT && x->sm &&
		    (pc & ~7UL) == slot_va(x->sm, x->slot))
			return x;
	return NULL;
}

/* 槽位里的指令已执行完，回到原来的控制流 */
static void xol_finish(struct xol *x, struct pt_regs *regs)
{
	struct insn_plan *p = &x->plan;
	u64 next = x->pc + 4;

	if (p->auth)
		next = regs->regs[p->scratch];
	if (p->scratch >= 0)
		regs->regs[p->scratch] = x->saved;
	if (p->link)
		regs->regs[30] = x->pc + 4;
	regs->pc = next;
	xol_free(x);
}

/* 槽位里的指令还没执行(或触发了观察点)，退回原处 */
static void xol_rewind(struct xol *x, struct pt_regs *regs)
{
	hwbp_suppress(&x->supp, x->task, false, 0);
	if (x->plan.scratch >= 0)
		regs->regs[x->plan.scratch] = x->saved;
	regs->pc = x->pc;
	x->sm->slots[x->slot].users--;
	x->state = XOL_REWOUND;
}

/* 取出当前线程在 pc 处、状态为 state 的提示记录并删除它 */
static bool take_hint(unsigned long pc, enum xol_state state,
		      struct pt_regs *regs, bool *watched)
{
	struct xol *x, *n;
	bool found = false;

	list_for_each_entry_safe(x, n, &sh_xols, node) {
		if (x->task != current || x->state != state || x->pc != pc)
			continue;
		/* 现在处于信号处理函数中，记录属于外层被打断的代码 */
		if (x->sp > regs->sp)
			continue;
		if (x->sp == regs->sp) {
			found = true;		/* 否则是 longjmp 留下的 */
			*watched |= x->watched;
		}
		xol_free(x);
	}
	return found;
}

static struct xol *xol_new(enum xol_state state, struct pt_regs *regs, gfp_t gfp)
{
	struct xol *x = kzalloc(sizeof(*x), gfp);

	if (!x)
		return NULL;
	get_task_struct(current);
	x->task = current;
	x->state = state;
	x->pc = regs->pc;
	x->sp = regs->sp;
	return x;
}

/* 给当前线程在当前 pc 处留下提示。内存不足时最多导致一次重复上报 */
static void add_hint(struct pt_regs *regs, enum xol_state state, bool watched)
{
	struct xol *x = xol_new(state, regs, GFP_KERNEL);

	if (!x)
		return;
	x->watched = watched;
	spin_lock(&sh_lock);
	list_add(&x->node, &sh_xols);
	spin_unlock(&sh_lock);
}

/* mem.c 读内存用：该页装有影子页时返回原页(带引用) */
struct page *shadow_orig_page(struct mm_struct *mm, unsigned long va)
{
	struct shadow_page *sp;
	struct page *page = NULL;

	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(mm), va);
	if (sp && sp->shadow) {
		page = sp->orig;
		get_page(page);
	}
	spin_unlock(&sh_lock);
	return page;
}

/* ---- mmu_notifier ---- */

static int mn_start(struct mmu_notifier *mn, const struct mmu_notifier_range *r)
{
	struct shadow_mm *sm = container_of(mn, struct shadow_mm, mn);
	struct shadow_page *sp;

	spin_lock(&sh_lock);
	sm->invalidating++;
	list_for_each_entry(sp, &sm->pages, node)
		if (sp->va < r->end && sp->va + PAGE_SIZE > r->start) {
			disarm(sp);
			sm->rearm = true;
		}
	spin_unlock(&sh_lock);
	return 0;
}

static void defer_rearm(void);

static void mn_end(struct mmu_notifier *mn, const struct mmu_notifier_range *r)
{
	struct shadow_mm *sm = container_of(mn, struct shadow_mm, mn);

	spin_lock(&sh_lock);
	/*
	 * 目标自己 fork/mprotect 造成的：让该线程在返回用户态之前重装，改写完
	 * 代码立刻执行也不会漏。别的来源(如内存回收)等 shadow_sync()。
	 */
	if (!--sm->invalidating && sm->rearm && !sm->released &&
	    current->mm == sm->mm) {
		sm->rearm = false;
		defer_rearm();
	}
	spin_unlock(&sh_lock);
}

static void mn_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct shadow_mm *sm = container_of(mn, struct shadow_mm, mn);
	struct shadow_page *sp;

	spin_lock(&sh_lock);
	sm->released = true;
	list_for_each_entry(sp, &sm->pages, node)
		disarm(sp);
	spin_unlock(&sh_lock);
}

static const struct mmu_notifier_ops sh_mn_ops = {
	.invalidate_range_start = mn_start,
	.invalidate_range_end = mn_end,
	.release = mn_release,
};

/* ---- 命中与越过断点，目标线程的可睡眠上下文 ---- */

static void shadow_bp_free(struct kref *ref)
{
	struct shadow_bp *b = container_of(ref, struct shadow_bp, ref);

	session_put(b->s);
	kfree(b);
}

static int arm(struct shadow_page *sp, bool faultin);

/* 结束当前线程的原地执行。持有 sh_lock */
static void place_end(void)
{
	struct xol *x, *n;

	list_for_each_entry_safe(x, n, &sh_xols, node)
		if (x->task == current && x->state == XOL_IN_PLACE)
			xol_free(x);
}

void shadow_place_done(void)
{
	u64 t0 = timing_enter();

	spin_lock(&sh_lock);
	place_end();
	spin_unlock(&sh_lock);
	timing_leave(t0);
}

/* 不能挪走的指令：越过它期间把硬件断点移到下一条。内存不足时会再次命中 */
static void place_begin(struct pt_regs *regs, u32 insn)
{
	struct xol *x = xol_new(XOL_IN_PLACE, regs, GFP_KERNEL);

	if (!x)
		return;
	spin_lock(&sh_lock);
	place_end();
	list_add(&x->node, &sh_xols);
	hwbp_place(&x->supp, regs, (insn & 0xffe0001f) == 0xd4000001);
	spin_unlock(&sh_lock);
}

/* 让线程去槽位里执行 pc 处的指令。失败时直接返回用户态会再次陷入并重试 */
static bool xol_enter(struct pt_regs *regs, struct insn_plan *plan, bool watched,
		      unsigned long watch_addr)
{
	struct xol *x = xol_new(XOL_IN_SLOT, regs, GFP_KERNEL);
	struct shadow_mm *sm;
	bool rearm;

	if (!x)
		return false;
	x->plan = *plan;
	x->watched = watched;

	spin_lock(&sh_lock);
	sm = find_mm(current->mm);
	rearm = sm && !sm->xol->shadow;
	if (sm && sm->xol->shadow) {
		x->slot = slot_get(sm, plan->insn, false);
		if (x->slot >= 0) {
			sm->slots[x->slot].users++;
			x->sm = sm;
			list_add(&x->node, &sh_xols);
			if (plan->scratch >= 0) {
				x->saved = regs->regs[plan->scratch];
				if (plan->is_literal)
					regs->regs[plan->scratch] =
						regs->pc + plan->literal;
			}
			regs->pc = slot_va(sm, x->slot);
			regs->pstate &= ~PSR_BTYPE_MASK;
			if (watched)
				hwbp_suppress(&x->supp, current, true,
					       watch_addr);
			x = NULL;
		}
	}
	spin_unlock(&sh_lock);
	if (!x)
		return true;
	put_task_struct(x->task);
	kfree(x);

	/* 槽位页被内核操作临时卸下了，重装后再来 */
	if (rearm && !sym_mutex_lock_killable(&sh_mutex)) {
		spin_lock(&sh_lock);
		sm = find_mm(current->mm);
		spin_unlock(&sh_lock);
		if (sm && !READ_ONCE(sm->xol->shadow))
			arm(sm->xol, true);
		mutex_unlock(&sh_mutex);
	}
	return false;
}

/* 取 pc 处的原始指令；影子页已卸下时返回 false */
static bool orig_insn(unsigned long pc, u32 *insn)
{
	struct shadow_page *sp;
	bool armed;

	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(current->mm), pc);
	armed = sp && sp->shadow;
	if (armed)
		*insn = page_insn(sp->orig, pc);
	spin_unlock(&sh_lock);
	return armed;
}

/* 取 pc 处编号大于 last 的断点中最小的 */
static struct shadow_bp *pick_hit(struct shadow_bp *b, struct shadow_bp *best,
				  unsigned long pc, u64 last)
{
	if (b->info.type != CTFDBG_BP_X || b->info.addr != pc ||
	    b->serial <= last || (best && best->serial <= b->serial))
		return best;
	return b;
}

/* 同一地址上的影子页断点和硬件断点一起上报 */
static void report_hits(unsigned long pc, struct pt_regs *regs)
{
	struct shadow_mm *sm;
	struct shadow_bp *b, *next;
	struct shadow_page *sp;
	u64 last = 0;

	for (;;) {
		next = NULL;
		spin_lock(&sh_lock);
		sm = find_mm(current->mm);
		sp = find_page_in(sm, pc);
		if (sp)
			list_for_each_entry(b, &sp->bps, node)
				next = pick_hit(b, next, pc, last);
		if (sm)
			list_for_each_entry(b, &sm->hwbps, node)
				next = pick_hit(b, next, pc, last);
		if (next)
			kref_get(&next->ref);
		spin_unlock(&sh_lock);
		if (!next)
			return;
		last = next->serial;
		atomic64_inc(&next->hits);
		if (bp_filter(&next->info, &next->skipped, regs)) {
			atomic64_inc(&next->reported);
			bp_report(next->s, &next->info, pc, &next->dead, regs);
		}
		kref_put(&next->ref, shadow_bp_free);
	}
}

static void report_watches(struct deferred *d, struct pt_regs *regs)
{
	struct shadow_bp *b, *found;
	struct shadow_mm *sm;
	int i;

	for (i = 0; i < d->nr_watch; i++) {
		found = NULL;
		spin_lock(&sh_lock);
		sm = find_mm(current->mm);
		if (sm)
			list_for_each_entry(b, &sm->hwbps, node)
				if (b->serial == d->watch[i].serial)
					found = b;
		if (found)
			kref_get(&found->ref);
		spin_unlock(&sh_lock);
		if (!found)
			continue;
		atomic64_inc(&found->hits);
		if (bp_filter(&found->info, &found->skipped, regs)) {
			atomic64_inc(&found->reported);
			bp_report(found->s, &found->info, d->watch[i].addr,
				  &found->dead, regs);
		}
		kref_put(&found->ref, shadow_bp_free);
	}
}

/* 触发硬件断点或观察点的指令可能在任意代码页上 */
static bool fetch_insn(unsigned long pc, u32 *insn)
{
	__le32 v;

	if (orig_insn(pc, insn))
		return true;
	if (sym_copy_user_nofault(&v, (void __user *)pc, sizeof(v)) &&
	    mem_read_insn(current->mm, pc, &v))
		return false;
	*insn = le32_to_cpu(v);
	return true;
}

/* ---- 供 insn.c ---- */

/* 整段落在一张已装影子页的代码页里时，从原页读出 */
bool shadow_peek(u64 addr, void *buf, unsigned int size)
{
	struct shadow_page *sp;
	bool ok = false;

	addr = untagged_addr(addr);
	if (offset_in_page(addr) + size > PAGE_SIZE)
		return false;
	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(current->mm), addr);
	if (sp && sp->shadow) {
		memcpy(buf, page_address(sp->orig) + offset_in_page(addr), size);
		ok = true;
	}
	spin_unlock(&sh_lock);
	return ok;
}

bool shadow_watch_covers(u64 addr, unsigned int size, bool write)
{
	u32 type = write ? CTFDBG_BP_W : CTFDBG_BP_R;
	struct shadow_mm *sm;
	struct shadow_bp *b;
	bool ret = false;

	addr = untagged_addr(addr);
	spin_lock(&sh_lock);
	sm = find_mm(current->mm);
	if (sm)
		list_for_each_entry(b, &sm->hwbps, node)
			ret |= (b->info.type & type) &&
			       addr < b->info.addr + b->info.len &&
			       b->info.addr < addr + size;
	spin_unlock(&sh_lock);
	return ret;
}

static bool exec_bp_at(unsigned long pc)
{
	struct shadow_page *sp;
	struct shadow_mm *sm;
	struct shadow_bp *b;
	bool ret = false;

	spin_lock(&sh_lock);
	sm = find_mm(current->mm);
	sp = find_page_in(sm, pc);
	if (sp)
		list_for_each_entry(b, &sp->bps, node)
			ret |= b->info.addr == pc;
	if (sm)
		list_for_each_entry(b, &sm->hwbps, node)
			ret |= b->info.type == CTFDBG_BP_X && b->info.addr == pc;
	spin_unlock(&sh_lock);
	return ret;
}

/*
 * ---- 独占访问序列 ----
 *
 * 任何一次陷入内核再返回都会清掉 CPU 的独占标记，所以断点、观察点或影子页缺页
 * 落在 LDXR 和 STXR 之间时，随后的 STXR 必然失败：自旋锁会多转一圈，而断点就下在
 * 这对指令上时会永远转下去，目标也能据此发现自己陷入过内核。
 *
 * 这里在越过触发的那条指令之后，接着在内核里把后面的指令模拟到 STXR，并用一次
 * 比较交换完成它：内存里还是 LDXR 读到的值就写入并报告成功，否则照常报告失败。
 * 中途遇到模拟不了的指令、别的断点或观察点就停下，剩下的交给 CPU(那次 STXR 会失败，
 * 与不处理时一样)。
 */
struct excl {
	u64 addr, val;
	unsigned int size;
};

#define EXCL_BACK	16	/* 向前找 LDXR 的指令数 */
#define EXCL_FWD	32	/* 向后模拟到 STXR 的指令数 */

/* LDXR/LDAXR/STXR/STLXR，各宽度；不含成对的 */
static bool is_excl(u32 insn)
{
	return (insn & 0x3fa00000) == 0x08000000;
}

/* 以上加 LDXP/STXP 和 CLREX */
static bool is_excl_any(u32 insn)
{
	return (insn & 0x3f800000) == 0x08000000 ||
	       (insn & 0xfffff0ff) == 0xd503305f;
}

static u64 xreg_sp(struct pt_regs *regs, u32 n)
{
	return n == 31 ? regs->sp : regs->regs[n];
}

static bool excl_read(u64 addr, unsigned int size, u64 *val)
{
	*val = 0;
	return !(addr & (size - 1)) &&
	       (shadow_peek(addr, val, size) ||
		!copy_from_user(val, (void __user *)addr, size));
}

/*
 * 从 from 往前找本线程刚执行过的 LDXR，并确认它读到的值还在寄存器和内存里。
 * 中间的指令只要有任何一个寄存器字段与 LDXR 的目的寄存器相同，就当作它已被
 * 改写(宁可认不出来，也不能拿改过的值去比)。
 */
static bool excl_find(struct pt_regs *regs, unsigned long from, struct excl *m)
{
	u32 insn, rt, used = 0;
	int i;

	for (i = 0; i < EXCL_BACK; i++, from -= 4) {
		if (!fetch_insn(from, &insn))
			return false;
		if (is_excl(insn) && (insn & BIT(22)))
			break;
		used |= BIT(insn & 0x1f) | BIT((insn >> 5) & 0x1f) |
			BIT((insn >> 10) & 0x1f) | BIT((insn >> 16) & 0x1f);
		if ((insn & 0xfc000000) == 0x94000000)		/* BL */
			used |= BIT(30);
		/* 独占标记已经用掉，或者这里不是顺着执行下来的 */
		if (is_excl_any(insn) ||
		    (insn & 0xfffffc1f) == 0xd65f0000 ||	/* RET */
		    (insn & 0xfffffc1f) == 0xd61f0000 ||	/* BR */
		    (insn & 0xfc000000) == 0x14000000 ||	/* B */
		    (insn & 0xffe0001f) == 0xd4000001)		/* SVC */
			return false;
	}
	if (i == EXCL_BACK)
		return false;
	rt = insn & 0x1f;
	if (rt != 31 && (used & BIT(rt)))
		return false;
	m->size = 1 << (insn >> 30);
	m->addr = untagged_addr(xreg_sp(regs, (insn >> 5) & 0x1f));
	return excl_read(m->addr, m->size, &m->val) &&
	       (rt == 31 || regs->regs[rt] == m->val);
}

/* pc 是不是刚被 BL/BLR 调到的函数入口；是的话 x30 之前的代码就是紧挨着执行的 */
static bool just_called(struct pt_regs *regs, unsigned long pc)
{
	unsigned long lr = regs->regs[30];
	u32 insn;

	if (!fetch_insn(lr - 4, &insn))
		return false;
	if ((insn & 0xfc000000) == 0x94000000)
		return lr - 4 + ((s64)sign_extend32(insn, 25) << 2) == pc;
	return (insn & 0xfffffc1f) == 0xd63f0000 &&
	       regs->regs[(insn >> 5) & 0x1f] == pc;
}

/* 1: 已写入；0: 值变了；-1: 做不了 */
static int excl_cas(struct excl *m, u64 new)
{
	struct shadow_page *sp;
	struct page *page;
	void *p;
	bool ok;

	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(current->mm), m->addr);
	spin_unlock(&sh_lock);
	if (sp || get_user_pages_fast(m->addr, 1, FOLL_WRITE, &page) != 1)
		return -1;
	p = page_address(page) + offset_in_page(m->addr);
	switch (m->size) {
	case 1:
		ok = cmpxchg((u8 *)p, (u8)m->val, (u8)new) == (u8)m->val;
		break;
	case 2:
		ok = cmpxchg((u16 *)p, (u16)m->val, (u16)new) == (u16)m->val;
		break;
	case 4:
		ok = cmpxchg((u32 *)p, (u32)m->val, (u32)new) == (u32)m->val;
		break;
	default:
		ok = cmpxchg((u64 *)p, m->val, new) == m->val;
		break;
	}
	if (ok)
		set_page_dirty_lock(page);
	put_page(page);
	return ok;
}

/* 代为执行的访存碰到了观察点：照常上报(可能停住) */
static void watch_report(u64 addr, unsigned int size, bool write,
			 struct pt_regs *regs)
{
	u32 type = write ? CTFDBG_BP_W : CTFDBG_BP_R;
	struct shadow_bp *b, *next;
	struct shadow_mm *sm;
	u64 last = 0;

	for (;;) {
		next = NULL;
		spin_lock(&sh_lock);
		sm = find_mm(current->mm);
		if (sm)
			list_for_each_entry(b, &sm->hwbps, node)
				if ((b->info.type & type) && b->serial > last &&
				    addr < b->info.addr + b->info.len &&
				    b->info.addr < addr + size &&
				    (!next || b->serial < next->serial))
					next = b;
		if (next)
			kref_get(&next->ref);
		spin_unlock(&sh_lock);
		if (!next)
			return;
		last = next->serial;
		atomic64_inc(&next->hits);
		if (bp_filter(&next->info, &next->skipped, regs)) {
			atomic64_inc(&next->reported);
			bp_report(next->s, &next->info, addr, &next->dead, regs);
		}
		kref_put(&next->ref, shadow_bp_free);
	}
}

/*
 * insn 是触发断点/观察点/缺页的那条指令，位于 regs->pc。返回 true 表示已经越过
 * 它(可能还多走了几条)。watched: 它的观察点命中已上报。
 *
 * 找不到之前的 LDXR、或它读到的值已不在寄存器里时，无从判断 STXR 该不该成功。
 * 此时若停在 STXR 上，就让它失败一次(架构允许无故失败)，再把目标自己的重试
 * 模拟到下一次 STXR；否则序列里每一轮都陷入，STXR 永远成功不了。
 */
static bool excl_run(struct pt_regs *regs, u32 insn, bool watched)
{
	unsigned long pc0 = regs->pc;
	bool valid = false, stepped = false;
	struct excl m = { 0 };
	int i, r;

	if (!is_excl(insn) || !(insn & BIT(22))) {
		/* 在本函数里，或者在调用者那边(触发点是被调函数) */
		valid = excl_find(regs, pc0 - 4, &m) ||
			(just_called(regs, pc0) &&
			 excl_find(regs, regs->regs[30] - 8, &m));
		if (!valid && !is_excl(insn))
			return false;
	}

	for (i = 0; i < EXCL_FWD; i++) {
		unsigned long pc = regs->pc;
		bool seen = !i && watched;

		if (i && (exec_bp_at(pc) || !fetch_insn(pc, &insn)))
			break;
		if (is_excl(insn)) {
			u32 rt = insn & 0x1f, rs = (insn >> 16) & 0x1f;
			unsigned int size = 1 << (insn >> 30);
			bool ld = insn & BIT(22);
			u64 addr = untagged_addr(xreg_sp(regs, (insn >> 5) & 0x1f));

			if (addr & (size - 1))
				break;
			if (!seen) {
				watch_report(addr, size, !ld, regs);
				if (regs->pc != pc || fatal_signal_pending(current))
					break;
			}
			r = 0;
			if (ld) {
				m.addr = addr;
				m.size = size;
				if (!excl_read(addr, size, &m.val))
					break;
				if (rt != 31)
					regs->regs[rt] = m.val;
				valid = true;
			} else {
				if (valid && addr == m.addr && size == m.size) {
					r = excl_cas(&m, rt == 31 ? 0 : regs->regs[rt]);
					if (r < 0)
						break;
				}
				valid = false;
				if (rs != 31)
					regs->regs[rs] = !r;
			}
			regs->pc += 4;
			regs->pstate &= ~PSR_BTYPE_MASK;
			stepped = true;
			if (r)
				break;
			continue;
		}
		if (is_excl_any(insn) || !insn_emulate_ex(regs, insn, !seen))
			break;
		stepped = true;
	}
	return stepped;
}

/* watched: 该指令的观察点命中已上报，执行时不要再触发 */
static void step_over(struct pt_regs *regs, u32 insn, struct deferred *d,
		      bool watched)
{
	struct insn_plan plan;
	bool is_mem = (insn & 0x0a000000) == 0x08000000;

	/*
	 * 正处于 get_signal() 内部，pc 还要给信号帧或调试器看。留在原处，信号
	 * 处理完会再次命中，不再上报。
	 */
	if (d->in_signal && d->hw) {
		add_hint(regs, XOL_REWOUND, watched);
		return;
	}
	if (!d->in_signal && excl_run(regs, insn, watched))
		return;

	switch (insn_plan(insn, &plan)) {
	case INSN_BRK:
		if (d->hw)
			place_begin(regs, insn);
		/* 硬件断点触发时，同一处未必有影子页断点 */
		if (d->hw && !orig_insn(regs->pc, &insn))
			return;
		/* 回去再撞一次，那次交给内核，目标收到它应得的 SIGTRAP */
		add_hint(regs, XOL_PASS_BRK, false);
		return;
	case INSN_EMULATE:
		insn_emulate(regs, insn);
		return;
	case INSN_XOL:
		/* 模拟访存是内核代劳，不会触发观察点 */
		if (!(is_mem && watched) && insn_emulate_ex(regs, insn, is_mem))
			return;
		/*
		 * 正处于 get_signal() 内部时，随后可能建立信号帧，此时进槽位会让
		 * 目标看到槽位地址。留在原处，信号处理完会再次命中，不再上报。
		 */
		if (!d->in_signal && xol_enter(regs, &plan, watched, d->watch[0].addr))
			return;
		if (d->hit || d->nr_watch)
			add_hint(regs, XOL_REWOUND, watched);
		return;
	case INSN_REJECT:	/* arm() 不会在这种指令上放 BRK，它们也不访存 */
		if (d->hw)
			place_begin(regs, insn);
		return;
	}
}

static void deferred_fn(struct callback_head *work)
{
	struct deferred *d = container_of(work, struct deferred, work);
	struct pt_regs *regs = task_pt_regs(current);
	bool quiet = false, watched = false;
	u32 insn;

	spin_lock(&sh_lock);
	list_del(&d->node);
	/* pc 变了说明中途进了信号处理函数，回来后会重新触发 */
	if (regs->pc == d->pc && (d->hit || d->nr_watch))
		quiet = take_hint(d->pc, XOL_REWOUND, regs, &watched);
	spin_unlock(&sh_lock);

	if (regs->pc == d->pc) {
		if (d->hit && !quiet)
			report_hits(d->pc, regs);
		if (d->nr_watch) {
			if (!watched)
				report_watches(d, regs);
			watched = true;
		}
		/* 停住期间 pc 可能被 ptrace 改过；影子页卸下了就直接继续 */
		if (regs->pc == d->pc && !fatal_signal_pending(current) &&
		    (d->nr_watch || d->hw || d->rd_va ? fetch_insn(d->pc, &insn) :
				   orig_insn(d->pc, &insn)))
			step_over(regs, insn, d, watched);
		/* 没能代为执行(或挪进了槽位)：换成数据视图让它自己读 */
		if (d->rd_va && regs->pc == d->pc) {
			struct shadow_page *sp;

			spin_lock(&sh_lock);
			sp = find_page_in(find_mm(current->mm), d->rd_va);
			if (sp && sp->shadow && sp->view == VIEW_EXEC)
				set_view(sp, VIEW_DATA);
			spin_unlock(&sh_lock);
		}
	}
	timing_leave(d->t0);
	kfree(d);
	bp_work_end();
}

/* 重装一个进程的全部页，持有 sh_mutex。页不在内存或已不可执行就跳过 */
static void rearm_mm(struct shadow_mm *sm)
{
	struct shadow_page *sp;

	list_for_each_entry(sp, &sm->pages, node)
		if (!READ_ONCE(sp->shadow))
			arm(sp, false);
}

static void rearm_fn(struct callback_head *work)
{
	struct shadow_mm *sm;

	if (!sym_mutex_lock_killable(&sh_mutex)) {
		spin_lock(&sh_lock);
		sm = find_mm(current->mm);
		spin_unlock(&sh_lock);
		if (sm)
			rearm_mm(sm);
		mutex_unlock(&sh_mutex);
	}
	kfree(work);
	bp_work_end();
}

static void defer_rearm(void)
{
	struct callback_head *work = kzalloc(sizeof(*work), GFP_ATOMIC);

	if (!work)
		return;
	init_task_work(work, rearm_fn);
	bp_work_begin();
	if (sym_task_work_add(current, work)) {
		kfree(work);
		bp_work_end();
	}
}

/* 原子上下文，持有 sh_lock。失败时什么都不做，目标返回后会再次陷入并重试 */
static struct deferred *defer(unsigned long pc, bool hit)
{
	struct deferred *d = kzalloc(sizeof(*d), GFP_ATOMIC);

	if (!d)
		return NULL;
	init_task_work(&d->work, deferred_fn);
	d->pc = pc;
	d->hit = hit;
	d->task = current;
	d->t0 = timing_enter();
	list_add(&d->node, &sh_deferred);
	bp_work_begin();
	if (sym_task_work_add(current, &d->work)) {
		list_del(&d->node);
		kfree(d);
		bp_work_end();
		return NULL;
	}
	return d;
}

/* 以下由 hwbp.c 在调试异常上下文中调用 */

/* 同一地址有多个断点时会连续调用，只需处理一次 */
void shadow_exec_hit(struct pt_regs *regs)
{
	struct deferred *d;

	spin_lock(&sh_lock);
	list_for_each_entry(d, &sh_deferred, node)
		if (d->task == current && d->pc == regs->pc && d->hw)
			goto out;
	d = defer(regs->pc, true);
	if (d)
		d->hw = true;
out:
	spin_unlock(&sh_lock);
}

/* 同一次访问命中多个观察点时会连续调用 */
void shadow_watch_hit(struct hwbp *hw, unsigned long addr,
		      struct pt_regs *regs)
{
	struct shadow_bp *b = container_of(hw, struct shadow_bp, hw);
	struct deferred *d, *cur = NULL;
	struct xol *x;

	spin_lock(&sh_lock);
	/* 被下断的指令在槽位里触发：退回原处，让上报的 pc 和寄存器都是真实的 */
	x = xol_at(regs->pc);
	if (x)
		xol_rewind(x, regs);
	list_for_each_entry(d, &sh_deferred, node)
		if (d->task == current && d->pc == regs->pc && d->nr_watch)
			cur = d;
	if (!cur)
		cur = defer(regs->pc, false);
	if (cur && cur->nr_watch < ARRAY_SIZE(cur->watch)) {
		cur->watch[cur->nr_watch].serial = b->serial;
		cur->watch[cur->nr_watch].addr = untagged_addr(addr);
		cur->nr_watch++;
	}
	spin_unlock(&sh_lock);
}

/* ---- kprobe ---- */

/* 返回 true 表示缺页已处理完，内核不必再管 */
static bool handle_fault(struct mm_struct *mm, unsigned long addr,
			 unsigned int flags)
{
	struct pt_regs *uregs = task_pt_regs(current);
	struct shadow_page *sp;
	bool handled = false, deferred = false;
	u64 t0 = timing_enter();
	struct deferred *d;

	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(mm), untagged_addr(addr));
	if (!sp || !sp->shadow)
		goto out;
	if (flags & FAULT_FLAG_WRITE) {
		/* COW 或写自身代码：放回原页交给内核，之后由 sync 重装 */
		disarm(sp);
		goto out;
	}
	handled = true;
	if (flags & FAULT_FLAG_INSTRUCTION) {
		set_view(sp, VIEW_EXEC);
	} else if (sp->view == VIEW_EXEC) {
		/*
		 * 零星的读取(字面量池、跳转表、对个别指令的检查)由内核代为执行，
		 * 视图不动，这样读和执行交替进行时不会来回切换页表。顺序读下去的
		 * 是在整页扫描，换成数据视图让它直接读。在槽位里的指令已经是代劳
		 * 不了的。
		 */
		addr = untagged_addr(addr);
		sp->rd_run = addr > sp->rd_last ? sp->rd_run + 1 : 1;
		sp->rd_last = addr;
		d = NULL;
		if ((flags & FAULT_FLAG_USER) && mm == current->mm &&
		    sp->rd_run < 16 && !xol_at(uregs->pc))
			d = defer(uregs->pc, false);
		if (d)
			d->rd_va = sp->va;
		else
			set_view(sp, VIEW_DATA);
		deferred = d;
	}
out:
	spin_unlock(&sh_lock);
	if (handled && !deferred && mm == current->mm)
		timing_leave(t0);
	return handled;
}

/* [do_]handle_mm_fault(vma, address, flags, ...) */
static int on_mm_fault(struct kprobe *kp, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (void *)regs->regs[0];

	if (!handle_fault(vma->vm_mm, regs->regs[1], regs->regs[2]))
		return 0;
	return skip_function(regs, 0);
}

/* 5.10 GKI: __handle_speculative_fault(mm, address, flags, &vma, regs) */
static int on_spec_fault(struct kprobe *kp, struct pt_regs *regs)
{
	if (!handle_fault((void *)regs->regs[0], regs->regs[1], regs->regs[2]))
		return 0;
	*(struct vm_area_struct **)regs->regs[3] = NULL;
	return skip_function(regs, 0);
}

/* 返回 true 表示这个 BRK 是我们放的，且已处理 */
static bool handle_brk(struct pt_regs *regs)
{
	unsigned long pc = regs->pc;
	struct shadow_page *sp;
	struct shadow_bp *b;
	bool ours = false, unused = false, finished = false;
	u64 t0 = timing_enter();
	struct xol *x;
	u32 insn;

	spin_lock(&sh_lock);
	x = xol_at(pc);
	if (x && (pc & 4)) {
		xol_finish(x, regs);
		ours = finished = true;
		goto out;
	}
	if (take_hint(pc, XOL_PASS_BRK, regs, &unused))
		goto out;

	sp = find_page_in(find_mm(current->mm), pc);
	if (sp && sp->shadow) {
		insn = page_insn(sp->orig, pc);
		ours = page_insn(sp->shadow, pc) == SHADOW_BRK;
	} else if (sym_copy_user_nofault(&insn, (void __user *)pc, 4)) {
		goto out;
	}
	/* 当前内容不是 BRK，说明陷入时执行的是副本，哪怕断点刚被移除 */
	ours |= !IS_BRK(insn);
	if (!ours || !sp)
		goto out;
	list_for_each_entry(b, &sp->bps, node) {
		if (b->info.addr == pc) {
			defer(pc, true);
			break;
		}
	}
out:
	spin_unlock(&sh_lock);
	if (finished)
		timing_leave(t0);
	return ours;
}

/* 投递信号前，把停在槽位里的线程改回原处，免得目标在信号帧里看到槽位地址 */
static int on_get_signal(struct kprobe *kp, struct pt_regs *kregs)
{
	struct pt_regs *regs = task_pt_regs(current);
	struct deferred *d;
	struct xol *x, *n;

	if (!current->mm)
		return 0;
	spin_lock(&sh_lock);
	list_for_each_entry(d, &sh_deferred, node)
		if (d->task == current)
			d->in_signal = true;
	x = xol_at(regs->pc);
	if (x && (regs->pc & 4)) {
		xol_finish(x, regs);
	} else if (x) {
		xol_rewind(x, regs);
	}
	list_for_each_entry_safe(x, n, &sh_xols, node) {
		if (x->task != current || x->state != XOL_IN_PLACE)
			continue;
		if (x->supp.svc && hwbp_place_pending(&x->supp, regs)) {
			/* svc 还没执行，信号处理完会再次命中 */
			hwbp_suppress(&x->supp, current, false, 0);
			x->state = XOL_REWOUND;
		} else {
			xol_free(x);
		}
	}
	spin_unlock(&sh_lock);
	return 0;
}

/* arm64_force_sig_fault(signo, code, far, str)，仅用于 6.17 以上 */
static int on_sig_fault(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *uregs = task_pt_regs(current);

	if ((int)regs->regs[0] != SIGTRAP || (int)regs->regs[1] != TRAP_BRKPT ||
	    !current->mm || !user_mode(uregs) || !handle_brk(uregs))
		return 0;
	return skip_function(regs, 0);
}

/*
 * 槽位所在的副本被卸下(同进程的其他线程 fork、mprotect)后，还在槽位里的线程
 * 取到的是原页尾部的 0，即未定义指令。返回 true 表示已处理，不必发 SIGILL。
 */
static bool handle_undef(struct pt_regs *regs)
{
	bool ours = false;
	u64 t0 = timing_enter();
	struct xol *x;

	spin_lock(&sh_lock);
	x = xol_at(regs->pc);
	if (!x)
		goto out;
	ours = true;
	if (regs->pc & 4) {
		xol_finish(x, regs);	/* 指令已执行完，只是没取到 BRK */
	} else if (!x->sm->xol->shadow) {
		xol_rewind(x, regs);	/* 回原处，等副本重装后再来 */
	} else if (!x->retried) {
		x->retried = true;	/* 副本已装回，再执行一次 */
	} else {
		ours = false;		/* 目标的这条指令本来就未定义 */
	}
out:
	spin_unlock(&sh_lock);
	if (ours)
		timing_leave(t0);
	return ours;
}

/* do_el0_undef(regs, esr) */
static int on_el0_undef(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *uregs = (void *)regs->regs[0];

	if (!current->mm || !user_mode(uregs) || !handle_undef(uregs))
		return 0;
	return skip_function(regs, 0);
}

/* 5.10 和 6.1 没有 do_el0_undef，而 do_undefinstr 不允许 kprobe */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0) || \
    (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
     LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0))
static int on_undef(struct pt_regs *regs, u32 insn)
{
	return handle_undef(regs) ? 0 : 1;
}

static struct undef_hook sh_undef = {
	.instr_mask = ~0U,
	.instr_val = 0,
	.pstate_mask = PSR_MODE_MASK,
	.pstate_val = PSR_MODE_EL0t,
	.fn = on_undef,
};
#define SH_UNDEF (&sh_undef)
#else
#define SH_UNDEF NULL
#endif
static bool sh_undef_on;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
/* esr 的类型各分支不一(android14-5.15 有回移)，而 CFI 要求类型严格一致 */
static int __maybe_unused on_break_int(struct pt_regs *regs, unsigned int esr)
{
	return handle_brk(regs) ? DBG_HOOK_HANDLED : DBG_HOOK_ERROR;
}

static int __maybe_unused on_break_long(struct pt_regs *regs, unsigned long esr)
{
	return handle_brk(regs) ? DBG_HOOK_HANDLED : DBG_HOOK_ERROR;
}

static struct break_hook sh_hook = {
	.fn = __builtin_choose_expr(__builtin_types_compatible_p(
			typeof(((struct break_hook *)0)->fn),
			int (*)(struct pt_regs *, unsigned long)),
			on_break_long, on_break_int),
	.imm = BRK_IMM,
};
#else
static struct break_hook sh_hook;
#endif

/*
 * __get_user_pages(mm, start, nr_pages, ...)
 *
 * /proc/pid/mem、process_vm_readv、ptrace 直接按页表取物理页，不看读权限，会拿到
 * 副本。先切到 DATA 视图，让它们取到原页。
 */
static int on_gup(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long start = untagged_addr(regs->regs[1]) & PAGE_MASK;
	unsigned long nr = regs->regs[2];
	struct shadow_page *sp;
	struct shadow_mm *sm;

	spin_lock(&sh_lock);
	sm = find_mm((void *)regs->regs[0]);
	if (sm)
		list_for_each_entry(sp, &sm->pages, node)
			if (sp->va >= start && (sp->va - start) >> PAGE_SHIFT < nr)
				set_view(sp, VIEW_DATA);
	spin_unlock(&sh_lock);
	return 0;
}

/* 依次为：BRK、信号、GUP、缺页、推测缺页(仅 5.10 GKI)、未定义指令 */
static struct kprobe sh_kps[6];

static int hook_one(int i, const char *symbol, kprobe_pre_handler_t fn)
{
	int ret;

	/* 注销过的 kprobe 带有残留状态，每次重新初始化 */
	memset(&sh_kps[i], 0, sizeof(sh_kps[i]));
	sh_kps[i].symbol_name = symbol;
	sh_kps[i].pre_handler = fn;
	ret = sym_register_kprobe(&sh_kps[i]);
	if (ret) {
		sh_kps[i].addr = NULL;
		pr_err("shadow hooks failed on %s: %d\n", symbol, ret);
	}
	return ret;
}

static void unhook_all(void)
{
	int i;

	for (i = ARRAY_SIZE(sh_kps) - 1; i >= 0; i--) {
		if (sh_kps[i].addr)
			sym_unregister_kprobe(&sh_kps[i]);
		sh_kps[i].addr = NULL;
	}
	if (sym_has_break_hook())
		sym_break_hook(&sh_hook, false);
	if (sh_undef_on)
		sym_undef_hook(SH_UNDEF, false);
	sh_undef_on = false;
}

static int hooks_install(void)
{
	int ret = 0;

	if (sym_has_break_hook())
		sym_break_hook(&sh_hook, true);
	else
		ret = hook_one(0, "arm64_force_sig_fault", on_sig_fault);
	if (!ret)
		ret = hook_one(1, "get_signal", on_get_signal);
	if (!ret)
		ret = hook_one(2, "__get_user_pages", on_gup);
	/* 5.15 GKI 中 handle_mm_fault 是内联包装 */
	if (!ret)
		ret = hook_one(3, sym_exists("do_handle_mm_fault") ?
			       "do_handle_mm_fault" : "handle_mm_fault",
			       on_mm_fault);
	if (!ret && sym_exists("__handle_speculative_fault"))
		ret = hook_one(4, "__handle_speculative_fault", on_spec_fault);
	if (!ret && sym_exists("do_el0_undef"))
		ret = hook_one(5, "do_el0_undef", on_el0_undef);
	else if (!ret && SH_UNDEF)
		sh_undef_on = sym_undef_hook(SH_UNDEF, true);
	if (ret)
		unhook_all();
	return ret;
}

/* 所有影子页都已卸下后调用 */
static void hooks_remove(void)
{
	struct xol *x, *n;

	sym_sync_tasks();	/* 已陷入 BRK 但还没走到挂接点的线程 */
	unhook_all();
	spin_lock(&sh_lock);
	list_for_each_entry_safe(x, n, &sh_xols, node)
		xol_free(x);
	spin_unlock(&sh_lock);
}

/* ---- 安装，持有 sh_mutex ---- */

/* THP 映射的代码先拆成 4K 映射，做法与 uprobes 相同。持有 mmap 读锁 */
static bool split_huge(struct mm_struct *mm, unsigned long va)
{
	unsigned int flags = FOLL_SPLIT_PMD | FOLL_FORCE;
	struct page *page;
	long n;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
	n = get_user_pages_remote(mm, va, 1, flags, &page, NULL);
#else
	n = get_user_pages_remote(mm, va, 1, flags, &page, NULL, NULL);
#endif
	if (n != 1)
		return false;
	put_page(page);
	return true;
}

static int arm(struct shadow_page *sp, bool faultin)
{
	struct shadow_mm *sm = sp->sm;
	struct mm_struct *mm = sm->mm;
	struct vm_area_struct *vma;
	struct page *shadow;
	struct shadow_bp *b;
	spinlock_t *ptl;
	pte_t *ptep, pte;
	struct insn_plan plan;
	bool split = false;
	int i, ret;

	if (!mmget_not_zero(mm))
		return -ESRCH;
	if (faultin && sym_faultin(mm, sp->va)) {
		ret = -EFAULT;
		goto out_mm;
	}
	shadow = alloc_page(GFP_KERNEL);
	if (!shadow) {
		ret = -ENOMEM;
		goto out_mm;
	}

	if (sym_mmap_read_lock_killable(mm)) {
		ret = -EINTR;
		goto out_page;
	}
	ret = -EFAULT;
	vma = find_vma(mm, sp->va);
	if (!vma || vma->vm_start > sp->va || !(vma->vm_flags & VM_EXEC))
		goto out_unlock;
	ret = -EOPNOTSUPP;
	if (vma->vm_flags & (VM_IO | VM_PFNMAP | VM_MIXEDMAP | VM_HUGETLB | VM_MTE))
		goto out_unlock;

retry:
	spin_lock(&sh_lock);
	ret = -EAGAIN;
	/* 映射正在被内核修改时不能插手 */
	if (sp->sm->released || sp->sm->invalidating)
		goto out_sh;
	disarm(sp);		/* 断点有增减时换一份新副本 */
	ptep = pte_lock(mm, sp->va, &ptl);
	if (!ptep) {
		ret = -EOPNOTSUPP;	/* 大页或尚无页表 */
		if (split)
			goto out_sh;
		spin_unlock(&sh_lock);
		split = true;
		if (split_huge(mm, sp->va))
			goto retry;
		goto out_unlock;
	}
	pte = READ_ONCE(*ptep);
	if (!pte_present(pte) || pte_special(pte) ||
	    (pte_val(pte) & PTE_UXN) || !pfn_is_ram(pte_pfn(pte)))
		goto out_ptl;

	sp->orig = pfn_to_page(pte_pfn(pte));
	get_page(sp->orig);
	sp->orig_pte = __pte(pte_val(pte_mkyoung(pte)) & ~PTE_CONT);
	memcpy(page_address(shadow), page_address(sp->orig), PAGE_SIZE);
	list_for_each_entry(b, &sp->bps, node)
		if (insn_plan(page_insn(sp->orig, b->info.addr), &plan) != INSN_REJECT)
			*(__le32 *)(page_address(shadow) +
				    offset_in_page(b->info.addr)) =
				cpu_to_le32(SHADOW_BRK);
	if (sp == sm->xol)
		for (i = 0; i < sm->nslots; i++)
			if (sm->slots[i].insn)
				slot_write(sm, shadow, i);
	sp->shadow = shadow;
	shadow = NULL;
	sp->view = VIEW_EXEC;
	/* 副本是新分配的页，首次映射时会同步 I-cache */
	pte_replace(mm, sp->va, ptep, view_pte(sp, sp->view));
	ret = 0;
out_ptl:
	spin_unlock(ptl);
out_sh:
	spin_unlock(&sh_lock);
out_unlock:
	mmap_read_unlock(mm);
out_page:
	if (shadow)
		put_page(shadow);
out_mm:
	mmput(mm);
	return ret;
}

static struct shadow_page *new_page(struct shadow_mm *sm, unsigned long va)
{
	struct shadow_page *sp = kzalloc(sizeof(*sp), GFP_KERNEL);

	if (!sp)
		return NULL;
	INIT_LIST_HEAD(&sp->bps);
	sp->sm = sm;
	sp->va = va & PAGE_MASK;
	spin_lock(&sh_lock);
	list_add(&sp->node, &sm->pages);
	spin_unlock(&sh_lock);
	return sp;
}

static void free_page_obj(struct shadow_page *sp)
{
	spin_lock(&sh_lock);
	disarm(sp);
	list_del(&sp->node);
	spin_unlock(&sh_lock);
	kfree(sp);
}

/* 在 vDSO 最后一个代码页的尾部空白里划出槽位 */
static int xol_setup(struct shadow_mm *sm)
{
	unsigned long va = (unsigned long)sm->mm->context.vdso;
	struct vm_area_struct *vma;
	int ret, tries = 20;
	u8 *p, *end;

	if (!va)
		return -EOPNOTSUPP;
	if (!mmget_not_zero(sm->mm))
		return -ESRCH;
	mmap_read_lock(sm->mm);
	vma = find_vma(sm->mm, va);
	va = vma && vma->vm_start <= va && (vma->vm_flags & VM_EXEC) ?
	     vma->vm_end - PAGE_SIZE : 0;
	mmap_read_unlock(sm->mm);
	mmput(sm->mm);
	if (!va)
		return -EOPNOTSUPP;

	sm->xol = new_page(sm, va);
	if (!sm->xol)
		return -ENOMEM;
	while ((ret = arm(sm->xol, true)) == -EAGAIN && --tries)
		msleep(5);
	if (ret)
		return ret;

	spin_lock(&sh_lock);
	if (!sm->xol->shadow) {
		spin_unlock(&sh_lock);
		return -EAGAIN;
	}
	p = page_address(sm->xol->orig);
	for (end = p + PAGE_SIZE; end > p && !end[-1]; end--)
		;
	sm->slot_off = ALIGN(end - p, SLOT_SIZE);
	sm->nslots = min_t(int, (PAGE_SIZE - sm->slot_off) / SLOT_SIZE, MAX_SLOTS);
	spin_unlock(&sh_lock);
	return sm->nslots > SPARE_SLOTS ? 0 : -EOPNOTSUPP;
}

static void put_shadow_mm(struct shadow_mm *sm)
{
	struct xol *x, *n;
	int i, busy, tries = 200;

	/* 还有线程在槽位里，等它们走完那一条指令 */
	do {
		busy = 0;
		spin_lock(&sh_lock);
		list_for_each_entry_safe(x, n, &sh_xols, node)
			if (READ_ONCE(x->task->exit_state))
				xol_free(x);
		if (!sm->released)
			for (i = 0; i < sm->nslots; i++)
				busy += sm->slots[i].users;
		if (!busy || !--tries) {
			/* 必须与上面的检查在同一临界区，否则又会有线程进槽位 */
			list_for_each_entry(x, &sh_xols, node)
				if (x->sm == sm)
					x->sm = NULL;
			list_del(&sm->node);
			busy = 0;
		}
		spin_unlock(&sh_lock);
	} while (busy && (msleep(5), true));

	if (sm->xol)
		free_page_obj(sm->xol);
	sym_mn_unregister(&sm->mn, sm->mm);
	kfree(sm);
}

static struct shadow_mm *get_shadow_mm(struct mm_struct *mm)
{
	struct shadow_mm *sm;
	int ret;

	spin_lock(&sh_lock);
	sm = find_mm(mm);
	spin_unlock(&sh_lock);
	if (sm)
		return sm;

	sm = kzalloc(sizeof(*sm), GFP_KERNEL);
	if (!sm)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&sm->pages);
	INIT_LIST_HEAD(&sm->hwbps);
	sm->mm = mm;
	sm->mn.ops = &sh_mn_ops;
	if (!mmget_not_zero(mm)) {
		kfree(sm);
		return ERR_PTR(-ESRCH);
	}
	ret = sym_mn_register(&sm->mn, mm);	/* 持有 mm_count 直到注销 */
	mmput(mm);
	if (ret) {
		kfree(sm);
		return ERR_PTR(ret);
	}
	/* 先加入链表：槽位页一旦装上，缺页处理就要能找到它 */
	spin_lock(&sh_lock);
	list_add(&sm->node, &sh_mms);
	spin_unlock(&sh_lock);
	ret = xol_setup(sm);
	if (ret) {
		put_shadow_mm(sm);
		return ERR_PTR(ret);
	}
	return sm;
}

/* 没有断点的页和进程不再保留 */
static void put_if_unused(struct shadow_mm *sm, struct shadow_page *sp)
{
	if (sp && sp != sm->xol && list_empty(&sp->bps))
		free_page_obj(sp);
	if (list_is_singular(&sm->pages) && list_empty(&sm->xol->bps) &&
	    list_empty(&sm->hwbps))
		put_shadow_mm(sm);
}

static void remove_bp(struct shadow_bp *b)
{
	struct shadow_page *sp = b->sp;
	struct shadow_mm *sm = b->sm;

	if (!sp)
		hwbp_del(&b->hw);
	spin_lock(&sh_lock);
	list_del(&b->node);
	if (b->slot >= 0)
		sm->slots[b->slot].pins--;
	spin_unlock(&sh_lock);

	/* 槽位页即使没有断点也要留着；其他页换一份不含该 BRK 的副本 */
	if (sp && (sp == sm->xol || !list_empty(&sp->bps)) && arm(sp, false)) {
		/* 换不了就先卸下，免得已删除的 BRK 继续生效 */
		spin_lock(&sh_lock);
		disarm(sp);
		spin_unlock(&sh_lock);
	}
	put_if_unused(sm, sp);
	WRITE_ONCE(b->dead, true);
	wake_up_all(&b->s->stopq);
	kref_put(&b->ref, shadow_bp_free);
	sh_nr_bps--;
}

/* 断点已装上后，检查指令并预留槽位 */
static int reserve_slot(struct shadow_bp *b)
{
	struct shadow_page *sp = b->sp;
	struct insn_plan plan;
	int ret = 0;

	spin_lock(&sh_lock);
	if (!sp->shadow) {
		ret = -EAGAIN;
		goto out;
	}
	switch (insn_plan(page_insn(sp->orig, b->info.addr), &plan)) {
	case INSN_REJECT:
		ret = -EOPNOTSUPP;
		break;
	case INSN_XOL:
		b->slot = slot_get(sp->sm, plan.insn, true);
		if (b->slot < 0)
			ret = -ENOSPC;
		break;
	default:
		break;
	}
out:
	spin_unlock(&sh_lock);
	return ret;
}

/* 调用者持有 session.lock，并保证 mm 结构有效(mmgrab) */
int shadow_add(struct session *s, struct ctfdbg_bp *a, struct mm_struct *mm)
{
	struct shadow_page *sp = NULL;
	bool hw = !(a->flags & CTFDBG_BPF_SHADOW);
	struct shadow_mm *sm;
	struct shadow_bp *b;
	int ret, tries = 20;

	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	kref_init(&b->ref);
	b->info = *a;
	b->slot = -1;

	mutex_lock(&sh_mutex);
	if (!sh_hooked) {
		ret = hooks_install();
		if (ret)
			goto err;
		sh_hooked = true;
	}
	sm = get_shadow_mm(mm);
	if (IS_ERR(sm)) {
		ret = PTR_ERR(sm);
		goto err;
	}
	if (!hw) {
		sp = find_page_in(sm, a->addr);
		if (!sp)
			sp = new_page(sm, a->addr);
	}
	if (!hw && !sp) {
		put_if_unused(sm, NULL);
		ret = -ENOMEM;
		goto err;
	}

	kref_get(&s->ref);
	b->s = s;
	b->sm = sm;
	b->sp = sp;
	spin_lock(&sh_lock);
	b->serial = ++sh_serial;
	list_add_tail(&b->node, hw ? &sm->hwbps : &sp->bps);
	spin_unlock(&sh_lock);
	sh_nr_bps++;

	if (hw)
		ret = hwbp_add(&b->hw, mm, a);
	else do {
		ret = arm(sp, true);
		if (!ret)
			ret = reserve_slot(b);
	} while (ret == -EAGAIN && --tries && (msleep(5), true));
	if (ret)
		remove_bp(b);
	mutex_unlock(&sh_mutex);
	return ret;

err:
	mutex_unlock(&sh_mutex);
	kfree(b);
	return ret;
}

static bool bp_match(struct shadow_bp *b, struct session *s, u32 id)
{
	return b->s == s && (!id || b->info.id == id);
}

/* 找出属于该会话的一个断点或观察点。持有 sh_mutex 时链表不会变 */
static struct shadow_bp *find_bp(struct session *s, u32 id)
{
	struct shadow_page *sp;
	struct shadow_mm *sm;
	struct shadow_bp *b;

	list_for_each_entry(sm, &sh_mms, node) {
		list_for_each_entry(b, &sm->hwbps, node)
			if (bp_match(b, s, id))
				return b;
		list_for_each_entry(sp, &sm->pages, node)
			list_for_each_entry(b, &sp->bps, node)
				if (bp_match(b, s, id))
					return b;
	}
	return NULL;
}

int shadow_del(struct session *s, u32 id)
{
	struct shadow_bp *b;
	int ret = -ENOENT;

	mutex_lock(&sh_mutex);
	while ((b = find_bp(s, id))) {
		remove_bp(b);
		ret = 0;
	}
	mutex_unlock(&sh_mutex);
	return ret;
}

int shadow_stat(struct session *s, struct ctfdbg_bp_stat *st)
{
	struct shadow_bp *b;

	if (!st->id)
		return -EINVAL;
	mutex_lock(&sh_mutex);
	b = find_bp(s, st->id);
	if (b) {
		st->reserved = 0;
		st->hits = atomic64_read(&b->hits);
		st->reported = atomic64_read(&b->reported);
		st->unarmed = b->sp ? 0 : atomic_read(&b->hw.unarmed);
	}
	mutex_unlock(&sh_mutex);
	return b ? 0 : -ENOENT;
}

/* 会话关闭且已无任何断点时卸下挂接点。较慢，所以不在每次删除断点时做 */
void shadow_release(void)
{
	mutex_lock(&sh_mutex);
	if (sh_hooked && !sh_nr_bps) {
		hwbp_release();
		hooks_remove();
		sh_hooked = false;
	}
	mutex_unlock(&sh_mutex);
}

/* 重装被内核操作打断的影子页，清理越过断点途中死掉的线程 */
void shadow_sync(void)
{
	struct shadow_mm *sm;
	struct xol *x, *n;

	mutex_lock(&sh_mutex);
	spin_lock(&sh_lock);
	list_for_each_entry_safe(x, n, &sh_xols, node)
		if (READ_ONCE(x->task->exit_state))
			xol_free(x);
	spin_unlock(&sh_lock);

	list_for_each_entry(sm, &sh_mms, node)
		rearm_mm(sm);
	mutex_unlock(&sh_mutex);
}
