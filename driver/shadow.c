// SPDX-License-Identifier: GPL-2.0
/*
 * 影子页执行断点。
 *
 * 给断点所在代码页做一份副本，在副本里写 BRK。页表在三种视图间切换：
 *
 *   EXEC  副本，只可执行    平时状态。读取它会缺页 -> DATA
 *   DATA  原页，只读不可执行  取指会缺页 -> EXEC
 *   ORIG  原页，可读可执行   仅在有线程单步越过断点时短暂使用，这期间其他
 *                          线程会漏过断点，所以常见指令优先在内核里模拟
 *
 * 因此目标读自己的代码总是得到原始字节。
 *
 * 挂接点都是 kprobe：
 *   缺页入口                 切换视图
 *   arm64_force_sig_fault    截获 BRK 与单步陷阱，不让它们变成 SIGTRAP
 *
 * 副本不归 mm 管理(没有 rmap 和 rss 记账)，绝不能被内核的其他路径碰到。为此用
 * mmu_notifier：内核要改动映射(munmap/mprotect/回收/fork/退出...)之前先放回
 * 原页，之后由 shadow_sync() 重新安装。
 *
 * 不变式：sp->shadow 非空(已安装) 且持有 sh_lock 时，对应页表不会被释放，因为
 * 释放页表前必须先经过 notifier，而它要拿 sh_lock。
 *
 * 锁顺序：session.lock -> sh_mutex -> mmap_lock -> sh_lock -> 页表锁
 */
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

#include "ctfdbg.h"

#define SHADOW_BRK	0xd42d5a00u	/* brk #0x6ad0 */
#define IS_BRK(insn)	(((insn) & 0xffe0001f) == 0xd4200000)

enum view { VIEW_EXEC, VIEW_DATA, VIEW_ORIG };

struct shadow_mm {
	struct mmu_notifier mn;
	struct list_head node;		/* sh_mms */
	struct list_head pages;
	struct mm_struct *mm;
	int invalidating;		/* 进行中的 invalidate 区间数 */
	bool released;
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
	int steppers;
};

struct shadow_bp {
	struct list_head node;		/* shadow_page.bps */
	struct kref ref;
	struct session *s;
	struct shadow_page *sp;
	struct ctfdbg_bp info;
	u64 serial;			/* 全局唯一，供遍历时续接 */
	bool dead;
};

/* 正在单步的线程 */
struct stepper {
	struct list_head node;		/* sh_steppers */
	struct task_struct *task;
	struct shadow_page *sp;		/* 页对象已删除时为 NULL */
};

/* 从 kprobe 推迟到目标线程可睡眠上下文的工作 */
struct deferred {
	struct callback_head work;
	unsigned long pc;
	bool hit;			/* true: 命中断点；false: 仅单步 */
};

static DEFINE_MUTEX(sh_mutex);		/* 串行化增删和重装 */
static DEFINE_SPINLOCK(sh_lock);	/* 保护以下全部状态 */
static LIST_HEAD(sh_mms);
static LIST_HEAD(sh_steppers);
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

	ptep_get_and_clear(mm, va, ptep);
	dsb(ishst);
	__tlbi(vale1is, arg);
	__tlbi_user(vale1is, arg);
	dsb(ish);
	/* 不用 set_pte_at：它在旧内核里引用未导出的 mte_sync_tags */
	if (!(pte_val(pte) & PTE_UXN))
		__sync_icache_dcache(pte);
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
	case VIEW_ORIG:
		v = (v | PTE_USER) & ~PTE_UXN;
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

static struct stepper *find_stepper(struct task_struct *task)
{
	struct stepper *st;

	list_for_each_entry(st, &sh_steppers, node)
		if (st->task == task)
			return st;
	return NULL;
}

static void stepper_free(struct stepper *st)
{
	struct shadow_page *sp = st->sp;

	list_del(&st->node);
	if (sp && !--sp->steppers)
		set_view(sp, VIEW_EXEC);
	put_task_struct(st->task);
	kfree(st);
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
		if (sp->va < r->end && sp->va + PAGE_SIZE > r->start)
			disarm(sp);
	spin_unlock(&sh_lock);
	return 0;
}

static void mn_end(struct mmu_notifier *mn, const struct mmu_notifier_range *r)
{
	struct shadow_mm *sm = container_of(mn, struct shadow_mm, mn);

	spin_lock(&sh_lock);
	sm->invalidating--;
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

/* ---- 命中与单步，目标线程的可睡眠上下文 ---- */

static void shadow_bp_free(struct kref *ref)
{
	struct shadow_bp *b = container_of(ref, struct shadow_bp, ref);

	session_put(b->s);
	kfree(b);
}

/* 单步执行一条原始指令，期间页面切到 ORIG */
static void step_begin(unsigned long pc)
{
	struct stepper *st = kzalloc(sizeof(*st), GFP_KERNEL);
	struct shadow_page *sp;

	if (!st)
		return;		/* 直接返回用户态会再次陷入并重试 */
	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(current->mm), pc);
	if (!sp || !sp->shadow || find_stepper(current)) {
		spin_unlock(&sh_lock);
		kfree(st);
		return;
	}
	get_task_struct(current);
	st->task = current;
	st->sp = sp;
	list_add(&st->node, &sh_steppers);
	sp->steppers++;
	set_view(sp, VIEW_ORIG);
	sym_step_enable(current);
	spin_unlock(&sh_lock);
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
		*insn = le32_to_cpu(*(__le32 *)(page_address(sp->orig) +
						offset_in_page(pc)));
	spin_unlock(&sh_lock);
	return armed;
}

static void report_hits(unsigned long pc, struct pt_regs *regs)
{
	struct shadow_bp *b, *next;
	struct shadow_page *sp;
	u64 last = 0;

	for (;;) {
		next = NULL;
		spin_lock(&sh_lock);
		sp = find_page_in(find_mm(current->mm), pc);
		if (sp)
			list_for_each_entry(b, &sp->bps, node)
				if (b->info.addr == pc && b->serial > last &&
				    (!next || b->serial < next->serial))
					next = b;
		if (next)
			kref_get(&next->ref);
		spin_unlock(&sh_lock);
		if (!next)
			return;
		last = next->serial;
		bp_report(next->s, &next->info, pc, &next->dead, regs);
		kref_put(&next->ref, shadow_bp_free);
	}
}

static void deferred_fn(struct callback_head *work)
{
	struct deferred *d = container_of(work, struct deferred, work);
	struct pt_regs *regs = task_pt_regs(current);
	u32 insn;

	/* pc 变了说明中途进了信号处理函数，回来后会重新触发 */
	if (regs->pc == d->pc) {
		if (d->hit)
			report_hits(d->pc, regs);
		/* 停住期间 pc 可能被 ptrace 改过；影子页卸下了就直接继续 */
		if (regs->pc == d->pc && !fatal_signal_pending(current) &&
		    orig_insn(d->pc, &insn) && !insn_emulate(regs, insn))
			step_begin(d->pc);
	}
	kfree(d);
	bp_work_end();
}

/* 原子上下文。失败时什么都不做，目标返回后会再次陷入并重试 */
static void defer(unsigned long pc, bool hit)
{
	struct deferred *d = kzalloc(sizeof(*d), GFP_ATOMIC);

	if (!d)
		return;
	init_task_work(&d->work, deferred_fn);
	d->pc = pc;
	d->hit = hit;
	bp_work_begin();
	if (sym_task_work_add(current, &d->work)) {
		kfree(d);
		bp_work_end();
	}
}

/* ---- kprobe ---- */

/* 让被探测的函数不执行，直接返回 ret */
static int skip_function(struct pt_regs *regs, unsigned long ret)
{
	regs->regs[0] = ret;
	instruction_pointer_set(regs, regs->regs[30]);
	return 1;
}

/* 返回 true 表示缺页已处理完，内核不必再管 */
static bool handle_fault(struct mm_struct *mm, unsigned long addr,
			 unsigned int flags)
{
	struct pt_regs *uregs = task_pt_regs(current);
	struct shadow_page *sp;
	bool handled = false;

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
	if (sp->view == VIEW_ORIG)
		goto out;		/* 视图刚切换过，重试即可 */
	if (flags & FAULT_FLAG_INSTRUCTION) {
		set_view(sp, VIEW_EXEC);
	} else if (sp->view == VIEW_EXEC) {
		/*
		 * 代码读自己所在的页(字面量池、跳转表)时，EXEC 和 DATA 都无法
		 * 让这条指令执行完，只能单步。
		 */
		if ((flags & FAULT_FLAG_USER) && mm == current->mm &&
		    (uregs->pc & PAGE_MASK) == sp->va)
			defer(uregs->pc, false);
		else
			set_view(sp, VIEW_DATA);
	}
out:
	spin_unlock(&sh_lock);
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

/* 返回 true 表示这个 BRK 是我们放的 */
static bool handle_brk(unsigned long pc)
{
	struct shadow_page *sp;
	struct shadow_bp *b;
	bool armed, ours = false;
	u32 insn;

	spin_lock(&sh_lock);
	sp = find_page_in(find_mm(current->mm), pc);
	armed = sp && sp->shadow;
	if (armed) {
		struct stepper *st = find_stepper(current);

		insn = le32_to_cpu(*(__le32 *)(page_address(sp->orig) +
					       offset_in_page(pc)));
		/* 单步中的线程执行的是原页，遇到的是目标自己的 BRK */
		if (st && st->sp == sp)
			goto out;
	} else if (sym_copy_user_nofault(&insn, (void __user *)pc, 4)) {
		goto out;
	}

	/* 当前内容不是 BRK，说明陷入时执行的是副本，哪怕断点刚被移除 */
	ours = !IS_BRK(insn);
	if (sp) {
		list_for_each_entry(b, &sp->bps, node) {
			if (b->info.addr != pc)
				continue;
			if (armed)
				ours = true;
			if (ours)
				defer(pc, true);
			break;
		}
	}
out:
	spin_unlock(&sh_lock);
	return ours;
}

static bool handle_step(void)
{
	struct stepper *st;

	spin_lock(&sh_lock);
	st = find_stepper(current);
	if (st) {
		sym_step_disable(current);
		stepper_free(st);
	}
	spin_unlock(&sh_lock);
	return st;
}

/* arm64_force_sig_fault(signo, code, far, str) */
static int on_sig_fault(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *uregs = task_pt_regs(current);
	bool ours = false;

	if ((int)regs->regs[0] != SIGTRAP || !current->mm || !user_mode(uregs))
		return 0;
	if ((int)regs->regs[1] == TRAP_BRKPT)
		ours = handle_brk(uregs->pc);
	else if ((int)regs->regs[1] == TRAP_TRACE)
		ours = handle_step();
	return ours ? skip_function(regs, 0) : 0;
}

static struct kprobe kp_fault, kp_spec, kp_sig;

static int hooks_install(void)
{
	bool spec = sym_exists("__handle_speculative_fault");
	int ret;

	/* 注销过的 kprobe 带有残留状态，每次重新初始化 */
	memset(&kp_fault, 0, sizeof(kp_fault));
	memset(&kp_spec, 0, sizeof(kp_spec));
	memset(&kp_sig, 0, sizeof(kp_sig));
	/* 5.15 GKI 中 handle_mm_fault 是内联包装 */
	kp_fault.symbol_name = sym_exists("do_handle_mm_fault") ?
			       "do_handle_mm_fault" : "handle_mm_fault";
	kp_fault.pre_handler = on_mm_fault;
	kp_spec.symbol_name = "__handle_speculative_fault";
	kp_spec.pre_handler = on_spec_fault;
	kp_sig.symbol_name = "arm64_force_sig_fault";
	kp_sig.pre_handler = on_sig_fault;

	ret = register_kprobe(&kp_sig);
	if (ret)
		goto err;
	ret = register_kprobe(&kp_fault);
	if (ret)
		goto err_sig;
	if (spec) {
		ret = register_kprobe(&kp_spec);
		if (ret)
			goto err_fault;
	}
	return 0;

err_fault:
	unregister_kprobe(&kp_fault);
err_sig:
	unregister_kprobe(&kp_sig);
err:
	pr_err("shadow hooks failed: %d\n", ret);
	return ret;
}

/* 所有影子页都已卸下后调用 */
static void hooks_remove(void)
{
	struct stepper *st, *n;

	/* 还在单步的线程：清掉标志，已经上路的给时间陷入并被截获 */
	spin_lock(&sh_lock);
	list_for_each_entry(st, &sh_steppers, node)
		sym_step_disable(st->task);
	spin_unlock(&sh_lock);
	msleep(20);
	sym_sync_tasks();	/* 已陷入 BRK 但还没走到挂接点的线程 */

	spin_lock(&sh_lock);
	list_for_each_entry_safe(st, n, &sh_steppers, node)
		stepper_free(st);
	spin_unlock(&sh_lock);

	if (kp_spec.addr)
		unregister_kprobe(&kp_spec);
	unregister_kprobe(&kp_fault);
	unregister_kprobe(&kp_sig);
}

/* ---- 安装，持有 sh_mutex ---- */

static int arm(struct shadow_page *sp, bool faultin)
{
	struct mm_struct *mm = sp->sm->mm;
	struct vm_area_struct *vma;
	struct page *shadow;
	struct shadow_bp *b;
	spinlock_t *ptl;
	pte_t *ptep, pte;
	int ret;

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

	if (mmap_read_lock_killable(mm)) {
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

	spin_lock(&sh_lock);
	ret = -EAGAIN;
	/* 映射正在被内核修改时不能插手 */
	if (sp->sm->released || sp->sm->invalidating)
		goto out_sh;
	disarm(sp);		/* 断点有增减时换一份新副本 */
	ptep = pte_lock(mm, sp->va, &ptl);
	if (!ptep) {
		ret = -EOPNOTSUPP;	/* 大页或尚无页表 */
		goto out_sh;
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
		*(__le32 *)(page_address(shadow) + offset_in_page(b->info.addr)) =
			cpu_to_le32(SHADOW_BRK);
	sp->shadow = shadow;
	shadow = NULL;
	sp->view = sp->steppers ? VIEW_ORIG : VIEW_EXEC;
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
	spin_lock(&sh_lock);
	list_add(&sm->node, &sh_mms);
	spin_unlock(&sh_lock);
	return sm;
}

/* 页上已无断点时删除页对象，进程已无页对象时注销 notifier */
static void put_shadow_page(struct shadow_page *sp)
{
	struct shadow_mm *sm = sp->sm;
	struct stepper *st;
	bool last;

	spin_lock(&sh_lock);
	disarm(sp);
	list_for_each_entry(st, &sh_steppers, node)
		if (st->sp == sp)
			st->sp = NULL;
	list_del(&sp->node);
	last = list_empty(&sm->pages);
	if (last)
		list_del(&sm->node);
	spin_unlock(&sh_lock);
	kfree(sp);
	if (last) {
		sym_mn_unregister(&sm->mn, sm->mm);
		kfree(sm);
	}
}

static void remove_bp(struct shadow_bp *b)
{
	struct shadow_page *sp = b->sp;
	bool empty;

	spin_lock(&sh_lock);
	list_del(&b->node);
	empty = list_empty(&sp->bps);
	spin_unlock(&sh_lock);
	if (empty)
		put_shadow_page(sp);
	else if (arm(sp, false)) {
		/* 换不了新副本就先卸下，免得已删除的 BRK 继续生效 */
		spin_lock(&sh_lock);
		disarm(sp);
		spin_unlock(&sh_lock);
	}
	WRITE_ONCE(b->dead, true);
	wake_up_all(&b->s->stopq);
	kref_put(&b->ref, shadow_bp_free);
	sh_nr_bps--;
}

/* 调用者持有 session.lock，并保证 mm 结构有效(mmgrab) */
int shadow_add(struct session *s, struct ctfdbg_bp *a, struct mm_struct *mm)
{
	struct shadow_page *sp;
	struct shadow_mm *sm;
	struct shadow_bp *b;
	int ret, tries = 20;

	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	kref_init(&b->ref);
	b->info = *a;

	mutex_lock(&sh_mutex);
	if (!sh_hooked) {
		ret = hooks_install();
		if (ret)
			goto err_unlock;
		sh_hooked = true;
	}
	sm = get_shadow_mm(mm);
	if (IS_ERR(sm)) {
		ret = PTR_ERR(sm);
		goto err_unlock;
	}
	sp = find_page_in(sm, a->addr);
	if (!sp) {
		sp = kzalloc(sizeof(*sp), GFP_KERNEL);
		if (!sp) {
			ret = -ENOMEM;
			if (list_empty(&sm->pages)) {
				spin_lock(&sh_lock);
				list_del(&sm->node);
				spin_unlock(&sh_lock);
				sym_mn_unregister(&sm->mn, sm->mm);
				kfree(sm);
			}
			goto err_unlock;
		}
		INIT_LIST_HEAD(&sp->bps);
		sp->sm = sm;
		sp->va = a->addr & PAGE_MASK;
		spin_lock(&sh_lock);
		list_add(&sp->node, &sm->pages);
		spin_unlock(&sh_lock);
	}

	kref_get(&s->ref);
	b->s = s;
	b->sp = sp;
	spin_lock(&sh_lock);
	b->serial = ++sh_serial;
	list_add_tail(&b->node, &sp->bps);
	spin_unlock(&sh_lock);
	sh_nr_bps++;

	while ((ret = arm(sp, true)) == -EAGAIN && --tries)
		msleep(5);
	if (ret)
		remove_bp(b);
	mutex_unlock(&sh_mutex);
	return ret;

err_unlock:
	mutex_unlock(&sh_mutex);
	kfree(b);
	return ret;
}

/* 找出属于该会话的下一个断点。持有 sh_mutex 时链表不会变 */
static struct shadow_bp *next_bp(struct session *s, u32 id, u64 after)
{
	struct shadow_bp *b, *best = NULL;
	struct shadow_page *sp;
	struct shadow_mm *sm;

	list_for_each_entry(sm, &sh_mms, node)
		list_for_each_entry(sp, &sm->pages, node)
			list_for_each_entry(b, &sp->bps, node)
				if (b->s == s && (!id || b->info.id == id) &&
				    b->serial > after &&
				    (!best || b->serial < best->serial))
					best = b;
	return best;
}

int shadow_del(struct session *s, u32 id)
{
	struct shadow_bp *b;
	int ret = -ENOENT;

	mutex_lock(&sh_mutex);
	while ((b = next_bp(s, id, 0))) {
		remove_bp(b);
		ret = 0;
	}
	mutex_unlock(&sh_mutex);
	return ret;
}

/* 会话关闭且已无任何断点时卸下挂接点。较慢，所以不在每次删除断点时做 */
void shadow_release(void)
{
	mutex_lock(&sh_mutex);
	if (sh_hooked && !sh_nr_bps) {
		hooks_remove();
		sh_hooked = false;
	}
	mutex_unlock(&sh_mutex);
}

/* 重装被内核操作打断的影子页，清理单步途中死掉的线程 */
void shadow_sync(struct session *s)
{
	struct stepper *st, *n;
	struct shadow_bp *b;
	u64 last = 0;

	mutex_lock(&sh_mutex);
	spin_lock(&sh_lock);
	list_for_each_entry_safe(st, n, &sh_steppers, node)
		if (READ_ONCE(st->task->exit_state))
			stepper_free(st);
	spin_unlock(&sh_lock);

	while ((b = next_bp(s, 0, last))) {
		last = b->serial;
		if (!READ_ONCE(b->sp->shadow))
			arm(b->sp, false);	/* 页不在内存就等下次 */
	}
	mutex_unlock(&sh_mutex);
}
