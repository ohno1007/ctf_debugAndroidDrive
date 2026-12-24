/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CTFDBG_H
#define CTFDBG_H

#include <linux/fs.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/poll.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/wait.h>
#include <asm/debug-monitors.h>

#include "ctfdbg_uapi.h"

#ifndef CONFIG_ARM64
#error "ctfdbg 只支持 arm64"
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#error "ctfdbg 需要 5.10 及以上内核 (GKI)"
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
struct break_hook { int unused; };	/* 该接口已被内核移除 */
#endif

#undef pr_fmt
#define pr_fmt(fmt) "ctfdbg: " fmt

#ifndef __nocfi
#define __nocfi
#endif

#define RING_SIZE 4096	/* 2 的幂 */
#define RING_BYTES PAGE_ALIGN(PAGE_SIZE + RING_SIZE * sizeof(struct ctfdbg_event))

struct session {
	struct kref ref;
	struct mutex lock;		/* 保护 next_id */
	u32 next_id;

	wait_queue_head_t readq;	/* 等事件的读者 */
	wait_queue_head_t stopq;	/* 停住的目标线程 */
	spinlock_t stop_lock;
	struct list_head stopped;	/* struct waiter，见 bp.c */

	spinlock_t ring_lock;
	struct ctfdbg_ring *ring;	/* 与用户态共享，其中只有 tail 会被读回 */
	u64 head;
	u64 seq, lost;
};

/* sym.c：GKI 未导出给模块的函数 */
int sym_init(void);
long sym_copy_nofault(void *dst, const void *src, size_t n);
int sym_task_work_add(struct task_struct *task, struct callback_head *work);
void sym_sync_tasks(void);
int sym_register_kprobe(struct kprobe *kp);
void sym_unregister_kprobe(struct kprobe *kp);
void sym_sync_icache(pte_t pte);
int sym_mutex_lock_killable(struct mutex *lock);
int sym_mmap_read_lock_killable(struct mm_struct *mm);
bool sym_exists(const char *name);
int sym_faultin(struct mm_struct *mm, unsigned long addr);
long sym_copy_user_nofault(void *dst, const void __user *src, size_t n);
bool sym_undef_hook(void *hook, bool on);
bool sym_has_break_hook(void);
void sym_break_hook(struct break_hook *hook, bool on);
int sym_mn_register(struct mmu_notifier *mn, struct mm_struct *mm);
void sym_mn_unregister(struct mmu_notifier *mn, struct mm_struct *mm);
struct perf_event **sym_hw_slots(bool wp);
int sym_num_hw(bool wp);
void sym_debug_monitors(bool on);

/* mem.c */
bool pfn_is_ram(unsigned long pfn);
struct task_struct *task_get_by_pid(pid_t pid);
int mem_maps(struct ctfdbg_maps *a);
int mem_mm(struct ctfdbg_mm *a);
int mem_vtop(struct ctfdbg_vtop *a);
int mem_read(struct ctfdbg_read *a);
int mem_read_insn(struct mm_struct *mm, unsigned long pc, __le32 *insn);
int mem_read_phys(struct ctfdbg_read *a);

/* bp.c */
int bp_add(struct session *s, struct ctfdbg_bp *a);
int bp_del(struct session *s, u32 id);
int bp_cont(struct session *s, pid_t tid);
void bp_drain(void);
void bp_work_begin(void);
void bp_work_end(void);
bool bp_filter(const struct ctfdbg_bp *bp, atomic_t *skipped,
	       struct pt_regs *regs);
void bp_report(struct session *s, const struct ctfdbg_bp *bp, u64 hit_addr,
	       const bool *dead, struct pt_regs *regs);

/* insn.c */
bool insn_emulate_ex(struct pt_regs *regs, u32 insn, bool guard);
static inline bool insn_emulate(struct pt_regs *regs, u32 insn)
{
	return insn_emulate_ex(regs, insn, false);
}
bool shadow_peek(u64 addr, void *buf, unsigned int size);
bool shadow_watch_covers(u64 addr, unsigned int size, bool write);

enum insn_kind {
	INSN_EMULATE,		/* insn_emulate() 一定能处理 */
	INSN_XOL,		/* 挪到槽位里执行，按 insn_plan 收尾 */
	INSN_BRK,		/* 目标自己的 BRK */
	INSN_REJECT,		/* 不支持 */
};

struct insn_plan {
	u32 insn;		/* 放进槽位的指令 */
	s8 scratch;		/* 执行后要还原的寄存器，-1 为无 */
	bool auth;		/* scratch 中是校验后的跳转目标 */
	bool link;		/* 跳转时写 x30 */
	bool is_literal;	/* 执行前把 pc + literal 放进 scratch */
	s64 literal;
};

enum insn_kind insn_plan(u32 insn, struct insn_plan *p);

/* timing.c */
u64 timing_enter(void);
void timing_leave(u64 t0);
int timing_set(struct session *s, struct ctfdbg_timing *a);
void timing_release(struct session *s);
void timing_sync(void);

/* hwbp.c */
struct hwbp {
	struct list_head node;		/* wp_list */
	struct mm_struct *mm;
	bool wp;			/* 观察点，否则为执行断点 */
	struct perf_event *ev;		/* 占位事件，每 CPU 一个；未安装为 NULL */
	atomic_t unarmed;		/* 寄存器被占满而没装上的次数 */
};

struct hwbp_supp {
	struct list_head node;		/* wp_supp */
	struct task_struct *task;
	bool on;
	unsigned long place;		/* 非 0：不停用，只把该地址的断点后移 */
	bool svc;			/* place 处是 svc */
	/* 一并停用的他人(目标自己)的观察点 */
	int cpu;
	struct perf_event *foreign[16];
	unsigned long addr;		/* 触发地址，没有则为 0 */
};

int hwbp_add(struct hwbp *w, struct mm_struct *mm,
		 const struct ctfdbg_bp *a);
void hwbp_del(struct hwbp *w);
void hwbp_release(void);
void hwbp_suppress(struct hwbp_supp *p, struct task_struct *task, bool on,
		    unsigned long addr);

#define HWBP_SVC_MARK	0x6ad0c7fdb95ca11eULL
void hwbp_place(struct hwbp_supp *p, struct pt_regs *regs, bool svc);
bool hwbp_place_pending(struct hwbp_supp *p, struct pt_regs *regs);

/* shadow.c */
int shadow_add(struct session *s, struct ctfdbg_bp *a, struct mm_struct *mm);
int shadow_del(struct session *s, u32 id);
void shadow_sync(void);
int shadow_stat(struct session *s, struct ctfdbg_bp_stat *st);
void shadow_release(void);
struct page *shadow_orig_page(struct mm_struct *mm, unsigned long va);

void shadow_watch_hit(struct hwbp *hw, unsigned long addr,
		      struct pt_regs *regs);

void shadow_exec_hit(struct pt_regs *regs);
void shadow_place_done(void);

/* 仅用于 kprobe pre_handler：让被探测的函数不执行，直接返回 ret */
static inline int skip_function(struct pt_regs *regs, unsigned long ret)
{
	regs->regs[0] = ret;
	instruction_pointer_set(regs, regs->regs[30]);
	return 1;
}

/* main.c */
void session_put(struct session *s);
bool session_push(struct session *s, struct ctfdbg_event *ev);

#endif
