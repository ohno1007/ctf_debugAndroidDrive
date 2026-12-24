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

#define RING_SIZE 512	/* 2 的幂 */

struct session {
	struct kref ref;
	struct mutex lock;		/* 保护 bps 和 next_id */
	struct list_head bps;
	u32 next_id;

	wait_queue_head_t readq;	/* 等事件的读者 */
	wait_queue_head_t stopq;	/* 停住的目标线程 */
	spinlock_t stop_lock;
	struct list_head stopped;	/* struct waiter，见 bp.c */

	spinlock_t ring_lock;
	struct ctfdbg_event *ring;
	u32 head, tail;
	u64 seq, lost;
};

/* sym.c：GKI 未导出给模块的函数 */
int sym_init(void);
long sym_copy_nofault(void *dst, const void *src, size_t n);
struct perf_event *sym_bp_register(struct perf_event_attr *attr,
				   perf_overflow_handler_t handler,
				   void *ctx, struct task_struct *task);
int sym_bp_modify(struct perf_event *pe, struct perf_event_attr *attr);
void sym_bp_unregister(struct perf_event *pe);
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
bool sym_has_break_hook(void);
void sym_break_hook(struct break_hook *hook, bool on);
int sym_mn_register(struct mmu_notifier *mn, struct mm_struct *mm);
void sym_mn_unregister(struct mmu_notifier *mn, struct mm_struct *mm);
struct perf_event **sym_wp_slots(void);
int sym_num_wrps(void);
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
int bp_sync(struct session *s);
int bp_cont(struct session *s, pid_t tid);
void bp_drain(void);
void bp_work_begin(void);
void bp_work_end(void);
void bp_report(struct session *s, const struct ctfdbg_bp *bp, u64 hit_addr,
	       const bool *dead, struct pt_regs *regs);

/* insn.c */
u64 next_pc(struct pt_regs *regs, u32 insn);
bool insn_emulate(struct pt_regs *regs, u32 insn);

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

/* watch.c */
struct watch_hw {
	struct list_head node;		/* wp_list */
	struct mm_struct *mm;
	struct perf_event *ev;		/* 占位事件，每 CPU 一个；未安装为 NULL */
};

struct watch_supp {
	struct list_head node;		/* wp_supp */
	struct task_struct *task;
	bool on;
	/* 一并停用的他人(目标自己)的观察点 */
	int cpu;
	struct perf_event *foreign[16];
};

int watch_hw_add(struct watch_hw *w, struct mm_struct *mm,
		 const struct ctfdbg_bp *a);
void watch_hw_del(struct watch_hw *w);
void watch_hw_release(void);
void watch_suppress(struct watch_supp *p, struct task_struct *task, bool on,
		    unsigned long addr);

/* shadow.c */
int shadow_add(struct session *s, struct ctfdbg_bp *a, struct mm_struct *mm);
int shadow_del(struct session *s, u32 id);
void shadow_sync(void);
void shadow_release(void);
struct page *shadow_orig_page(struct mm_struct *mm, unsigned long va);

void shadow_watch_hit(struct watch_hw *hw, unsigned long addr,
		      struct pt_regs *regs);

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
