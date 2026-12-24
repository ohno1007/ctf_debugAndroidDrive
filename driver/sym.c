// SPDX-License-Identifier: GPL-2.0
/*
 * GKI 会裁剪不在 KMI 白名单里的导出符号，直接引用会导致 insmod 报
 * "Unknown symbol"。这里用 kretprobe 找到 kallsyms_lookup_name，再查其余函数
 * (android13-5.10 的列表里没有 register_kprobe，但各版本都有 register_kretprobe)。
 * 调用处标 __nocfi：老内核(5.10/5.15)的 CFI 不认可这样得到的函数指针。
 */
#include <linux/hw_breakpoint.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/rcupdate.h>

#include "ctfdbg.h"

static unsigned long (*p_lookup)(const char *name);
static long (*p_copy)(void *dst, const void *src, size_t n);
static struct perf_event *(*p_register)(struct perf_event_attr *,
					perf_overflow_handler_t, void *,
					struct task_struct *);
static int (*p_modify)(struct perf_event *, struct perf_event_attr *);
static void (*p_unregister)(struct perf_event *);
static int (*p_twork)(struct task_struct *, struct callback_head *,
		      enum task_work_notify_mode);
static void (*p_sync_tasks)(void);
static int (*p_access_vm)(struct mm_struct *, unsigned long, void *, int,
			  unsigned int);
static long (*p_copy_user)(void *dst, const void __user *src, size_t n);
static void (*p_hook_on)(struct break_hook *);
static void (*p_hook_off)(struct break_hook *);
static int (*p_mn_reg)(struct mmu_notifier *, struct mm_struct *);
static void (*p_mn_unreg)(struct mmu_notifier *, struct mm_struct *);
static struct perf_event * __percpu *p_wp_slots;
static int (*p_bp_slots)(int type);
static void (*p_dbg_on)(enum dbg_active_el);
static void (*p_dbg_off)(enum dbg_active_el);
static int num_wrps;
static int (*p_kp_reg)(struct kprobe *);
static void (*p_kp_unreg)(struct kprobe *);
static void (*p_sync_icache)(pte_t);
static int (*p_mutex_killable)(struct mutex *);
static int (*p_down_read_killable)(struct rw_semaphore *);

static int __nocfi find(const char *name, void *pp)
{
	unsigned long addr = p_lookup(name);

	if (!addr) {
		pr_err("symbol %s not found\n", name);
		return -ENOENT;
	}
	*(unsigned long *)pp = addr;
	return 0;
}

static int rp_nop(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return 0;
}

int __nocfi sym_init(void)
{
	static struct kretprobe rp = {
		.kp.symbol_name = "kallsyms_lookup_name",
		.handler = rp_nop,
	};
	int ret = register_kretprobe(&rp);

	if (ret) {
		pr_err("cannot locate kallsyms_lookup_name: %d\n", ret);
		return ret;
	}
	p_lookup = (void *)rp.kp.addr;
	unregister_kretprobe(&rp);

	if (find("copy_from_kernel_nofault", &p_copy) ||
	    find("register_user_hw_breakpoint", &p_register) ||
	    find("modify_user_hw_breakpoint", &p_modify) ||
	    find("unregister_hw_breakpoint", &p_unregister) ||
	    find("task_work_add", &p_twork) ||
	    find("access_remote_vm", &p_access_vm) ||
	    find("copy_from_user_nofault", &p_copy_user) ||
	    find("mmu_notifier_register", &p_mn_reg) ||
	    find("mmu_notifier_unregister", &p_mn_unreg) ||
	    find("wp_on_reg", &p_wp_slots) ||
	    find("hw_breakpoint_slots", &p_bp_slots) ||
	    find("enable_debug_monitors", &p_dbg_on) ||
	    find("disable_debug_monitors", &p_dbg_off) ||
	    find("register_kprobe", &p_kp_reg) ||
	    find("unregister_kprobe", &p_kp_unreg) ||
	    find("__sync_icache_dcache", &p_sync_icache) ||
	    find("mutex_lock_killable", &p_mutex_killable) ||
	    find("down_read_killable", &p_down_read_killable))
		return -ENOENT;

	num_wrps = p_bp_slots(TYPE_DATA);

	/* 可选：没有 CONFIG_TASKS_RCU 时不存在 */
	p_sync_tasks = (void *)p_lookup("synchronize_rcu_tasks");

	/* 可选：6.17 起移除，见 shadow.c */
	p_hook_on = (void *)p_lookup("register_user_break_hook");
	p_hook_off = (void *)p_lookup("unregister_user_break_hook");
	return 0;
}

long __nocfi sym_copy_nofault(void *dst, const void *src, size_t n)
{
	return p_copy(dst, src, n);
}

struct perf_event *__nocfi sym_bp_register(struct perf_event_attr *attr,
					   perf_overflow_handler_t handler,
					   void *ctx, struct task_struct *task)
{
	return p_register(attr, handler, ctx, task);
}

int __nocfi sym_bp_modify(struct perf_event *pe, struct perf_event_attr *attr)
{
	return p_modify(pe, attr);
}

void __nocfi sym_bp_unregister(struct perf_event *pe)
{
	p_unregister(pe);
}

int __nocfi sym_task_work_add(struct task_struct *task,
			      struct callback_head *work)
{
	return p_twork(task, work, TWA_RESUME);
}

void __nocfi sym_sync_tasks(void)
{
	if (p_sync_tasks)
		p_sync_tasks();
	else
		synchronize_rcu();
}

bool __nocfi sym_exists(const char *name)
{
	return p_lookup(name) != 0;
}

/* 让内核把 addr 所在页调入并映射 */
int __nocfi sym_faultin(struct mm_struct *mm, unsigned long addr)
{
	u32 tmp;

	return p_access_vm(mm, addr, &tmp, sizeof(tmp), FOLL_FORCE) ==
	       sizeof(tmp) ? 0 : -EFAULT;
}

long __nocfi sym_copy_user_nofault(void *dst, const void __user *src, size_t n)
{
	return p_copy_user(dst, src, n);
}

bool sym_has_break_hook(void)
{
	return p_hook_on && p_hook_off;
}

void __nocfi sym_break_hook(struct break_hook *hook, bool on)
{
	if (on)
		p_hook_on(hook);
	else
		p_hook_off(hook);
}

int __nocfi sym_mn_register(struct mmu_notifier *mn, struct mm_struct *mm)
{
	return p_mn_reg(mn, mm);
}

void __nocfi sym_mn_unregister(struct mmu_notifier *mn, struct mm_struct *mm)
{
	p_mn_unreg(mn, mm);
}

int __nocfi sym_register_kprobe(struct kprobe *kp)
{
	return p_kp_reg(kp);
}

void __nocfi sym_unregister_kprobe(struct kprobe *kp)
{
	p_kp_unreg(kp);
}

void __nocfi sym_sync_icache(pte_t pte)
{
	p_sync_icache(pte);
}

int __nocfi sym_mutex_lock_killable(struct mutex *lock)
{
	return p_mutex_killable(lock);
}

int __nocfi sym_mmap_read_lock_killable(struct mm_struct *mm)
{
	return p_down_read_killable(&mm->mmap_lock);
}

/* 本 CPU 的观察点寄存器登记表，调用者须关抢占 */
struct perf_event **sym_wp_slots(void)
{
	return this_cpu_ptr(p_wp_slots);
}

int sym_num_wrps(void)
{
	return num_wrps;
}

/* 每 CPU 引用计数，调用者须关抢占 */
void __nocfi sym_debug_monitors(bool on)
{
	if (on)
		p_dbg_on(DBG_ACTIVE_EL0);
	else
		p_dbg_off(DBG_ACTIVE_EL0);
}
