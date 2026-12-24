// SPDX-License-Identifier: GPL-2.0
/*
 * GKI 会裁剪不在 KMI 白名单里的导出符号，直接引用会导致 insmod 报
 * "Unknown symbol"。这里用 kprobe 找到 kallsyms_lookup_name，再查其余函数。
 * 调用处标 __nocfi：老内核(5.10/5.15)的 CFI 不认可这样得到的函数指针。
 */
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
static void (*p_step_on)(struct task_struct *);
static void (*p_step_off)(struct task_struct *);
static int (*p_mn_reg)(struct mmu_notifier *, struct mm_struct *);
static void (*p_mn_unreg)(struct mmu_notifier *, struct mm_struct *);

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

int __nocfi sym_init(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int ret = register_kprobe(&kp);

	if (ret) {
		pr_err("cannot locate kallsyms_lookup_name: %d\n", ret);
		return ret;
	}
	p_lookup = (void *)kp.addr;
	unregister_kprobe(&kp);

	if (find("copy_from_kernel_nofault", &p_copy) ||
	    find("register_user_hw_breakpoint", &p_register) ||
	    find("modify_user_hw_breakpoint", &p_modify) ||
	    find("unregister_hw_breakpoint", &p_unregister) ||
	    find("task_work_add", &p_twork) ||
	    find("access_remote_vm", &p_access_vm) ||
	    find("copy_from_user_nofault", &p_copy_user) ||
	    find("user_enable_single_step", &p_step_on) ||
	    find("user_disable_single_step", &p_step_off) ||
	    find("mmu_notifier_register", &p_mn_reg) ||
	    find("mmu_notifier_unregister", &p_mn_unreg))
		return -ENOENT;

	/* 可选：没有 CONFIG_TASKS_RCU 时不存在 */
	p_sync_tasks = (void *)p_lookup("synchronize_rcu_tasks");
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

void __nocfi sym_step_enable(struct task_struct *task)
{
	p_step_on(task);
}

void __nocfi sym_step_disable(struct task_struct *task)
{
	p_step_off(task);
}

int __nocfi sym_mn_register(struct mmu_notifier *mn, struct mm_struct *mm)
{
	return p_mn_reg(mn, mm);
}

void __nocfi sym_mn_unregister(struct mmu_notifier *mn, struct mm_struct *mm)
{
	p_mn_unreg(mn, mm);
}
