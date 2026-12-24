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
	    find("task_work_add", &p_twork))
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
