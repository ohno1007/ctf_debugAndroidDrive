// SPDX-License-Identifier: GPL-2.0
/*
 * 观察点的寄存器部分：不注册 perf 事件，由驱动直接写 DBGWVR/DBGWCR。
 *
 * 目标线程被调度上 CPU 时(sched_switch)写入，换下时清除，所以自动覆盖进程的所有
 * 线程，包括之后新建的，也不影响其他进程。perf 的槽位账本里没有任何记录，目标
 * 自己用 perf 或 ptrace 数槽位看不出差别。
 *
 * 触发后内核只在每 CPU 的 wp_on_reg[] 里找断点，因此写寄存器的同时要在对应位置
 * 登记一个占位的 perf_event。它只是一块内存，不与 perf 子系统有任何联系，内核
 * 即将把它当真正的事件上报时由 kprobe 截下。登记还有两个好处：内核自己装断点时
 * 会避开该寄存器；内核态以用户权限访问(uaccess)触发时由内核自行越过。
 *
 * 越过触发指令见 shadow.c：指令在 XOL 槽位里执行，期间仅对该线程停用观察点。
 *
 * wp_lock 在关中断的调度路径上获取，持有期间不能调用任何可能唤醒线程的函数。
 */
#include <linux/hw_breakpoint.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <asm/hw_breakpoint.h>
#include <trace/events/sched.h>

#include "ctfdbg.h"

struct cpu_state {
	struct mm_struct *mm;		/* 当前为谁安装，NULL 为无 */
	u64 gen;
	struct perf_event *ev[ARM_MAX_WRP];
};

static DEFINE_PER_CPU(struct cpu_state, cpu_state);
static DEFINE_RAW_SPINLOCK(wp_lock);	/* 保护以下三项 */
static LIST_HEAD(wp_list);
static LIST_HEAD(wp_supp);
static u64 wp_gen = 1;

static void write_wcr(int i, u64 val)
{
	switch (i) {
#define C(n) case n: write_sysreg(val, dbgwcr##n##_el1); break;
	C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
	C(8) C(9) C(10) C(11) C(12) C(13) C(14) C(15)
#undef C
	}
	isb();
}

static void write_wvr(int i, u64 val)
{
	switch (i) {
#define C(n) case n: write_sysreg(val, dbgwvr##n##_el1); break;
	C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
	C(8) C(9) C(10) C(11) C(12) C(13) C(14) C(15)
#undef C
	}
}

/* 只用来辨认占位事件，不会被调用 */
static void placeholder(struct perf_event *pe, struct perf_sample_data *data,
			struct pt_regs *regs)
{
}

/* ---- 以下持有 wp_lock 且关中断 ---- */

static void cpu_clear(struct cpu_state *c)
{
	struct perf_event **slots = sym_wp_slots();
	int i;

	for (i = 0; i < ARM_MAX_WRP; i++) {
		if (!c->ev[i])
			continue;
		if (slots[i] == c->ev[i]) {
			write_wcr(i, 0);
			slots[i] = NULL;
		}
		c->ev[i] = NULL;
		sym_debug_monitors(false);
	}
	c->mm = NULL;
}

/* 从高到低找空闲寄存器；内核自己是从低到高 */
static void cpu_set(struct cpu_state *c, struct watch_hw *w)
{
	struct perf_event **slots = sym_wp_slots();
	struct perf_event *ev = &w->ev[smp_processor_id()];
	struct arch_hw_breakpoint *info = counter_arch_bp(ev);
	int i;

	for (i = sym_num_wrps() - 1; i >= 0; i--)
		if (!slots[i])
			break;
	if (i < 0)
		return;		/* 目标自己占满了 */
	slots[i] = ev;
	c->ev[i] = ev;
	sym_debug_monitors(true);
	write_wvr(i, info->address);
	write_wcr(i, encode_ctrl_reg(info->ctrl));
}

/* 让本 CPU 的寄存器与即将运行的线程相符 */
static void reconcile(struct task_struct *task)
{
	struct cpu_state *c = this_cpu_ptr(&cpu_state);
	struct mm_struct *mm = NULL;
	struct watch_supp *p;
	struct watch_hw *w;

	if (!(task->flags & PF_KTHREAD))
		list_for_each_entry(w, &wp_list, node)
			if (w->mm == task->mm)
				mm = w->mm;
	if (mm)
		list_for_each_entry(p, &wp_supp, node)
			if (p->task == task)
				mm = NULL;
	if (c->mm == mm && (!mm || c->gen == wp_gen))
		return;
	cpu_clear(c);
	if (!mm)
		return;
	list_for_each_entry(w, &wp_list, node)
		if (w->mm == mm)
			cpu_set(c, w);
	c->mm = mm;
	c->gen = wp_gen;
}

/* ---- 挂接点 ---- */

static void on_switch(void *data, bool preempt, struct task_struct *prev,
		      struct task_struct *next
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 18, 0)
		      , unsigned int prev_state
#endif
		      )
{
	unsigned long flags;

	if (!next->mm && !this_cpu_ptr(&cpu_state)->mm)
		return;
	raw_spin_lock_irqsave(&wp_lock, flags);
	reconcile(next);
	raw_spin_unlock_irqrestore(&wp_lock, flags);
}

static void refresh(void *unused)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&wp_lock, flags);
	reconcile(current);
	raw_spin_unlock_irqrestore(&wp_lock, flags);
}

/* 返回后每个 CPU 都已按最新列表设置，且没有正在处理的旧触发 */
static void refresh_all(void)
{
	preempt_disable();
	smp_call_function(refresh, NULL, 1);
	refresh(NULL);
	preempt_enable();
}

/* 调试异常上下文。返回 true 表示这是我们的占位事件 */
static bool on_event(struct perf_event *ev)
{
	struct watch_hw *w;

	if (ev->overflow_handler != placeholder)
		return false;
	w = ev->overflow_handler_context;
	if (current->mm == w->mm)
		shadow_watch_hit(w, counter_arch_bp(ev)->trigger,
				 task_pt_regs(current));
	else
		refresh(NULL);		/* 刚执行过 execve */
	return true;
}

/* perf_bp_event(bp, regs) */
static int on_bp_event(struct kprobe *kp, struct pt_regs *regs)
{
	return on_event((void *)regs->regs[0]) ? skip_function(regs, 0) : 0;
}

/*
 * perf_swevent_event(event, nr, data, regs)
 * 5.10/5.15 的 LTO 会把 perf_bp_event 内联掉，但内部仍调用它
 */
static int on_sw_event(struct kprobe *kp, struct pt_regs *regs)
{
	return on_event((void *)regs->regs[0]) ? skip_function(regs, 0) : 0;
}

static struct kprobe kp_bp, kp_sw;
static bool hooked;

static int hook(struct kprobe *kp, const char *name, kprobe_pre_handler_t fn)
{
	int ret;

	memset(kp, 0, sizeof(*kp));
	kp->symbol_name = name;
	kp->pre_handler = fn;
	ret = sym_register_kprobe(kp);
	if (ret) {
		kp->addr = NULL;
		pr_err("watch hooks failed on %s: %d\n", name, ret);
	}
	return ret;
}

static void unhook(struct kprobe *kp)
{
	if (kp->addr)
		sym_unregister_kprobe(kp);
	kp->addr = NULL;
}

static int hooks_on(void)
{
	int ret;

	if (hooked)
		return 0;
	ret = hook(&kp_bp, "perf_bp_event", on_bp_event);
	if (!ret)
		ret = hook(&kp_sw, "perf_swevent_event", on_sw_event);
	if (!ret)
		ret = register_trace_sched_switch(on_switch, NULL);
	if (ret) {
		unhook(&kp_sw);
		unhook(&kp_bp);
		return ret;
	}
	hooked = true;
	return 0;
}

/* ---- 供 shadow.c 调用 ---- */

/* 已没有观察点时调用，可睡眠 */
void watch_hw_release(void)
{
	if (!hooked)
		return;
	unregister_trace_sched_switch(on_switch, NULL);
	synchronize_rcu();
	refresh_all();
	unhook(&kp_sw);
	unhook(&kp_bp);
	hooked = false;
}

int watch_hw_add(struct watch_hw *w, struct mm_struct *mm,
		 const struct ctfdbg_bp *a)
{
	struct arch_hw_breakpoint info = {
		.address = a->addr & ~7ULL,
		.ctrl = {
			.len = ((1U << a->len) - 1) << (a->addr & 7),
			.type = (a->type & CTFDBG_BP_R ? ARM_BREAKPOINT_LOAD : 0) |
				(a->type & CTFDBG_BP_W ? ARM_BREAKPOINT_STORE : 0),
			.privilege = AARCH64_BREAKPOINT_EL0,
			.enabled = 1,
		},
	};
	struct watch_hw *o;
	int i, n = 0, ret;

	ret = hooks_on();
	if (ret)
		return ret;
	w->ev = kcalloc(nr_cpu_ids, sizeof(*w->ev), GFP_KERNEL);
	if (!w->ev)
		return -ENOMEM;
	for (i = 0; i < nr_cpu_ids; i++) {
		w->ev[i].attr.bp_type =
			(a->type & CTFDBG_BP_R ? HW_BREAKPOINT_R : 0) |
			(a->type & CTFDBG_BP_W ? HW_BREAKPOINT_W : 0);
		w->ev[i].overflow_handler = placeholder;
		w->ev[i].overflow_handler_context = w;
		*counter_arch_bp(&w->ev[i]) = info;
	}
	w->mm = mm;

	raw_spin_lock_irq(&wp_lock);
	list_for_each_entry(o, &wp_list, node)
		n += o->mm == mm;
	if (n >= sym_num_wrps()) {
		ret = -ENOSPC;
	} else {
		list_add_tail(&w->node, &wp_list);
		wp_gen++;
	}
	raw_spin_unlock_irq(&wp_lock);
	if (ret) {
		kfree(w->ev);
		w->ev = NULL;
		return ret;
	}
	refresh_all();
	return 0;
}

/* 返回后不会再有对 w 的触发 */
void watch_hw_del(struct watch_hw *w)
{
	if (!w->ev)
		return;
	raw_spin_lock_irq(&wp_lock);
	list_del(&w->node);
	wp_gen++;
	raw_spin_unlock_irq(&wp_lock);
	refresh_all();
	kfree(w->ev);
	w->ev = NULL;
}

/*
 * 目标自己的观察点若也命中了这次访问，内核已经上报过，但它的单步标志会被我们
 * 这一项的结果覆盖。指令在槽位里执行时要一并停用，否则会多计一次。
 * 途中被换下 CPU 时 perf 会自己重装，所以只需还原本 CPU 上仍在位的。
 */
static void mute_foreign(struct watch_supp *p, unsigned long addr)
{
	struct perf_event **slots = sym_wp_slots();
	struct arch_hw_breakpoint *info;
	int i;

	p->cpu = smp_processor_id();
	for (i = 0; i < sym_num_wrps(); i++) {
		p->foreign[i] = NULL;
		if (!slots[i] || slots[i]->overflow_handler == placeholder)
			continue;
		info = counter_arch_bp(slots[i]);
		if (info->ctrl.privilege != AARCH64_BREAKPOINT_EL0 ||
		    info->address != (addr & ~7UL) ||
		    !(info->ctrl.len & (1U << (addr & 7))))
			continue;
		p->foreign[i] = slots[i];
		write_wcr(i, 0);
	}
}

static void unmute_foreign(struct watch_supp *p)
{
	struct perf_event **slots = sym_wp_slots();
	int i;

	if (p->cpu != smp_processor_id())
		return;
	for (i = 0; i < sym_num_wrps(); i++)
		if (p->foreign[i] && slots[i] == p->foreign[i])
			write_wcr(i, encode_ctrl_reg(counter_arch_bp(slots[i])->ctrl));
}

/* 对一个线程停用或恢复观察点。addr 为触发地址，没有则为 0 */
void watch_suppress(struct watch_supp *p, struct task_struct *task, bool on,
		    unsigned long addr)
{
	unsigned long flags;

	if (p->on == on)
		return;
	raw_spin_lock_irqsave(&wp_lock, flags);
	p->on = on;
	p->task = task;
	if (on)
		list_add(&p->node, &wp_supp);
	else
		list_del(&p->node);
	if (task == current) {
		reconcile(current);
		if (on && addr)
			mute_foreign(p, addr);
		else if (!on)
			unmute_foreign(p);
	}
	raw_spin_unlock_irqrestore(&wp_lock, flags);
}
