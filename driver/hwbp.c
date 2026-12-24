// SPDX-License-Identifier: GPL-2.0
/*
 * 硬件执行断点(hx)和观察点的寄存器部分：不注册 perf 事件，由驱动直接写
 * DBGBVR/DBGBCR 和 DBGWVR/DBGWCR。
 *
 * 目标线程被调度上 CPU 时(sched_switch)写入，换下时清除，所以自动覆盖进程的所有
 * 线程，包括之后新建的，也不影响其他进程。perf 的槽位账本里没有任何记录，目标
 * 自己用 perf 或 ptrace 数槽位看不出差别。
 *
 * 触发后内核只在每 CPU 的 bp_on_reg[]/wp_on_reg[] 里找断点，因此写寄存器的同时要在对应位置
 * 登记一个占位的 perf_event。它只是一块内存，不与 perf 子系统有任何联系，内核
 * 即将把它当真正的事件上报时由 kprobe 截下。登记还有两个好处：内核自己装断点时
 * 会避开该寄存器；内核态以用户权限访问(uaccess)触发时由内核自行越过。
 *
 * 越过触发指令见 shadow.c：指令在内核里模拟或在 XOL 槽位里执行。观察点在此期间
 * 仅对该线程停用。svc 等无法挪走的指令只能原地执行：对该线程把执行断点临时移到
 * 下一条指令，触发后再移回(place)。
 *
 * wp_lock 在关中断的调度路径上获取，持有期间不能调用任何可能唤醒线程的函数。
 */
#include <linux/version.h>
#include <linux/hw_breakpoint.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <asm/hw_breakpoint.h>
#include <trace/events/sched.h>

#include "ctfdbg.h"

#define PLACE_EXPIRED	1UL	/* 不对齐，不会等于任何指令地址 */

struct cpu_state {
	struct mm_struct *mm;		/* 当前为谁安装，NULL 为无 */
	u64 gen;
	unsigned long place;		/* 正在原地执行的指令地址，0 为无 */
	int nperf[2];			/* 上次安装时目标自己的 perf 断点数 */
	struct perf_event *ev[2][16];	/* [是否观察点][寄存器号] */
};

static DEFINE_PER_CPU(struct cpu_state, cpu_state);
static DEFINE_RAW_SPINLOCK(wp_lock);	/* 保护以下三项 */
static LIST_HEAD(wp_list);
static LIST_HEAD(wp_supp);
static u64 wp_gen = 1;

static void write_ctrl(bool wp, int i, u64 val)
{
	switch (i + wp * 16) {
#define C(n) \
	case n: write_sysreg(val, dbgbcr##n##_el1); break; \
	case n + 16: write_sysreg(val, dbgwcr##n##_el1); break;
	C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
	C(8) C(9) C(10) C(11) C(12) C(13) C(14) C(15)
#undef C
	}
	isb();
}

static void write_addr(bool wp, int i, u64 val)
{
	switch (i + wp * 16) {
#define C(n) \
	case n: write_sysreg(val, dbgbvr##n##_el1); break; \
	case n + 16: write_sysreg(val, dbgwvr##n##_el1); break;
	C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
	C(8) C(9) C(10) C(11) C(12) C(13) C(14) C(15)
#undef C
	}
	isb();
}

/* 只用来辨认占位事件，不会被调用 */
static void placeholder(struct perf_event *pe, struct perf_sample_data *data,
			struct pt_regs *regs)
{
}

/* ---- 以下持有 wp_lock 且关中断 ---- */

static void cpu_clear(struct cpu_state *c)
{
	struct perf_event **slots;
	int wp, i;

	for (wp = 0; wp < 2; wp++) {
		slots = sym_hw_slots(wp);
		for (i = 0; i < 16; i++) {
			if (!c->ev[wp][i])
				continue;
			if (slots[i] == c->ev[wp][i]) {
				write_ctrl(wp, i, 0);
				slots[i] = NULL;
			}
			c->ev[wp][i] = NULL;
			sym_debug_monitors(false);
		}
	}
	c->mm = NULL;
	c->place = 0;
}

/*
 * 该线程自己的 perf 断点里会装到本 CPU 上的个数，[0] 执行 [1] 观察点。调度时
 * perf 在我们之后才安装，得先给它们留出寄存器，否则被挤掉的是目标自己的断点。
 */
static void count_perf(struct task_struct *task, int n[2])
{
	struct perf_event_context *ctx;
	struct perf_event *ev;
	unsigned long flags;

	n[0] = n[1] = 0;
	rcu_read_lock();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
	ctx = rcu_dereference(task->perf_event_ctxp);
#else
	ctx = rcu_dereference(task->perf_event_ctxp[perf_sw_context]);
#endif
	if (ctx) {
		raw_spin_lock_irqsave(&ctx->lock, flags);
		list_for_each_entry(ev, &ctx->event_list, event_entry)
			if (ev->attr.type == PERF_TYPE_BREAKPOINT &&
			    ev->state >= PERF_EVENT_STATE_INACTIVE &&
			    (ev->cpu < 0 || ev->cpu == smp_processor_id()))
				n[ev->attr.bp_type != HW_BREAKPOINT_X]++;
		raw_spin_unlock_irqrestore(&ctx->lock, flags);
	}
	rcu_read_unlock();
}

/* 从高到低找空闲寄存器；内核自己是从低到高。budget 是还能占用的个数 */
static void cpu_set(struct cpu_state *c, struct hwbp *w, int budget[2])
{
	struct perf_event **slots = sym_hw_slots(w->wp);
	struct perf_event *ev = &w->ev[smp_processor_id()];
	struct arch_hw_breakpoint *info = counter_arch_bp(ev);
	int i;

	for (i = sym_num_hw(w->wp) - 1; i >= 0; i--)
		if (!slots[i])
			break;
	if (budget[w->wp] <= 0)
		i = -1;
	if (i < 0) {
		atomic_inc(&w->unarmed);	/* 目标自己占满了 */
		return;
	}
	budget[w->wp]--;
	slots[i] = ev;
	c->ev[w->wp][i] = ev;
	sym_debug_monitors(true);
	write_addr(w->wp, i, info->address);
	write_ctrl(w->wp, i, encode_ctrl_reg(info->ctrl));
}

/* 把地址为 place 的执行断点移到下一条指令，并还原先前移走的 */
static void cpu_place(struct cpu_state *c, unsigned long place)
{
	u64 addr;
	int i;

	for (i = 0; i < 16; i++) {
		if (!c->ev[0][i])
			continue;
		addr = counter_arch_bp(c->ev[0][i])->address;
		if (addr == c->place || addr == place)
			write_addr(false, i, addr == place ? addr + 4 : addr);
	}
	c->place = place;
}

/*
 * 原地执行是否还没结束。没有跳到下一条指令的情形(sigreturn、execve、异常)
 * 靠这里发现；orig_x0 在系统调用入口必被覆盖。
 */
bool hwbp_place_pending(struct hwbp_supp *p, struct pt_regs *regs)
{
	return regs->pc == p->place &&
	       (!p->svc || regs->orig_x0 == HWBP_SVC_MARK);
}

/* 让本 CPU 的寄存器与即将运行的线程相符 */
static void reconcile(struct task_struct *task)
{
	struct cpu_state *c = this_cpu_ptr(&cpu_state);
	struct mm_struct *mm = NULL;
	unsigned long place = 0;
	int nperf[2] = { 0, 0 }, budget[2];
	struct hwbp_supp *p;
	struct hwbp *w;

	if (!(task->flags & PF_KTHREAD))
		list_for_each_entry(w, &wp_list, node)
			if (w->mm == task->mm)
				mm = w->mm;
	if (mm)
		list_for_each_entry(p, &wp_supp, node)
			if (p->task == task) {
				if (!p->place)
					mm = NULL;
				else if (hwbp_place_pending(p, task_pt_regs(task)))
					place = p->place;
				else
					p->place = PLACE_EXPIRED;
			}
	if (mm)
		count_perf(task, nperf);
	if (c->mm != mm || (mm && (c->gen != wp_gen ||
				   c->nperf[0] != nperf[0] ||
				   c->nperf[1] != nperf[1]))) {
		cpu_clear(c);
		if (!mm)
			return;
		budget[0] = sym_num_hw(false) - nperf[0];
		budget[1] = sym_num_hw(true) - nperf[1];
		list_for_each_entry(w, &wp_list, node)
			if (w->mm == mm)
				cpu_set(c, w, budget);
		c->mm = mm;
		c->gen = wp_gen;
		c->nperf[0] = nperf[0];
		c->nperf[1] = nperf[1];
	}
	if (mm && c->place != place)
		cpu_place(c, place);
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

/*
 * 当前线程正在槽位里重新执行触发过观察点的指令，而目标自己的同址观察点被 perf
 * 重装后又触发了：它在原地址已经计过一次，这次不算，并停用到指令执行完。
 */
static bool swallow_foreign(struct perf_event *ev)
{
	struct arch_hw_breakpoint *info = counter_arch_bp(ev);
	struct perf_event **slots = sym_hw_slots(true);
	struct hwbp_supp *p;
	unsigned long flags;
	bool ret = false;
	int i;

	raw_spin_lock_irqsave(&wp_lock, flags);
	list_for_each_entry(p, &wp_supp, node) {
		if (p->task != current || p->place || !p->addr ||
		    info->address != (p->addr & ~7UL) ||
		    !(info->ctrl.len & (1U << (p->addr & 7))))
			continue;
		if (p->cpu != smp_processor_id())
			memset(p->foreign, 0, sizeof(p->foreign));
		p->cpu = smp_processor_id();
		for (i = 0; i < sym_num_hw(true); i++) {
			if (slots[i] != ev)
				continue;
			p->foreign[i] = ev;
			write_ctrl(true, i, 0);
			ret = true;
		}
		break;
	}
	raw_spin_unlock_irqrestore(&wp_lock, flags);
	return ret;
}

/* 调试异常上下文。返回 true 表示内核不必再处理这个事件 */
static bool on_event(struct perf_event *ev)
{
	struct pt_regs *regs = task_pt_regs(current);
	struct hwbp *w;

	/* perf_swevent_event 上各种软件事件都会经过这里，先挑出断点 */
	if (ev->attr.type != PERF_TYPE_BREAKPOINT)
		return false;
	if (ev->overflow_handler != placeholder)
		return (ev->attr.bp_type & HW_BREAKPOINT_RW) &&
		       !list_empty(&wp_supp) && swallow_foreign(ev);
	w = ev->overflow_handler_context;
	if (current->mm != w->mm)
		refresh(NULL);		/* 刚执行过 execve */
	else if (w->wp)
		shadow_watch_hit(w, counter_arch_bp(ev)->trigger, regs);
	else if (regs->pc == counter_arch_bp(ev)->address)
		shadow_exec_hit(regs);
	else
		shadow_place_done();	/* 原地执行结束，移回原地址 */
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
		pr_err("hwbp hooks failed on %s: %d\n", name, ret);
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

/* 已没有硬件断点时调用，可睡眠 */
void hwbp_release(void)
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

int hwbp_add(struct hwbp *w, struct mm_struct *mm,
		 const struct ctfdbg_bp *a)
{
	struct arch_hw_breakpoint info = {
		.ctrl = {
			.privilege = AARCH64_BREAKPOINT_EL0,
			.enabled = 1,
		},
	};
	struct hwbp *o;
	u32 type;
	int i, n = 0, ret;

	ret = hooks_on();
	if (ret)
		return ret;
	w->wp = a->type != CTFDBG_BP_X;
	if (w->wp) {
		info.address = a->addr & ~7ULL;
		info.ctrl.len = ((1U << a->len) - 1) << (a->addr & 7);
		info.ctrl.type =
			(a->type & CTFDBG_BP_R ? ARM_BREAKPOINT_LOAD : 0) |
			(a->type & CTFDBG_BP_W ? ARM_BREAKPOINT_STORE : 0);
		type = (a->type & CTFDBG_BP_R ? HW_BREAKPOINT_R : 0) |
		       (a->type & CTFDBG_BP_W ? HW_BREAKPOINT_W : 0);
	} else {
		info.address = a->addr;
		info.ctrl.len = ARM_BREAKPOINT_LEN_4;
		info.ctrl.type = ARM_BREAKPOINT_EXECUTE;
		type = HW_BREAKPOINT_X;
	}
	w->ev = kcalloc(nr_cpu_ids, sizeof(*w->ev), GFP_KERNEL);
	if (!w->ev)
		return -ENOMEM;
	for (i = 0; i < nr_cpu_ids; i++) {
		w->ev[i].attr.type = PERF_TYPE_BREAKPOINT;
		w->ev[i].attr.bp_type = type;
		w->ev[i].overflow_handler = placeholder;
		w->ev[i].overflow_handler_context = w;
		*counter_arch_bp(&w->ev[i]) = info;
	}
	w->mm = mm;

	raw_spin_lock_irq(&wp_lock);
	list_for_each_entry(o, &wp_list, node)
		n += o->mm == mm && o->wp == w->wp;
	if (n >= sym_num_hw(w->wp)) {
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
void hwbp_del(struct hwbp *w)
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
 * 途中被换下 CPU 时 perf 会自己重装，所以只需还原本 CPU 上仍在位的；重装后
 * 在槽位里再次触发的，由 swallow_foreign() 当场停用。
 */
static void mute_foreign(struct hwbp_supp *p, unsigned long addr)
{
	struct perf_event **slots = sym_hw_slots(true);
	struct arch_hw_breakpoint *info;
	int i;

	p->cpu = smp_processor_id();
	for (i = 0; i < sym_num_hw(true); i++) {
		p->foreign[i] = NULL;
		if (!slots[i] || slots[i]->overflow_handler == placeholder)
			continue;
		info = counter_arch_bp(slots[i]);
		if (info->ctrl.privilege != AARCH64_BREAKPOINT_EL0 ||
		    info->address != (addr & ~7UL) ||
		    !(info->ctrl.len & (1U << (addr & 7))))
			continue;
		p->foreign[i] = slots[i];
		write_ctrl(true, i, 0);
	}
}

static void unmute_foreign(struct hwbp_supp *p)
{
	struct perf_event **slots = sym_hw_slots(true);
	int i;

	if (p->cpu != smp_processor_id())
		return;
	for (i = 0; i < sym_num_hw(true); i++)
		if (p->foreign[i] && slots[i] == p->foreign[i])
			write_ctrl(true, i, encode_ctrl_reg(counter_arch_bp(slots[i])->ctrl));
}

/* 对一个线程停用或恢复全部硬件断点。addr 为触发地址，没有则为 0 */
void hwbp_suppress(struct hwbp_supp *p, struct task_struct *task, bool on,
		    unsigned long addr)
{
	unsigned long flags;

	if (p->on == on)
		return;
	raw_spin_lock_irqsave(&wp_lock, flags);
	p->on = on;
	p->task = task;
	p->place = 0;
	p->addr = on ? addr : 0;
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

/* 当前线程将在 regs->pc 原地执行一条指令。用 hwbp_suppress(.., false, 0) 结束 */
void hwbp_place(struct hwbp_supp *p, struct pt_regs *regs, bool svc)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&wp_lock, flags);
	p->on = true;
	p->task = current;
	p->place = regs->pc;
	p->addr = 0;
	p->svc = svc;
	if (svc)
		regs->orig_x0 = HWBP_SVC_MARK;
	list_add(&p->node, &wp_supp);
	reconcile(current);
	raw_spin_unlock_irqrestore(&wp_lock, flags);
}
