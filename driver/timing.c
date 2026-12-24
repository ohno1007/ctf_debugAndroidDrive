// SPDX-License-Identifier: GPL-2.0
/*
 * 计时补偿：让目标读 CNTVCT_EL0 时看不到花在断点处理上的时间。
 *
 * 目标线程上 CPU 时清掉 CNTKCTL_EL1.EL0VCTEN，它读计数器就会陷入内核；在内核的
 * 处理函数 cntvct_read_handler 上挂 kprobe，返回 "真实值 - 该线程累计被占用的
 * 时间"。换到别的进程时恢复，其他进程不受影响。
 *
 * 占用时间按线程累计：从断点陷入到返回用户态之前(含停住等待 CONT 的时间)。
 * 陷入和返回本身的开销量不到，用 trap_ticks 按次估算，读计数器的那次陷入也算。
 */
#include <linux/hashtable.h>
#include <linux/kprobes.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <clocksource/arm_arch_timer.h>
#include <trace/events/sched.h>
#include <asm/sysreg.h>

#include "ctfdbg.h"

struct tm_mm {
	struct list_head node;		/* tm_list */
	struct mm_struct *mm;
	struct session *s;
	u64 trap_ticks;
};

struct tm_thread {
	struct hlist_node node;		/* tm_threads，按 task 指针散列 */
	struct task_struct *task;	/* 持有引用，指针不会被复用 */
	struct tm_mm *m;
	u64 off;			/* 累计要扣掉的计数 */
	u64 last;			/* 上次返回的值，保证不倒退 */
};

static DEFINE_MUTEX(tm_mutex);		/* 串行化开关和挂接 */
static DEFINE_RAW_SPINLOCK(tm_lock);	/* 保护以下三项，关中断 */
static LIST_HEAD(tm_list);
static DEFINE_HASHTABLE(tm_threads, 8);
static atomic_t tm_count;
static DEFINE_PER_CPU(bool, vct_off);	/* 本 CPU 的 EL0VCTEN 是我们清掉的 */
static struct kprobe tm_kp;
static bool tm_hooked;

static struct tm_mm *find(struct mm_struct *mm)
{
	struct tm_mm *m;

	list_for_each_entry(m, &tm_list, node)
		if (m->mm == mm)
			return m;
	return NULL;
}

static struct tm_thread *thread_of(struct tm_mm *m, struct task_struct *task)
{
	struct tm_thread *t;

	hash_for_each_possible(tm_threads, t, node, (unsigned long)task)
		if (t->task == task)
			return t;
	t = kzalloc(sizeof(*t), GFP_ATOMIC);
	if (!t)
		return NULL;
	t->task = get_task_struct(task);
	t->m = m;
	hash_add(tm_threads, &t->node, (unsigned long)task);
	return t;
}

/* 让本 CPU 的 EL0VCTEN 与即将运行的线程相符。持有 tm_lock */
static void apply(struct task_struct *task)
{
	bool want = task->mm && !(task->flags & PF_KTHREAD) && find(task->mm);

	if (want && !__this_cpu_read(vct_off)) {
		/* 内核自己已经关掉的(某些计时器勘误)不归我们管 */
		if (!(read_sysreg(cntkctl_el1) & ARCH_TIMER_USR_VCT_ACCESS_EN))
			return;
		sysreg_clear_set(cntkctl_el1, ARCH_TIMER_USR_VCT_ACCESS_EN, 0);
		isb();
		__this_cpu_write(vct_off, true);
	} else if (!want && __this_cpu_read(vct_off)) {
		sysreg_clear_set(cntkctl_el1, 0, ARCH_TIMER_USR_VCT_ACCESS_EN);
		isb();
		__this_cpu_write(vct_off, false);
	}
}

static void on_switch(void *data, bool preempt, struct task_struct *prev,
		      struct task_struct *next
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 18, 0)
		      , unsigned int prev_state
#endif
		      )
{
	unsigned long flags;

	if (!next->mm && !__this_cpu_read(vct_off))
		return;
	raw_spin_lock_irqsave(&tm_lock, flags);
	apply(next);
	raw_spin_unlock_irqrestore(&tm_lock, flags);
}

static void refresh(void *unused)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&tm_lock, flags);
	apply(current);
	raw_spin_unlock_irqrestore(&tm_lock, flags);
}

static void refresh_all(void)
{
	preempt_disable();
	smp_call_function(refresh, NULL, 1);
	refresh(NULL);
	preempt_enable();
}

/*
 * cntvct_read_handler(esr, regs)：EL0 读 CNTVCT_EL0/CNTVCTSS_EL0 陷入后由它模拟。
 * 对开了补偿的进程由我们代劳。正被 ptrace 单步的目标，这一步会并入下一条指令。
 */
static int on_cntvct(struct kprobe *kp, struct pt_regs *kregs)
{
	unsigned long esr = kregs->regs[0], flags;
	struct pt_regs *regs = (void *)kregs->regs[1];
	int rt = (esr >> 5) & 0x1f;
	struct tm_thread *t;
	struct tm_mm *m;
	u64 val;

	if (!current->mm || !user_mode(regs))
		return 0;
	raw_spin_lock_irqsave(&tm_lock, flags);
	m = find(current->mm);
	if (m) {
		val = read_sysreg(cntvct_el0);
		t = thread_of(m, current);
		if (t) {
			t->off += m->trap_ticks;
			val -= t->off;
			if ((s64)(val - t->last) <= 0)
				val = t->last + 1;
			t->last = val;
		}
	}
	raw_spin_unlock_irqrestore(&tm_lock, flags);
	if (!m)
		return 0;
	if (rt != 31)
		regs->regs[rt] = val;
	regs->pc += 4;
	regs->pstate &= ~PSR_BTYPE_MASK;
	return skip_function(kregs, 0);
}

/* 断点处理开始时调用；返回 0 表示不需要计时 */
u64 timing_enter(void)
{
	if (!atomic_read(&tm_count) || !current->mm)
		return 0;
	return read_sysreg(cntvct_el0) | 1;
}

/* 断点处理结束、即将回到用户态时调用。可在任何上下文 */
void timing_leave(u64 t0)
{
	struct tm_thread *t;
	unsigned long flags;
	struct tm_mm *m;

	if (!t0)
		return;
	raw_spin_lock_irqsave(&tm_lock, flags);
	m = find(current->mm);
	t = m ? thread_of(m, current) : NULL;
	if (t)
		t->off += read_sysreg(cntvct_el0) - t0 + m->trap_ticks;
	raw_spin_unlock_irqrestore(&tm_lock, flags);
}

/* 摘掉 m 的线程记录(only_dead 时只摘已退出的)。持有 tm_lock */
static void drop_threads(struct tm_mm *m, bool only_dead, struct hlist_head *out)
{
	struct hlist_node *tmp;
	struct tm_thread *t;
	int bkt;

	hash_for_each_safe(tm_threads, bkt, tmp, t, node) {
		if ((m && t->m != m) || (only_dead && !t->task->exit_state))
			continue;
		hash_del(&t->node);
		hlist_add_head(&t->node, out);
	}
}

static void free_threads(struct hlist_head *list)
{
	struct hlist_node *tmp;
	struct tm_thread *t;

	hlist_for_each_entry_safe(t, tmp, list, node) {
		put_task_struct(t->task);
		kfree(t);
	}
}

static int hooks_on(void)
{
	int ret;

	if (tm_hooked)
		return 0;
	memset(&tm_kp, 0, sizeof(tm_kp));
	tm_kp.symbol_name = "cntvct_read_handler";
	tm_kp.pre_handler = on_cntvct;
	ret = sym_register_kprobe(&tm_kp);
	if (ret) {
		pr_err("timing hook failed: %d\n", ret);
		return ret;
	}
	ret = register_trace_sched_switch(on_switch, NULL);
	if (ret) {
		sym_unregister_kprobe(&tm_kp);
		return ret;
	}
	tm_hooked = true;
	return 0;
}

/* 列表已空时调用 */
static void hooks_off(void)
{
	if (!tm_hooked)
		return;
	unregister_trace_sched_switch(on_switch, NULL);
	synchronize_rcu();
	refresh_all();		/* 所有 CPU 恢复 EL0VCTEN */
	sym_unregister_kprobe(&tm_kp);
	tm_hooked = false;
}

/* 持有 tm_mutex */
static void remove(struct tm_mm *m)
{
	HLIST_HEAD(dead);
	unsigned long flags;

	raw_spin_lock_irqsave(&tm_lock, flags);
	list_del(&m->node);
	drop_threads(m, false, &dead);
	raw_spin_unlock_irqrestore(&tm_lock, flags);
	free_threads(&dead);
	if (atomic_dec_and_test(&tm_count))
		hooks_off();
	else
		refresh_all();
	mmdrop(m->mm);
	kfree(m);
}

int timing_set(struct session *s, struct ctfdbg_timing *a)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long flags;
	struct tm_mm *m, *n;
	int ret = 0;

	task = task_get_by_pid(a->pid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm)
		return -EINVAL;
	mmgrab(mm);
	mmput(mm);

	n = kzalloc(sizeof(*n), GFP_KERNEL);
	mutex_lock(&tm_mutex);
	raw_spin_lock_irqsave(&tm_lock, flags);
	m = find(mm);
	if (m && m->s == s && a->enable)
		m->trap_ticks = a->trap_ticks;
	raw_spin_unlock_irqrestore(&tm_lock, flags);

	if (m && m->s != s) {
		ret = -EBUSY;		/* 别的会话已经对它开了 */
	} else if (m && !a->enable) {
		remove(m);
	} else if (!m && a->enable) {
		ret = n ? hooks_on() : -ENOMEM;
		if (!ret) {
			n->mm = mm;
			n->s = s;
			n->trap_ticks = a->trap_ticks;
			raw_spin_lock_irqsave(&tm_lock, flags);
			list_add(&n->node, &tm_list);
			raw_spin_unlock_irqrestore(&tm_lock, flags);
			atomic_inc(&tm_count);
			refresh_all();
			n = NULL;
			mm = NULL;
		}
	}
	mutex_unlock(&tm_mutex);
	kfree(n);
	if (mm)
		mmdrop(mm);
	return ret;
}

/* 会话关闭 */
void timing_release(struct session *s)
{
	unsigned long flags;
	struct tm_mm *m;

	mutex_lock(&tm_mutex);
	for (;;) {
		struct tm_mm *found = NULL;

		raw_spin_lock_irqsave(&tm_lock, flags);
		list_for_each_entry(m, &tm_list, node)
			if (m->s == s)
				found = m;
		raw_spin_unlock_irqrestore(&tm_lock, flags);
		if (!found)
			break;
		remove(found);
	}
	mutex_unlock(&tm_mutex);
}

/* 清掉已退出线程的记录 */
void timing_sync(void)
{
	HLIST_HEAD(dead);
	unsigned long flags;

	if (!atomic_read(&tm_count))
		return;
	raw_spin_lock_irqsave(&tm_lock, flags);
	drop_threads(NULL, true, &dead);
	raw_spin_unlock_irqrestore(&tm_lock, flags);
	free_threads(&dead);
}
