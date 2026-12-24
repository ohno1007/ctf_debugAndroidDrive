// SPDX-License-Identifier: GPL-2.0
/*
 * 断点公共部分，以及硬件断点/观察点。影子页断点见 shadow.c。
 *
 * arm64 的 perf 断点一旦使用自定义回调，内核就不再自动单步越过它，直接返回会
 * 在同一条指令上无限触发。处理流程：
 *
 *   on_hit()   调试异常上下文，只挂一个 task_work
 *   on_work()  目标线程返回用户态之前、可睡眠：记录事件、按需停住，然后在
 *              "下一条指令"上设执行断点并放行
 *   on_hit()/on_work() 再次触发时恢复原断点
 *
 * 执行断点直接移动自身地址。观察点则停用自身，改用安装时预留的 step 执行断点：
 * 不能原地切换类型，因为内核切换类型时槽位记账有竞态(6.x 会 WARN)，而且执行
 * 断点槽用满时会在命中之后才失败。
 *
 * 断点按线程安装，移动期间不影响其他线程。
 */
#include <linux/delay.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <asm/ptrace.h>

#include "ctfdbg.h"

struct bp {
	struct list_head node;		/* session.bps */
	struct list_head threads;	/* tbp.node */
	struct task_struct *leader;
	struct mm_struct *mm;		/* 仅 mmgrab，用于发现 execve */
	struct perf_event_attr attr;
	u32 id, type, flags;
};

/* 一个断点在一个线程上的实例 */
struct tbp {
	struct list_head node;
	struct kref ref;
	struct session *s;
	struct task_struct *task;
	struct mm_struct *mm;
	struct perf_event_attr attr;	/* 原始断点 */
	u32 id, type, flags;

	struct mutex lock;		/* 保护 pe、step 和 stepping */
	struct perf_event *pe;		/* 移除后为 NULL */
	struct perf_event *step;	/* 仅观察点使用 */
	bool stepping;			/* 正在越过触发指令 */

	struct callback_head work;
	atomic_t queued;
	u64 hit_addr;
	bool dead;			/* 已移除，停住的线程应放行 */
};

/* 停在断点上的线程，位于其自身栈上 */
struct waiter {
	struct list_head node;		/* session.stopped */
	pid_t tid;
	bool go;
};

static atomic_t inflight = ATOMIC_INIT(0);	/* 未执行完的 task_work */

void bp_work_begin(void)
{
	atomic_inc(&inflight);
}

void bp_work_end(void)
{
	atomic_dec(&inflight);
}

static void tbp_free(struct kref *ref)
{
	struct tbp *t = container_of(ref, struct tbp, ref);

	mmdrop(t->mm);
	put_task_struct(t->task);
	session_put(t->s);
	kfree(t);
}

/* ---- 命中处理 ---- */

static void on_hit(struct perf_event *pe, struct perf_sample_data *data,
		   struct pt_regs *regs)
{
	struct tbp *t = pe->overflow_handler_context;

	if (atomic_xchg(&t->queued, 1))
		return;
	t->hit_addr = pe->attr.bp_type == HW_BREAKPOINT_X ?
			regs->pc : counter_arch_bp(pe)->trigger;
	kref_get(&t->ref);
	bp_work_begin();
	if (sym_task_work_add(current, &t->work)) {
		/* 线程正在退出。引用不会归零：移除方要等本回调结束才放手 */
		atomic_set(&t->queued, 0);
		kref_put(&t->ref, tbp_free);
		bp_work_end();
	}
}

/* 在命中线程的上下文中发布事件；带 STOP 标志时停到 CONT、断点移除或被杀 */
void bp_report(struct session *s, const struct ctfdbg_bp *bp, u64 hit_addr,
	       const bool *dead, struct pt_regs *regs)
{
	struct waiter w = { .tid = task_pid_nr(current) };
	struct ctfdbg_event ev = {
		.time_ns = ktime_get_ns(),
		.hit_addr = hit_addr,
		.sp = regs->sp,
		.pc = regs->pc,
		.pstate = regs->pstate,
		.bp_id = bp->id,
		.type = bp->type,
		.tgid = task_tgid_nr(current),
		.tid = w.tid,
		.stopped = !!(bp->flags & CTFDBG_BPF_STOP),
	};

	memcpy(ev.regs, regs->regs, sizeof(ev.regs));
	memcpy(ev.comm, current->comm, sizeof(ev.comm));
	ev.comm[sizeof(ev.comm) - 1] = 0;

	if (!ev.stopped) {
		session_push(s, &ev);
		return;
	}

	/* 必须先登记再发布事件，否则可能错过紧跟着的 CONT */
	spin_lock(&s->stop_lock);
	list_add_tail(&w.node, &s->stopped);
	spin_unlock(&s->stop_lock);

	/* 发布失败说明没人能看到这个事件，就不要停住 */
	if (session_push(s, &ev))
		wait_event_killable(s->stopq,
				    READ_ONCE(w.go) || READ_ONCE(*dead));

	spin_lock(&s->stop_lock);
	list_del(&w.node);
	spin_unlock(&s->stop_lock);
}

static int move_exec(struct perf_event *pe, u64 addr, bool enable)
{
	struct perf_event_attr attr;

	hw_breakpoint_init(&attr);
	attr.bp_addr = addr;
	attr.bp_type = HW_BREAKPOINT_X;
	attr.bp_len = HW_BREAKPOINT_LEN_4;
	attr.disabled = !enable;
	return sym_bp_modify(pe, &attr);
}

static int enable_orig(struct tbp *t, bool enable)
{
	struct perf_event_attr attr = t->attr;

	attr.disabled = !enable;
	return sym_bp_modify(t->pe, &attr);
}

static void tbp_disable(struct tbp *t)
{
	enable_orig(t, false);
	if (t->step)
		move_exec(t->step, 0, false);
}

/* 失败时停用断点，保证目标不会卡死在同一条指令上 */
static void step_begin(struct tbp *t, u64 next)
{
	int ret;

	if (t->step) {
		ret = enable_orig(t, false);
		if (!ret)
			ret = move_exec(t->step, next, true);
	} else {
		ret = move_exec(t->pe, next, true);
	}
	t->stepping = !ret;
	if (ret) {
		tbp_disable(t);
		pr_warn_ratelimited("bp %u disabled on tid %d: %d\n", t->id,
				    task_pid_nr(current), ret);
	}
}

static void step_end(struct tbp *t)
{
	int ret = 0;

	t->stepping = false;
	if (t->step)
		ret = move_exec(t->step, 0, false);
	if (!ret)
		ret = enable_orig(t, true);
	if (ret) {
		tbp_disable(t);
		pr_warn_ratelimited("bp %u disabled on tid %d: %d\n", t->id,
				    task_pid_nr(current), ret);
	}
}

static void on_work(struct callback_head *work)
{
	struct tbp *t = container_of(work, struct tbp, work);
	struct ctfdbg_bp info = { .id = t->id, .type = t->type, .flags = t->flags };
	struct pt_regs *regs = task_pt_regs(current);
	__le32 insn;

	atomic_set(&t->queued, 0);

	mutex_lock(&t->lock);
	if (!t->pe)
		goto unlock;
	if (current->mm != t->mm) {		/* execve 之后地址已无意义 */
		tbp_disable(t);
		goto unlock;
	}
	if (t->stepping) {
		step_end(t);
		goto unlock;
	}
	mutex_unlock(&t->lock);

	bp_report(t->s, &info, t->hit_addr, &t->dead, regs);

	/* 停住期间寄存器可能被 ptrace 改过，所以现在才取指计算 */
	if (get_user(insn, (__le32 __user *)regs->pc) &&
	    mem_read_insn(current->mm, regs->pc, &insn))
		insn = cpu_to_le32(0xd503201f);		/* 取不到就按 NOP 处理 */

	mutex_lock(&t->lock);
	if (t->pe)
		step_begin(t, next_pc(regs, le32_to_cpu(insn)));
unlock:
	mutex_unlock(&t->lock);
	kref_put(&t->ref, tbp_free);
	bp_work_end();
}

/* 模块卸载时调用：此时已没有断点，等残留的 on_work 离开模块代码 */
void bp_drain(void)
{
	while (atomic_read(&inflight))
		msleep(10);
	sym_sync_tasks();
}

/* ---- 安装与移除，均持有 session.lock ---- */

static void tbp_remove(struct tbp *t)
{
	list_del(&t->node);
	mutex_lock(&t->lock);
	sym_bp_unregister(t->pe);	/* 返回后 on_hit 不会再运行 */
	t->pe = NULL;
	if (t->step)
		sym_bp_unregister(t->step);
	t->step = NULL;
	mutex_unlock(&t->lock);
	WRITE_ONCE(t->dead, true);
	wake_up_all(&t->s->stopq);
	kref_put(&t->ref, tbp_free);
}

static int tbp_add(struct session *s, struct bp *b, struct task_struct *task)
{
	struct tbp *t = kzalloc(sizeof(*t), GFP_KERNEL);
	struct perf_event_attr sa;
	struct perf_event *pe;

	if (!t)
		return -ENOMEM;
	kref_init(&t->ref);
	mutex_init(&t->lock);
	init_task_work(&t->work, on_work);
	kref_get(&s->ref);
	t->s = s;
	get_task_struct(task);
	t->task = task;
	mmgrab(b->mm);
	t->mm = b->mm;
	t->attr = b->attr;
	t->id = b->id;
	t->type = b->type;
	t->flags = b->flags;

	/* 注册后可能立刻命中，持锁让 on_work 等到 pe 赋值完成 */
	mutex_lock(&t->lock);
	if (t->type != CTFDBG_BP_X) {
		hw_breakpoint_init(&sa);
		sa.bp_type = HW_BREAKPOINT_X;
		sa.bp_len = HW_BREAKPOINT_LEN_4;
		sa.disabled = 1;
		pe = sym_bp_register(&sa, on_hit, t, task);
		if (IS_ERR(pe))
			goto unlock;
		t->step = pe;
	}
	pe = sym_bp_register(&t->attr, on_hit, t, task);
	if (!IS_ERR(pe)) {
		t->pe = pe;
	} else if (t->step) {
		sym_bp_unregister(t->step);
		t->step = NULL;
	}
unlock:
	mutex_unlock(&t->lock);
	if (IS_ERR(pe)) {
		kref_put(&t->ref, tbp_free);
		return PTR_ERR(pe);
	}
	list_add_tail(&t->node, &b->threads);
	return 0;
}

static bool bp_has_task(struct bp *b, struct task_struct *task)
{
	struct tbp *t;

	list_for_each_entry(t, &b->threads, node)
		if (t->task == task)
			return true;
	return false;
}

/* 给还没装断点的线程装上 */
static int bp_attach_threads(struct session *s, struct bp *b)
{
	struct task_struct *batch[32], *task;
	int pass, i, n, ret = 0;

	/* 安装过程中可能又有新线程，重复扫描直到没有遗漏 */
	for (pass = 0; pass < 256 && !ret; pass++) {
		n = 0;
		rcu_read_lock();
		if (pid_alive(b->leader)) {
			for_each_thread(b->leader, task) {
				if (n == ARRAY_SIZE(batch))
					break;
				if ((task->flags & PF_EXITING) ||
				    READ_ONCE(task->mm) != b->mm ||
				    bp_has_task(b, task))
					continue;
				get_task_struct(task);
				batch[n++] = task;
			}
		}
		rcu_read_unlock();
		if (!n)
			break;
		for (i = 0; i < n; i++) {
			if (!ret)
				ret = tbp_add(s, b, batch[i]);
			if (ret == -ESRCH)	/* 刚好退出 */
				ret = 0;
			put_task_struct(batch[i]);
		}
	}
	return ret;
}

static void bp_free(struct bp *b)
{
	struct tbp *t, *n;

	list_for_each_entry_safe(t, n, &b->threads, node)
		tbp_remove(t);
	mmdrop(b->mm);
	put_task_struct(b->leader);
	kfree(b);
}

static int make_attr(struct ctfdbg_bp *a, struct perf_event_attr *attr)
{
	hw_breakpoint_init(attr);
	attr->bp_addr = untagged_addr(a->addr);
	if (attr->bp_addr >= TASK_SIZE_64)
		return -EINVAL;		/* 只允许用户态地址 */

	if (a->type == CTFDBG_BP_X) {
		if (attr->bp_addr & 3)
			return -EINVAL;
		attr->bp_type = HW_BREAKPOINT_X;
		attr->bp_len = HW_BREAKPOINT_LEN_4;
		return 0;
	}
	if (!a->type || (a->type & ~CTFDBG_BP_RW))
		return -EINVAL;
	if (!a->len || (attr->bp_addr & 7) + a->len > 8)
		return -EINVAL;
	attr->bp_type = (a->type & CTFDBG_BP_R ? HW_BREAKPOINT_R : 0) |
			(a->type & CTFDBG_BP_W ? HW_BREAKPOINT_W : 0);
	attr->bp_len = a->len;
	return 0;
}

int bp_add(struct session *s, struct ctfdbg_bp *a)
{
	struct task_struct *task;
	struct mm_struct *mm;
	struct tbp *t;
	struct bp *b;
	int ret;

	if (a->flags & ~(CTFDBG_BPF_STOP | CTFDBG_BPF_SHADOW))
		return -EINVAL;
	if ((a->flags & CTFDBG_BPF_SHADOW) && a->type != CTFDBG_BP_X)
		return -EINVAL;
	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	INIT_LIST_HEAD(&b->threads);
	b->type = a->type;
	b->flags = a->flags;
	ret = make_attr(a, &b->attr);
	if (ret)
		goto err_free;

	ret = -ESRCH;
	task = task_get_by_pid(a->pid);
	if (!task)
		goto err_free;
	ret = -EINVAL;
	mm = get_task_mm(task);
	if (!mm)
		goto err_task;
	mmgrab(mm);
	b->mm = mm;
	mmput(mm);
	if (mm == current->mm)		/* 自己停住自己就没人能 CONT 了 */
		goto err_mm;
#ifdef CONFIG_COMPAT
	ret = -EOPNOTSUPP;		/* next_pc() 不认识 A32/T32 */
	if (test_tsk_thread_flag(task, TIF_32BIT))
		goto err_mm;
#endif
	if (a->flags & CTFDBG_BPF_SHADOW) {
		mutex_lock(&s->lock);
		a->id = s->next_id + 1;
		a->addr = b->attr.bp_addr;
		a->threads = 0;
		ret = shadow_add(s, a, b->mm);
		if (!ret)
			s->next_id++;
		mutex_unlock(&s->lock);
		goto err_mm;		/* b 只用于参数检查 */
	}
	rcu_read_lock();
	b->leader = task->group_leader;
	get_task_struct(b->leader);
	rcu_read_unlock();
	put_task_struct(task);

	mutex_lock(&s->lock);
	b->id = ++s->next_id;
	ret = bp_attach_threads(s, b);
	if (!ret && list_empty(&b->threads))
		ret = -ESRCH;
	if (ret) {
		bp_free(b);
	} else {
		a->id = b->id;
		a->threads = 0;
		list_for_each_entry(t, &b->threads, node)
			a->threads++;
		list_add_tail(&b->node, &s->bps);
	}
	mutex_unlock(&s->lock);
	return ret;

err_mm:
	mmdrop(b->mm);
err_task:
	put_task_struct(task);
err_free:
	kfree(b);
	return ret;
}

int bp_del(struct session *s, u32 id)
{
	struct bp *b, *n;
	int ret = id ? -ENOENT : 0;

	mutex_lock(&s->lock);
	list_for_each_entry_safe(b, n, &s->bps, node) {
		if (id && b->id != id)
			continue;
		list_del(&b->node);
		bp_free(b);
		ret = 0;
	}
	if (!shadow_del(s, id))
		ret = 0;
	mutex_unlock(&s->lock);
	return ret;
}

int bp_sync(struct session *s)
{
	struct tbp *t, *n;
	struct bp *b;
	int ret = 0, err;

	mutex_lock(&s->lock);
	list_for_each_entry(b, &s->bps, node) {
		list_for_each_entry_safe(t, n, &b->threads, node)
			if (READ_ONCE(t->task->exit_state))
				tbp_remove(t);
		err = bp_attach_threads(s, b);
		if (err)
			ret = err;
	}
	shadow_sync(s);
	mutex_unlock(&s->lock);
	return ret;
}

int bp_cont(struct session *s, pid_t tid)
{
	int ret = tid ? -ESRCH : 0;
	struct waiter *w;

	spin_lock(&s->stop_lock);
	list_for_each_entry(w, &s->stopped, node) {
		if (tid && w->tid != tid)
			continue;
		WRITE_ONCE(w->go, true);
		ret = 0;
	}
	spin_unlock(&s->stop_lock);
	wake_up_all(&s->stopq);
	return ret;
}
