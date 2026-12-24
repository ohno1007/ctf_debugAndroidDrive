// SPDX-License-Identifier: GPL-2.0
/* 断点公共部分：参数检查、事件上报、停住与放行。实现见 shadow.c 和 hwbp.c */
#include <linux/delay.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <asm/ptrace.h>

#include "ctfdbg.h"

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

/* 条件是否成立。skipped 是该断点已被 skip 吃掉的命中数 */
bool bp_filter(const struct ctfdbg_bp *bp, atomic_t *skipped,
	       struct pt_regs *regs)
{
	u32 i;

	if (bp->tid && bp->tid != task_pid_nr(current))
		return false;
	for (i = 0; i < bp->ncond; i++) {
		const struct ctfdbg_cond *c = &bp->cond[i];
		u64 v = c->reg < 31 ? regs->regs[c->reg] :
			c->reg == CTFDBG_REG_SP ? regs->sp : regs->pc;
		bool ok;

		switch (c->op) {
		case CTFDBG_CMP_EQ: ok = v == c->value; break;
		case CTFDBG_CMP_NE: ok = v != c->value; break;
		case CTFDBG_CMP_LT: ok = v < c->value; break;
		case CTFDBG_CMP_LE: ok = v <= c->value; break;
		case CTFDBG_CMP_GT: ok = v > c->value; break;
		case CTFDBG_CMP_GE: ok = v >= c->value; break;
		default: ok = v & c->value; break;
		}
		if (!ok)
			return false;
	}
	return !bp->skip || !atomic_add_unless(skipped, 1, bp->skip);
}

/* 按要求读内存和调用栈。读不到就留空 */
static void capture(const struct ctfdbg_bp *bp, struct pt_regs *regs,
		    struct ctfdbg_event *ev)
{
	u64 fp = regs->regs[29], frame[2];
	int i;

	for (i = 0; i < CTFDBG_MAX_CAP; i++) {
		const struct ctfdbg_capture *c = &bp->cap[i];

		if (!c->len)
			continue;
		ev->cap[i].addr = (c->reg == CTFDBG_REG_SP ? regs->sp :
				   regs->regs[c->reg]) + c->offset;
		if (!copy_from_user(ev->cap[i].data,
				    (void __user *)ev->cap[i].addr, c->len))
			ev->cap[i].len = c->len;
	}
	if (!(bp->flags & CTFDBG_BPF_BACKTRACE))
		return;
	ev->bt[ev->bt_len++] = regs->regs[30] & (TASK_SIZE_64 - 1);
	while (ev->bt_len < CTFDBG_BT_MAX && fp && !(fp & 7) &&
	       !copy_from_user(frame, (void __user *)fp, sizeof(frame))) {
		ev->bt[ev->bt_len++] = frame[1] & (TASK_SIZE_64 - 1);
		if (frame[0] <= fp)
			break;		/* 栈帧必须向高地址走 */
		fp = frame[0];
	}
}

/* 在命中线程的上下文中发布事件；带 STOP 标志时停到 CONT、断点移除或被杀 */
void bp_report(struct session *s, const struct ctfdbg_bp *bp, u64 hit_addr,
	       const bool *dead, struct pt_regs *regs)
{
	struct waiter w = { .tid = task_pid_nr(current) };
	struct ctfdbg_event ev;

	memset(&ev, 0, sizeof(ev));	/* 会原样映射给用户态，不能留下栈上的内容 */
	ev.time_ns = ktime_get_ns();
	ev.hit_addr = hit_addr;
	ev.sp = regs->sp;
	ev.pc = regs->pc;
	ev.pstate = regs->pstate;
	ev.bp_id = bp->id;
	ev.type = bp->type;
	ev.tgid = task_tgid_nr(current);
	ev.tid = w.tid;
	ev.stopped = !!(bp->flags & CTFDBG_BPF_STOP);
	memcpy(ev.regs, regs->regs, sizeof(ev.regs));
	memcpy(ev.comm, current->comm, sizeof(ev.comm));
	ev.comm[sizeof(ev.comm) - 1] = 0;
	capture(bp, regs, &ev);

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

/* 模块卸载时调用：此时已没有断点，等残留的 task_work 回调 离开模块代码 */
void bp_drain(void)
{
	while (atomic_read(&inflight))
		msleep(10);
	sym_sync_tasks();
}

/* 检查参数，并去掉地址上的标签 */
static int check_args(struct ctfdbg_bp *a)
{
	u32 i;

	if ((a->flags & ~(CTFDBG_BPF_STOP | CTFDBG_BPF_SHADOW |
			  CTFDBG_BPF_BACKTRACE)) ||
	    a->ncond > CTFDBG_MAX_COND || a->tid < 0)
		return -EINVAL;
	for (i = 0; i < a->ncond; i++)
		if (a->cond[i].reg > CTFDBG_REG_PC ||
		    a->cond[i].op > CTFDBG_CMP_AND)
			return -EINVAL;
	for (i = 0; i < CTFDBG_MAX_CAP; i++)
		if (a->cap[i].reg > CTFDBG_REG_SP ||
		    a->cap[i].len > CTFDBG_CAP_LEN)
			return -EINVAL;
	a->addr = untagged_addr(a->addr);
	if (a->addr >= TASK_SIZE_64)
		return -EINVAL;		/* 只允许用户态地址 */
	if (a->type == CTFDBG_BP_X)
		return a->addr & 3 ? -EINVAL : 0;
	if (!a->type || (a->type & ~CTFDBG_BP_RW) ||
	    (a->flags & CTFDBG_BPF_SHADOW))
		return -EINVAL;
	return !a->len || a->len > 8 || (a->addr & 7) + a->len > 8 ? -EINVAL : 0;
}

int bp_add(struct session *s, struct ctfdbg_bp *a)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	ret = check_args(a);
	if (ret)
		return ret;
	task = task_get_by_pid(a->pid);
	if (!task)
		return -ESRCH;
	ret = -EINVAL;
	mm = get_task_mm(task);
	if (!mm)
		goto out_task;
	mmgrab(mm);
	mmput(mm);
	if (mm == current->mm)		/* 自己停住自己就没人能 CONT 了 */
		goto out_mm;
#ifdef CONFIG_COMPAT
	ret = -EOPNOTSUPP;		/* insn.c 不认识 A32/T32 */
	if (test_tsk_thread_flag(task, TIF_32BIT))
		goto out_mm;
#endif
	mutex_lock(&s->lock);
	a->id = s->next_id + 1;
	ret = shadow_add(s, a, mm);
	if (!ret)
		s->next_id++;
	mutex_unlock(&s->lock);
out_mm:
	mmdrop(mm);
out_task:
	put_task_struct(task);
	return ret;
}

int bp_del(struct session *s, u32 id)
{
	int ret;

	mutex_lock(&s->lock);
	ret = shadow_del(s, id);
	mutex_unlock(&s->lock);
	return id ? ret : 0;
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
