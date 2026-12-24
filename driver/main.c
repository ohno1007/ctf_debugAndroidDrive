// SPDX-License-Identifier: GPL-2.0
/* /dev/ctfdbg：每次 open 是一个独立会话，close 时自动移除断点并放行线程 */
#include <linux/capability.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/sysreg.h>

#include "ctfdbg.h"

static void session_free(struct kref *ref)
{
	struct session *s = container_of(ref, struct session, ref);

	kvfree(s->ring);
	kfree(s);
}

void session_put(struct session *s)
{
	kref_put(&s->ref, session_free);
}

/* 缓冲区满时丢弃新事件并返回 false */
bool session_push(struct session *s, struct ctfdbg_event *ev)
{
	bool ok;

	spin_lock(&s->ring_lock);
	ok = s->head - s->tail < RING_SIZE;
	if (ok) {
		ev->seq = ++s->seq;
		ev->lost = s->lost;
		s->ring[s->head++ % RING_SIZE] = *ev;
	} else {
		s->lost++;
	}
	spin_unlock(&s->ring_lock);
	if (ok)
		wake_up_interruptible(&s->readq);
	return ok;
}

static bool session_pop(struct session *s, struct ctfdbg_event *ev)
{
	bool ok;

	spin_lock(&s->ring_lock);
	ok = s->head != s->tail;
	if (ok)
		*ev = s->ring[s->tail++ % RING_SIZE];
	spin_unlock(&s->ring_lock);
	return ok;
}

static int ctfdbg_open(struct inode *inode, struct file *file)
{
	struct session *s;

	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	s->ring = kvcalloc(RING_SIZE, sizeof(*s->ring), GFP_KERNEL);
	if (!s->ring) {
		kfree(s);
		return -ENOMEM;
	}
	kref_init(&s->ref);
	mutex_init(&s->lock);
	INIT_LIST_HEAD(&s->bps);
	init_waitqueue_head(&s->readq);
	init_waitqueue_head(&s->stopq);
	spin_lock_init(&s->ring_lock);
	spin_lock_init(&s->stop_lock);
	INIT_LIST_HEAD(&s->stopped);
	file->private_data = s;
	return 0;
}

static int ctfdbg_release(struct inode *inode, struct file *file)
{
	struct session *s = file->private_data;

	bp_del(s, 0);
	shadow_release();
	session_put(s);
	return 0;
}

static ssize_t ctfdbg_read(struct file *file, char __user *buf, size_t len,
			   loff_t *off)
{
	struct session *s = file->private_data;
	struct ctfdbg_event ev;
	size_t done = 0;

	if (len < sizeof(ev))
		return -EINVAL;
	while (len - done >= sizeof(ev)) {
		if (session_pop(s, &ev)) {
			if (copy_to_user(buf + done, &ev, sizeof(ev)))
				return done ? done : -EFAULT;
			done += sizeof(ev);
			continue;
		}
		if (done)
			break;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (wait_event_interruptible(s->readq, READ_ONCE(s->head) !=
						       READ_ONCE(s->tail)))
			return -ERESTARTSYS;
	}
	return done;
}

static __poll_t ctfdbg_poll(struct file *file, poll_table *wait)
{
	struct session *s = file->private_data;

	poll_wait(file, &s->readq, wait);
	return READ_ONCE(s->head) != READ_ONCE(s->tail) ?
		EPOLLIN | EPOLLRDNORM : 0;
}

static void get_info(struct ctfdbg_info *info)
{
	u64 dfr0 = read_sysreg(id_aa64dfr0_el1);

	info->abi_version = CTFDBG_ABI_VERSION;
	info->page_size = PAGE_SIZE;
	info->num_brps = ((dfr0 >> 12) & 0xf) + 1;
	info->num_wrps = ((dfr0 >> 20) & 0xf) + 1;
}

static long ctfdbg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct session *s = file->private_data;
	void __user *uarg = (void __user *)arg;
	union {
		struct ctfdbg_info info;
		struct ctfdbg_maps maps;
		struct ctfdbg_mm mm;
		struct ctfdbg_vtop vtop;
		struct ctfdbg_read read;
		struct ctfdbg_bp bp;
		__u32 id;
		__s32 tid;
	} u;
	long ret = 0;

	memset(&u, 0, sizeof(u));
	if (_IOC_TYPE(cmd) != CTFDBG_IOC || _IOC_SIZE(cmd) > sizeof(u))
		return -ENOTTY;
	if ((_IOC_DIR(cmd) & _IOC_WRITE) &&
	    copy_from_user(&u, uarg, _IOC_SIZE(cmd)))
		return -EFAULT;

	switch (cmd) {
	case CTFDBG_GET_INFO:
		get_info(&u.info);
		break;
	case CTFDBG_GET_MAPS:
		ret = mem_maps(&u.maps);
		break;
	case CTFDBG_GET_MM:
		ret = mem_mm(&u.mm);
		break;
	case CTFDBG_VTOP:
		ret = mem_vtop(&u.vtop);
		break;
	case CTFDBG_READ_MEM:
		ret = mem_read(&u.read);
		break;
	case CTFDBG_READ_PHYS:
		ret = mem_read_phys(&u.read);
		break;
	case CTFDBG_BP_ADD:
		ret = bp_add(s, &u.bp);
		break;
	case CTFDBG_BP_DEL:
		ret = bp_del(s, u.id);
		break;
	case CTFDBG_BP_SYNC:
		ret = bp_sync(s);
		break;
	case CTFDBG_CONT:
		ret = bp_cont(s, u.tid);
		break;
	default:
		return -ENOTTY;
	}

	if (!ret && (_IOC_DIR(cmd) & _IOC_READ) &&
	    copy_to_user(uarg, &u, _IOC_SIZE(cmd)))
		return -EFAULT;
	return ret;
}

static const struct file_operations ctfdbg_fops = {
	.owner = THIS_MODULE,
	.open = ctfdbg_open,
	.release = ctfdbg_release,
	.read = ctfdbg_read,
	.poll = ctfdbg_poll,
	.unlocked_ioctl = ctfdbg_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice ctfdbg_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "ctfdbg",
	.fops = &ctfdbg_fops,
	.mode = 0600,
};

static int __init ctfdbg_init(void)
{
	int ret = sym_init();

	return ret ? ret : misc_register(&ctfdbg_misc);
}

static void __exit ctfdbg_exit(void)
{
	misc_deregister(&ctfdbg_misc);
	bp_drain();
}

module_init(ctfdbg_init);
module_exit(ctfdbg_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CTF reverse engineering helper: hw breakpoints, read-only memory, maps");
