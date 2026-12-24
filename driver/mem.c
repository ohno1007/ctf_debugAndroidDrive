// SPDX-License-Identifier: GPL-2.0
/* 内存布局、页表遍历、物理页只读访问 */
#include <linux/dcache.h>
#include <linux/pid.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/memory.h>
#include <asm/pgtable.h>

#include "ctfdbg.h"
#include <linux/mm_inline.h>	/* 旧内核中它依赖 mm.h 先被包含 */

#define MAPS_BATCH 64

struct task_struct *task_get_by_pid(pid_t pid)
{
	struct pid *p = find_get_pid(pid);
	struct task_struct *task;

	if (!p)
		return NULL;
	task = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	return task;
}

static struct mm_struct *mm_get_by_pid(pid_t pid)
{
	struct task_struct *task = task_get_by_pid(pid);
	struct mm_struct *mm;

	if (!task)
		return ERR_PTR(-ESRCH);
	mm = get_task_mm(task);		/* 内核线程返回 NULL */
	put_task_struct(task);
	return mm ? mm : ERR_PTR(-EINVAL);
}

/* ---- 内存布局 ---- */

static void vma_name(struct vm_area_struct *vma, char *out, char *tmp)
{
	struct mm_struct *mm = vma->vm_mm;
	const char *name = NULL;

	if (vma->vm_file) {
		size_t len;

		name = d_path(&vma->vm_file->f_path, tmp, PAGE_SIZE);
		if (IS_ERR(name))
			name = "?";
		len = strlen(name);
		if (len >= CTFDBG_NAME_LEN)
			name += len - (CTFDBG_NAME_LEN - 1);
	} else if (vma->vm_ops && vma->vm_ops->name) {
		name = vma->vm_ops->name(vma);		/* [vdso] [vvar] */
	}
	if (!name) {
		if (vma->vm_start <= mm->brk && vma->vm_end >= mm->start_brk)
			name = "[heap]";
		else if (vma->vm_start <= mm->start_stack &&
			 vma->vm_end >= mm->start_stack)
			name = "[stack]";
	}
#if defined(CONFIG_ANON_VMA_NAME) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	if (!name) {
		struct anon_vma_name *an = anon_vma_name(vma);

		if (an) {
			snprintf(out, CTFDBG_NAME_LEN, "[anon:%s]", an->name);
			return;
		}
	}
#endif
	strscpy(out, name ? name : "", CTFDBG_NAME_LEN);
}

static void fill_vma(struct ctfdbg_vma *v, struct vm_area_struct *vma, char *tmp)
{
	unsigned long f = vma->vm_flags;

	memset(v, 0, sizeof(*v));
	v->start = vma->vm_start;
	v->end = vma->vm_end;
	v->vm_flags = f;
	v->prot = (f & VM_READ ? CTFDBG_PROT_R : 0) |
		  (f & VM_WRITE ? CTFDBG_PROT_W : 0) |
		  (f & VM_EXEC ? CTFDBG_PROT_X : 0) |
		  (f & VM_MAYSHARE ? CTFDBG_PROT_SHARED : 0);
	if (vma->vm_file) {
		v->offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
		v->inode = file_inode(vma->vm_file)->i_ino;
	}
	vma_name(vma, v->name, tmp);
}

int mem_maps(struct ctfdbg_maps *a)
{
	struct ctfdbg_vma __user *ubuf = u64_to_user_ptr(a->vmas);
	unsigned long pos = a->cursor;
	struct ctfdbg_vma *batch;
	struct mm_struct *mm;
	u32 done = 0;
	char *tmp;
	int ret = 0;

	mm = mm_get_by_pid(a->pid);
	if (IS_ERR(mm))
		return PTR_ERR(mm);

	batch = kvmalloc_array(MAPS_BATCH, sizeof(*batch), GFP_KERNEL);
	tmp = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!batch || !tmp) {
		ret = -ENOMEM;
		goto out;
	}

	while (done < a->count) {
		u32 want = min_t(u32, a->count - done, MAPS_BATCH), n = 0;

		if (sym_mmap_read_lock_killable(mm)) {
			ret = -EINTR;
			goto out;
		}
		while (n < want) {
			struct vm_area_struct *vma = find_vma(mm, pos);

			if (!vma)
				break;
			fill_vma(&batch[n++], vma, tmp);
			pos = vma->vm_end;
		}
		mmap_read_unlock(mm);

		/* 解锁后再拷贝：目标可能就是自己，缺页会再次拿 mmap_lock */
		if (n && copy_to_user(ubuf + done, batch, n * sizeof(*batch))) {
			ret = -EFAULT;
			goto out;
		}
		done += n;
		if (n < want)
			break;
		cond_resched();
	}
	a->count = done;
	a->cursor = pos;
out:
	kfree(tmp);
	kvfree(batch);
	mmput(mm);
	return ret;
}

int mem_mm(struct ctfdbg_mm *a)
{
	struct mm_struct *mm = mm_get_by_pid(a->pid);

	if (IS_ERR(mm))
		return PTR_ERR(mm);
	if (sym_mmap_read_lock_killable(mm)) {
		mmput(mm);
		return -EINTR;
	}
	a->map_count = mm->map_count;
	a->start_code = mm->start_code;
	a->end_code = mm->end_code;
	a->start_data = mm->start_data;
	a->end_data = mm->end_data;
	a->start_brk = mm->start_brk;
	a->brk = mm->brk;
	a->start_stack = mm->start_stack;
	a->arg_start = mm->arg_start;
	a->arg_end = mm->arg_end;
	a->env_start = mm->env_start;
	a->env_end = mm->env_end;
	a->mmap_base = mm->mmap_base;
	a->task_size = mm->task_size;
	mmap_read_unlock(mm);
	mmput(mm);
	return 0;
}

/* ---- 页表遍历 ---- */

struct walk {
	unsigned long pfn;	/* 目标地址所在的 4K(PAGE_SIZE) 页 */
	unsigned long size;	/* 映射粒度 */
	u64 entry;
};

/* 调用者持有 mmap 读锁和 rcu_read_lock，且 va 在某个 VMA 内 */
static int walk_locked(struct mm_struct *mm, unsigned long va, struct walk *w)
{
	pgd_t *pgdp = pgd_offset(mm, va);
	p4d_t *p4dp;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t pte;

	if (pgd_none(READ_ONCE(*pgdp)))
		return -ENXIO;
	p4dp = p4d_offset(pgdp, va);
	if (p4d_none(READ_ONCE(*p4dp)))
		return -ENXIO;

	pudp = pud_offset(p4dp, va);
	pud = READ_ONCE(*pudp);
	if (!pud_present(pud))
		return -ENXIO;
	if (pud_leaf(pud)) {
		w->size = PUD_SIZE;
		w->entry = pud_val(pud);
		w->pfn = pud_pfn(pud) + ((va & ~PUD_MASK) >> PAGE_SHIFT);
		return 0;
	}

	pmdp = pmd_offset(pudp, va);
	pmd = READ_ONCE(*pmdp);
	if (!pmd_present(pmd))
		return -ENXIO;
	if (pmd_leaf(pmd)) {
		w->size = PMD_SIZE;
		w->entry = pmd_val(pmd);
		w->pfn = pmd_pfn(pmd) + ((va & ~PMD_MASK) >> PAGE_SHIFT);
		return 0;
	}

	pte = READ_ONCE(*pte_offset_kernel(&pmd, va));
	if (!pte_present(pte))		/* 未分配或已换出(zram) */
		return -ENXIO;
	w->size = pte_val(pte) & PTE_CONT ? CONT_PTE_SIZE : PAGE_SIZE;
	w->entry = pte_val(pte);
	w->pfn = pte_pfn(pte);
	return 0;
}

/* pfn 是带线性映射的系统内存；设备内存和 no-map 保留区返回 false */
bool pfn_is_ram(unsigned long pfn)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
	return pfn_valid(pfn) && pfn_is_map_memory(pfn);
#else
	return pfn_valid(pfn);	/* 旧版 arm64 实现已包含 memblock 检查 */
#endif
}

/* pagep 非空时额外取得页引用，保证解锁后该页不会被回收挪用 */
static int walk_user(struct mm_struct *mm, unsigned long va, struct walk *w,
		     struct page **pagep)
{
	struct vm_area_struct *vma;
	struct page *head;
	struct walk again;
	struct page *orig;
	int ret;

	if (sym_mmap_read_lock_killable(mm))
		return -EINTR;
	vma = find_vma(mm, va);
	if (!vma || va < vma->vm_start) {
		ret = -EFAULT;
		goto unlock;
	}

	/* 影子页断点生效时页表指向副本，读取方要的是原页 */
	orig = shadow_orig_page(mm, va);
	if (orig) {
		w->pfn = page_to_pfn(orig);
		w->size = PAGE_SIZE;
		w->entry = 0;
		if (pagep)
			*pagep = orig;
		else
			put_page(orig);
		ret = 0;
		goto unlock;
	}

	rcu_read_lock();
	ret = walk_locked(mm, va, w);
	if (ret || !pagep)
		goto unlock_rcu;

	ret = -EIO;
	if ((vma->vm_flags & VM_IO) || !pfn_is_ram(w->pfn))
		goto unlock_rcu;

	/* 与 GUP-fast 相同：先取引用，再确认映射没变 */
	ret = -EAGAIN;
	*pagep = pfn_to_page(w->pfn);
	head = compound_head(*pagep);
	if (!get_page_unless_zero(head))
		goto unlock_rcu;
	if (walk_locked(mm, va, &again) || again.pfn != w->pfn ||
	    compound_head(*pagep) != head) {
		rcu_read_unlock();
		put_page(head);
		goto unlock;
	}
	ret = 0;
unlock_rcu:
	rcu_read_unlock();
unlock:
	mmap_read_unlock(mm);
	return ret;
}

int mem_vtop(struct ctfdbg_vtop *a)
{
	unsigned long va = untagged_addr(a->vaddr);
	struct mm_struct *mm = mm_get_by_pid(a->pid);
	struct walk w;
	int ret;

	if (IS_ERR(mm))
		return PTR_ERR(mm);
	ret = walk_user(mm, va, &w, NULL);
	mmput(mm);
	if (ret)
		return ret;

	a->paddr = ((u64)w.pfn << PAGE_SHIFT) | offset_in_page(va);
	a->map_size = w.size;
	a->entry = w.entry;
	if (!w.entry) {		/* 影子页：代码页的权限按 r-x 报告 */
		a->prot = CTFDBG_PROT_R | CTFDBG_PROT_X;
		return 0;
	}
	/* 块映射与页映射的属性位位置相同 */
	a->prot = (w.entry & PTE_USER ? CTFDBG_PROT_R : 0) |
		  (w.entry & PTE_WRITE ? CTFDBG_PROT_W : 0) |
		  (w.entry & PTE_UXN ? 0 : CTFDBG_PROT_X);
	return 0;
}

/* ---- 只读访问 ---- */

static int read_chunk(struct mm_struct *mm, u64 addr, void *bounce, size_t n)
{
	struct page *page;
	struct walk w;
	int ret, tries = 3;

	if (!mm) {
		if (addr >> PHYS_MASK_SHIFT || !pfn_is_ram(addr >> PAGE_SHIFT))
			return -EIO;
		/* nofault：该页可能已从线性映射移除(secretmem 等) */
		return sym_copy_nofault(bounce, phys_to_virt(addr), n) ?
			-EFAULT : 0;
	}

	do {
		ret = walk_user(mm, addr, &w, &page);
	} while (ret == -EAGAIN && --tries);
	if (ret)
		return ret;
	if (sym_copy_nofault(bounce, page_address(page) + offset_in_page(addr), n))
		ret = -EFAULT;
	put_page(page);
	return ret;
}

static int do_read(struct mm_struct *mm, struct ctfdbg_read *a)
{
	char __user *ubuf = u64_to_user_ptr(a->buf);
	void *bounce;
	int ret = 0;

	a->done = 0;
	if (a->addr + a->size < a->addr)
		return -EINVAL;
	bounce = (void *)__get_free_page(GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;

	while (a->done < a->size) {
		u64 addr = a->addr + a->done;
		size_t n = min_t(u64, a->size - a->done,
				 PAGE_SIZE - offset_in_page(addr));

		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		ret = read_chunk(mm, addr, bounce, n);
		if (ret)
			break;
		if (copy_to_user(ubuf + a->done, bounce, n)) {
			ret = -EFAULT;
			break;
		}
		a->done += n;
		cond_resched();
	}
	free_page((unsigned long)bounce);
	return a->done ? 0 : ret;
}

/* 只可执行(XOM)的代码页用 get_user 读不到，从物理页取指 */
int mem_read_insn(struct mm_struct *mm, unsigned long pc, __le32 *insn)
{
	return read_chunk(mm, pc, insn, sizeof(*insn));
}

int mem_read(struct ctfdbg_read *a)
{
	struct mm_struct *mm = mm_get_by_pid(a->pid);
	int ret;

	if (IS_ERR(mm))
		return PTR_ERR(mm);
	a->addr = untagged_addr(a->addr);
	ret = do_read(mm, a);
	mmput(mm);
	return ret;
}

int mem_read_phys(struct ctfdbg_read *a)
{
	return do_read(NULL, a);
}
