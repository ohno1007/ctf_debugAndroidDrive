/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* ctfdbg 内核/用户态共用接口 */
#ifndef CTFDBG_UAPI_H
#define CTFDBG_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define CTFDBG_DEV		"/dev/ctfdbg"
#define CTFDBG_ABI_VERSION	3

struct ctfdbg_info {
	__u32 abi_version;
	__u32 page_size;
	__u32 num_brps;		/* 硬件执行断点槽数 */
	__u32 num_wrps;		/* 硬件观察点槽数 */
	__u32 ring_bytes;	/* 事件缓冲的 mmap 长度 */
	__u32 flags;		/* CTFDBG_INFO_* */
};

/* ---- 内存布局 ---- */
#define CTFDBG_PROT_R		0x1
#define CTFDBG_PROT_W		0x2
#define CTFDBG_PROT_X		0x4
#define CTFDBG_PROT_SHARED	0x8

#define CTFDBG_NAME_LEN		256

struct ctfdbg_vma {
	__aligned_u64 start;
	__aligned_u64 end;
	__aligned_u64 offset;	/* 文件内偏移(字节)，匿名映射为 0 */
	__aligned_u64 inode;
	__aligned_u64 vm_flags;	/* 内核原始 vm_flags，位定义随内核版本变化 */
	__u32 prot;		/* CTFDBG_PROT_* */
	__u32 reserved;
	char name[CTFDBG_NAME_LEN];	/* 过长时保留尾部 */
};

/* 从 cursor 开始取最多 count 个；返回的 count 为 0 表示结束 */
struct ctfdbg_maps {
	__s32 pid;
	__u32 count;		/* in: vmas 容量；out: 实际个数 */
	__aligned_u64 cursor;	/* in/out: 起始地址，首次填 0 */
	__aligned_u64 vmas;	/* struct ctfdbg_vma * */
};

struct ctfdbg_mm {
	__s32 pid;
	__u32 map_count;
	__aligned_u64 start_code, end_code;
	__aligned_u64 start_data, end_data;
	__aligned_u64 start_brk, brk;
	__aligned_u64 start_stack;
	__aligned_u64 arg_start, arg_end;
	__aligned_u64 env_start, env_end;
	__aligned_u64 mmap_base;
	__aligned_u64 task_size;
};

/* ---- 物理页(只读) ---- */
struct ctfdbg_vtop {
	__s32 pid;
	__u32 prot;		/* out: 页表项的权限，可能与 VMA 不同 */
	__aligned_u64 vaddr;
	__aligned_u64 paddr;	/* out: 含页内偏移 */
	__aligned_u64 map_size;	/* out: 该级页表映射大小 4K/64K/2M/1G... */
	__aligned_u64 entry;	/* out: 原始页表项；该页有影子页断点时为 0 */
};

/*
 * READ_MEM : addr 是 pid 的虚拟地址，走页表定位物理页后读取
 * READ_PHYS: addr 是物理地址，忽略 pid，只允许系统内存
 * 不触发缺页。遇到第一个不可读的页即停止，done 为已读字节数；
 * 一个字节都没读到时返回错误。
 */
struct ctfdbg_read {
	__s32 pid;
	__u32 reserved;
	__aligned_u64 addr;
	__aligned_u64 size;
	__aligned_u64 buf;
	__aligned_u64 done;
};

/* ---- 断点 ----
 * 执行断点有两种，都不经过 perf，自动覆盖进程的所有线程：
 *   SHADOW  影子页断点：取指走带 BRK 的副本，数据读取走原页。不占硬件寄存器，
 *           数量不限，不能下在 svc 等指令上(EOPNOTSUPP)
 *   默认    CPU 的执行断点寄存器，每个进程最多 num_brps 个
 * 观察点使用 CPU 的观察点寄存器，在访问发生之前上报，每个进程最多 num_wrps 个。
 * 寄存器不够时 BP_ADD 返回 ENOSPC。
 */
#define CTFDBG_BP_R		0x1
#define CTFDBG_BP_W		0x2
#define CTFDBG_BP_RW		0x3
#define CTFDBG_BP_X		0x4

#define CTFDBG_BPF_STOP		0x1	/* 命中后停住线程，直到 CONT */
#define CTFDBG_BPF_SHADOW	0x2	/* 影子页断点，仅限 CTFDBG_BP_X */
#define CTFDBG_BPF_BACKTRACE	0x4	/* 事件里带上按帧指针回溯的调用栈 */

/* 条件：全部成立才算命中，不成立时既不上报也不停住 */
#define CTFDBG_REG_SP		31
#define CTFDBG_REG_PC		32

#define CTFDBG_CMP_EQ		0
#define CTFDBG_CMP_NE		1
#define CTFDBG_CMP_LT		2	/* 以下四个按无符号数比较 */
#define CTFDBG_CMP_LE		3
#define CTFDBG_CMP_GT		4
#define CTFDBG_CMP_GE		5
#define CTFDBG_CMP_AND		6	/* (reg & value) != 0 */

struct ctfdbg_cond {
	__u8 reg;		/* 0..30、CTFDBG_REG_SP、CTFDBG_REG_PC */
	__u8 op;		/* CTFDBG_CMP_* */
	__u8 reserved[6];
	__aligned_u64 value;
};

/* 命中时顺手读一段内存放进事件：[reg + offset, +len) */
struct ctfdbg_capture {
	__u8 reg;		/* 0..30 或 CTFDBG_REG_SP */
	__u8 len;		/* 0 为不用，最大 CTFDBG_CAP_LEN */
	__u16 reserved;
	__s32 offset;
};

#define CTFDBG_MAX_COND		4
#define CTFDBG_MAX_CAP		2
#define CTFDBG_CAP_LEN		64
#define CTFDBG_BT_MAX		16

struct ctfdbg_bp {
	__s32 pid;		/* 进程内任一线程，作用于所有线程 */
	__u32 type;		/* CTFDBG_BP_* */
	__aligned_u64 addr;
	__u32 len;		/* 执行断点固定为 4；观察点 1..8，不可跨 8 字节 */
	__u32 flags;		/* CTFDBG_BPF_* */
	__u32 id;		/* out */
	__s32 tid;		/* 非 0：只在该线程上算命中 */
	__u32 skip;		/* 忽略前 skip 次满足条件的命中 */
	__u32 ncond;
	struct ctfdbg_cond cond[CTFDBG_MAX_COND];
	struct ctfdbg_capture cap[CTFDBG_MAX_CAP];
};

struct ctfdbg_event {
	__aligned_u64 seq;
	__aligned_u64 time_ns;	/* CLOCK_MONOTONIC */
	__aligned_u64 hit_addr;	/* 执行断点为 pc，观察点为被访问地址 */
	__aligned_u64 lost;	/* 到此为止因缓冲区满丢弃的事件总数 */
	__aligned_u64 regs[31];
	__aligned_u64 sp;
	__aligned_u64 pc;
	__aligned_u64 pstate;
	__u32 bp_id;
	__u32 type;
	__s32 tgid;
	__s32 tid;
	__u32 stopped;		/* 1: 线程正停住等待 CONT */
	__u32 bt_len;
	char comm[16];
	/* bt[0] 是 x30，其后是各级返回地址，均已去掉 PAC */
	__aligned_u64 bt[CTFDBG_BT_MAX];
	struct {
		__aligned_u64 addr;
		__u32 len;	/* 0: 未采集或读取失败 */
		__u32 reserved;
		__u8 data[CTFDBG_CAP_LEN];
	} cap[CTFDBG_MAX_CAP];
};

/*
 * 取事件有两种方式，同一会话只应使用一种：
 *   read()  每次返回整数个 struct ctfdbg_event，fd 支持 poll
 *   mmap()  以 PROT_READ|PROT_WRITE、MAP_SHARED 映射 ring_bytes 字节，开头是下面
 *           的结构。head != tail 时，第 (tail % size) 个事件有效，读完后把 tail
 *           加 1 写回。poll 仍可用于等待
 */
struct ctfdbg_ring {
	__u32 size;		/* 事件个数，2 的幂 */
	__u32 event_size;
	__u32 data_off;		/* 事件数组相对映射起点的偏移 */
	__u32 reserved;
	__aligned_u64 head;	/* 驱动写 */
	__aligned_u64 tail;	/* 用户写 */
	__aligned_u64 lost;
};

struct ctfdbg_bp_stat {
	__u32 id;
	__u32 reserved;
	__aligned_u64 hits;	/* 触发次数，含条件不成立的 */
	__aligned_u64 reported;	/* 其中上报了的 */
	/*
	 * 硬件断点和观察点：线程上 CPU 时因调试寄存器被目标自己占满而没能装上
	 * 的次数。非 0 说明有命中被漏掉
	 */
	__aligned_u64 unarmed;
};

/*
 * 计时补偿：目标读 CNTVCT_EL0(含 vDSO 里的 clock_gettime)时，扣掉该线程花在断点
 * 处理上的时间。按进程开关，会话关闭时自动关闭。
 */
struct ctfdbg_timing {
	__s32 pid;
	__u32 enable;
	/* 一次陷入内核再返回的开销估计，单位是计数器的 tick；量不到的部分靠它补 */
	__aligned_u64 trap_ticks;
};

#define CTFDBG_IOC		0xCD
#define CTFDBG_GET_INFO		_IOR(CTFDBG_IOC, 0, struct ctfdbg_info)
#define CTFDBG_GET_MAPS		_IOWR(CTFDBG_IOC, 1, struct ctfdbg_maps)
#define CTFDBG_GET_MM		_IOWR(CTFDBG_IOC, 2, struct ctfdbg_mm)
#define CTFDBG_VTOP		_IOWR(CTFDBG_IOC, 3, struct ctfdbg_vtop)
#define CTFDBG_READ_MEM		_IOWR(CTFDBG_IOC, 4, struct ctfdbg_read)
#define CTFDBG_READ_PHYS	_IOWR(CTFDBG_IOC, 5, struct ctfdbg_read)
#define CTFDBG_BP_ADD		_IOWR(CTFDBG_IOC, 6, struct ctfdbg_bp)
#define CTFDBG_BP_DEL		_IOW(CTFDBG_IOC, 7, __u32)	/* id，0 = 全部 */
#define CTFDBG_BP_SYNC		_IO(CTFDBG_IOC, 8)		/* 重装失效的影子页 */
#define CTFDBG_CONT		_IOW(CTFDBG_IOC, 9, __s32)	/* tid，0 = 全部 */
#define CTFDBG_BP_STAT		_IOWR(CTFDBG_IOC, 10, struct ctfdbg_bp_stat)
#define CTFDBG_SET_TIMING	_IOW(CTFDBG_IOC, 11, struct ctfdbg_timing)

#endif
