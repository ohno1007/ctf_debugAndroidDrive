// SPDX-License-Identifier: GPL-2.0
/* 在 QEMU 里作为 /init 运行：加载驱动、逐项测试、关机 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <elf.h>
#include <ucontext.h>
#include <unistd.h>

#include "../driver/ctfdbg_uapi.h"

static int fd, fails;
static int xflags;			/* 执行断点用哪种实现 */
static const char *kind = "硬件";
static double now_s(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}
#define CHECK(c, ...) do { \
	int ok_ = !!(c); \
	printf("%s: ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("  @%.1fs\n", now_s()); \
	if (!ok_) fails++; } while (0)

/* 与子进程共享 */
struct shared {
	volatile int go, done, tid2;
	volatile uint64_t counter, result;
};
int main(int argc, char **argv);
static struct shared *sh;
static volatile uint64_t watched[2] __attribute__((aligned(16)));

/* 覆盖所有跳转类别；每条指令都会被单独下断。返回值由循环计算得到 */
uint64_t branches(uint64_t n);
extern uint32_t branches_end[];
asm(".text\n.arch armv8.3-a\n.global branches\n.type branches,%function\n.balign 4\n"
"branches:\n"
"	stp x29, x30, [sp, #-16]!\n"
"	mov x1, #0\n"
"1:	bl 5f\n"
"	tst x0, #1\n"
"	b.eq 2f\n"
"	add x1, x1, #1\n"
"2:	tbz w0, #1, 3f\n"
"	add x1, x1, #16\n"
"3:	tbnz x0, #0, 4f\n"
"	add x1, x1, #256\n"
"4:	cmp x0, #3\n"
"	b.hi 6f\n"
"	add x1, x1, #4096\n"
"6:	b.lt 7f\n"
"	add x1, x1, #8192\n"
"7:	adr x2, 5f\n"
"	blr x2\n"
"	adr x2, 8f\n"
"	br x2\n"
"	brk #1\n"
"8:	paciza x2\n"
"	adr x2, 11f\n"
"	paciza x2\n"
"	blraaz x2\n"
"	adr x2, 12f\n"
"	paciza x2\n"
"	braaz x2\n"
"	brk #1\n"
"12:	mov x4, #77\n"
"	adr x2, 14f\n"
"	pacib x2, x4\n"
"	blrab x2, x4\n"
"	adr x2, 15f\n"
"	pacia x2, x4\n"
"	braa x2, x4\n"
"	brk #1\n"
"15:	mov x3, #0x7fffffffffffffff\n"
	/* 每个条件码配两种标志来源，后一种能产生溢出和进位 */
".irp cc, eq,ne,hs,lo,mi,pl,vs,vc,hi,ls,ge,lt,gt,le\n"
"	cmp x0, #3\n"
"	b.\\cc 13f\n"
"	add x1, x1, x1, lsl #1\n"
"13:	cmn x3, x0, lsl #61\n"
"	b.\\cc 13f\n"
"	eor x1, x1, x1, lsl #7\n"
"13:\n"
".endr\n"
"	cbz w0, 9f\n"
"	sub x0, x0, #1\n"
"	cbnz x0, 1b\n"
"9:	b 10f\n"
"	brk #1\n"
"5:	add x1, x1, #65536\n"
"	ret\n"
"11:	paciasp\n"
"	add x1, x1, #3\n"
"	retaa\n"
"14:	pacibsp\n"
"	add x1, x1, #5\n"
"	retab\n"
"10:	mov x0, x1\n"
"	ldp x29, x30, [sp], #16\n"
"	ret\n"
".global branches_end\nbranches_end:\n");

/* 内核里模拟的各类整数指令，夹杂少量走 XOL 的 */
uint64_t emu_seq(uint64_t x);
extern uint32_t emu_seq_end[];
asm(".text\n"
".macro F a, b, c, d\n"
"	add x1, x1, \\a\n	eor x1, x1, \\b, ror #13\n"
"	add x1, x1, \\c, lsl #3\n	eor x1, x1, \\d, ror #29\n"
".endm\n"
".macro FL\n	mrs x2, nzcv\n	add x1, x1, x2, lsr #28\n	ror x1, x1, #5\n.endm\n"
".global emu_seq\nemu_seq:\n"
"	stp x29, x30, [sp, #-128]!\n	mov x29, sp\n	stp x19, x20, [sp, #16]\n"
"	mov x1, x0\n	mov x19, #0x1234\n	movk x19, #0xabcd, lsl #16\n"
"	movk x19, #0x8765, lsl #48\n	movn x20, #0x55, lsl #16\n"
"	mov w2, #-7\n	movk w2, #0x1, lsl #16\n"
"	orr x3, xzr, #0xff00ff00ff00ff00\n	and x4, x19, #0xfffffffffffffff0\n"
"	eor w5, w19, #0x80000001\n"
"	F x2, x3, x4, x5\n"
"	ands x6, x19, #0x8000000000000000\n	cset x7, mi\n"
"	FL\n"
"	tst w19, #0xf\n	csinc x8, x7, x19, eq\n	csinv w9, w19, w20, ne\n"
"	csneg x10, x19, x20, eq\n"
"	F x6, x8, x9, x10\n"
"	lsl x9, x19, #7\n	lsr w10, w19, #3\n	asr x11, x19, #13\n	sxtw x12, w19\n"
"	F x9, x10, x11, x12\n"
"	sxtb w13, w19\n	uxth w14, w19\n	ubfx x15, x19, #5, #17\n	sbfx x16, x19, #9, #11\n"
"	F x13, x14, x15, x16\n"
"	mov x17, x20\n	bfi x17, x19, #20, #12\n	bfxil w17, w19, #4, #8\n"
"	ubfiz x2, x19, #40, #9\n	sbfiz w3, w19, #3, #6\n	asr w4, w19, #31\n"
"	F x17, x2, x3, x4\n"
"	adds x3, x19, x20\n	FL\n"
"	subs w4, w19, w20, lsl #3\n	FL\n"
"	cmn x19, #0xfff, lsl #12\n	FL\n"
"	cmp w19, #0x234\n	FL\n"
"	cmp x20, x19, asr #5\n	FL\n"
"	negs x5, x19, lsr #60\n	FL\n"
"	adds w6, w19, w19\n	FL\n"
"	subs x7, x20, x20\n	FL\n"
"	mov x8, #0x7fffffffffffffff\n	adds x8, x8, #1\n	FL\n"
"	mov w9, #0x80000000\n	subs w9, w9, #1\n	FL\n"
"	add x10, x19, x20, lsr #9\n	sub w11, w19, w20, asr #2\n"
"	F x3, x4, x5, x6\n	F x7, x8, x9, x10\n	add x1, x1, x11\n"
"	bic x2, x19, x20, ror #5\n	orn w3, w19, w20, lsl #4\n"
"	eon x4, x19, x20, asr #17\n	bics w5, w19, w20, lsr #1\n	FL\n"
"	mvn x6, x19\n	orr w7, w19, w20, ror #31\n	eor x8, x19, x20, lsl #63\n"
"	and w9, w19, w20\n"
"	F x2, x3, x4, x5\n	F x6, x7, x8, x9\n"
	/* 访存 */
"	stp x19, x20, [sp, #32]\n	stp x20, x19, [sp, #48]\n	stp x19, x19, [sp, #64]\n"
"	stp w19, w20, [sp, #80]\n	stp w20, w19, [sp, #88]\n	stp xzr, x20, [sp, #96]\n"
"	stp x19, xzr, [sp, #112]\n"
"	str x19, [sp, #32]\n	str w20, [sp, #40]\n	ldr w2, [sp, #32]\n"
"	ldrsw x3, [sp, #36]\n	ldrb w4, [sp, #33]\n	ldrsb w5, [sp, #35]\n"
"	F x2, x3, x4, x5\n"
"	ldrsb x2, [sp, #35]\n	ldrsh x3, [sp, #34]\n	ldrsh w4, [sp, #38]\n	ldrh w5, [sp, #32]\n"
"	F x2, x3, x4, x5\n"
"	strh w20, [sp, #44]\n	strb w19, [sp, #46]\n	stur x20, [sp, #49]\n"
"	ldur x2, [sp, #41]\n	ldur w3, [sp, #45]\n	ldr x4, [sp, #48]\n	ldr x5, [sp, #56]\n"
"	F x2, x3, x4, x5\n"
"	add x9, sp, #64\n	str x20, [x9], #8\n	str w19, [x9, #-12]!\n"
"	ldr x2, [x9], #-8\n	ldr w3, [x9, #4]!\n	ldrb w4, [x9], #1\n	ldrsh x5, [x9, #-3]!\n"
"	mov x10, sp\n	sub x10, x9, x10\n"
"	F x2, x3, x4, x5\n	add x1, x1, x10\n"
"	mov x10, #1\n	mov x12, #-1\n	add x11, sp, #32\n"
"	ldr x2, [x11, x10, lsl #3]\n	ldrb w3, [x11, w10, uxtw]\n"
"	ldr w4, [x9, w12, sxtw #2]\n	ldrsw x5, [x11, x10]\n"
"	str w19, [x11, x10, lsl #2]\n	strb w20, [x9, x12]\n	strh w19, [x9, w12, sxtw #1]\n"
"	F x2, x3, x4, x5\n"
"	ldp x2, x3, [sp, #32]\n	ldp w4, w5, [sp, #84]\n"
"	add x9, sp, #96\n	stp x19, x20, [x9, #-16]!\n	stp w20, w19, [x9], #16\n"
"	ldp x6, x7, [x9, #-16]!\n	ldp w8, w13, [x9], #8\n"
"	F x2, x3, x4, x5\n	F x6, x7, x8, x13\n"
"	ldp x2, x3, [sp, #48]\n	ldp x4, x5, [sp, #64]\n	ldp x6, x7, [sp, #96]\n"
"	F x2, x3, x4, x5\n	add x1, x1, x6\n	eor x1, x1, x7\n"
"	prfm pldl1keep, [sp, #32]\n	nop\n"
"	ldp x19, x20, [sp, #16]\n	mov x0, x1\n	ldp x29, x30, [sp], #128\n	ret\n"
".global emu_seq_end\nemu_seq_end:\n");

__attribute__((noinline)) uint64_t target2(const char *s, uint64_t i)
{
	asm volatile("" : "+r"(s), "+r"(i));
	return i + (uintptr_t)s;
}

__attribute__((noinline)) uint64_t target_fn(uint64_t i)
{
	asm volatile("" : "+r"(i));
	return i + 1;
}

static void wait_go(void) { while (!sh->go) usleep(1000); sh->go = 0; }

static int next_event(struct ctfdbg_event *e, int ms);
static pid_t spawn(void (*fn)(void))
{
	struct ctfdbg_event e;

	while (next_event(&e, 0)) ;		/* 丢掉上一项测试残留的事件 */
	memset((void *)sh, 0, sizeof(*sh));
	fflush(stdout);
	pid_t p = fork();

	if (!p) {
		close(fd);
		fn();
		_exit(0);
	}
	return p;
}

static void reap(pid_t p) { kill(p, SIGKILL); waitpid(p, NULL, 0); }

static int next_event(struct ctfdbg_event *e, int ms)
{
	struct pollfd pf = { .fd = fd, .events = POLLIN };

	return poll(&pf, 1, ms) == 1 && read(fd, e, sizeof(*e)) == sizeof(*e);
}

static int add_bp(int pid, int type, uint64_t addr, int len, int flags,
		  struct ctfdbg_bp *out)
{
	struct ctfdbg_bp b = { .pid = pid, .type = type, .addr = addr,
			       .len = len, .flags = flags };
	if (type == CTFDBG_BP_X)
		b.flags |= xflags;
	int r = ioctl(fd, CTFDBG_BP_ADD, &b) ? -errno : 0;

	if (out)
		*out = b;
	return r;
}

static void del_all(void) { uint32_t id = 0; ioctl(fd, CTFDBG_BP_DEL, &id); }

static int wait_done(int ms)
{
	while (!sh->done && ms-- > 0)
		usleep(1000);
	return sh->done;
}

/* ---- 内存 ---- */
static char *pg;
static void child_sleep(void) { sh->done = 1; for (;;) pause(); }

static long rd(unsigned long req, int pid, uint64_t a, void *b, size_t n)
{
	struct ctfdbg_read r = { .pid = pid, .addr = a, .size = n,
				 .buf = (uintptr_t)b };

	return ioctl(fd, req, &r) ? -errno : (long)r.done;
}

static void test_mem(void)
{
	size_t P = 4096;
	char *b = malloc(4 * P);

	pg = mmap(0, 4 * P, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	for (size_t i = 0; i < 3 * P; i++)
		pg[i] = i * 7 + i / P;
	char *want = malloc(3 * P);
	memcpy(want, pg, 3 * P);
	mprotect(pg + P, P, PROT_NONE);		/* 第 4 页从未访问过 */

	pid_t p = spawn(child_sleep);
	wait_done(2000);
	CHECK(rd(CTFDBG_READ_MEM, p, (uintptr_t)pg + 5, b, 2 * P) == (long)(2 * P) &&
	      !memcmp(b, want + 5, 2 * P), "跨页读取，含 PROT_NONE 页");
	CHECK(rd(CTFDBG_READ_MEM, p, (uintptr_t)pg, b, 4 * P) == (long)(3 * P),
	      "遇到未分配页时部分读取");
	CHECK(rd(CTFDBG_READ_MEM, p, (uintptr_t)pg + 3 * P, b, 8) == -ENXIO,
	      "未分配页返回 ENXIO");
	CHECK(rd(CTFDBG_READ_MEM, p, 0x1000, b, 8) == -EFAULT, "未映射返回 EFAULT");
	CHECK(rd(CTFDBG_READ_MEM, 2, 0x1000, b, 8) == -EINVAL, "内核线程返回 EINVAL");
	CHECK(rd(CTFDBG_READ_MEM, p, (uintptr_t)pg | 0xb4ull << 56, b, 16) == 16 &&
	      !memcmp(b, want, 16), "带 tag 的指针");

	struct ctfdbg_vtop t = { .pid = p, .vaddr = (uintptr_t)pg + 123 };
	int r = ioctl(fd, CTFDBG_VTOP, &t);
	char path[64];
	uint64_t pme = 0;
	snprintf(path, sizeof(path), "/proc/%d/pagemap", p);
	int pmfd = open(path, O_RDONLY);
	pread(pmfd, &pme, 8, (uintptr_t)pg / P * 8);
	close(pmfd);
	CHECK(!r && t.paddr == (pme & ((1ull << 55) - 1)) * P + 123,
	      "vtop 与 /proc/pagemap 一致 pa=%llx", (unsigned long long)t.paddr);
	CHECK(rd(CTFDBG_READ_PHYS, 0, t.paddr, b, 64) == 64 &&
	      !memcmp(b, want + 123, 64), "按物理地址读取");
	CHECK(rd(CTFDBG_READ_PHYS, 0, 0x09000000, b, 4) == -EIO, "拒绝读 MMIO");
	CHECK(rd(CTFDBG_READ_PHYS, 0, ~0ull << 13, b, 4) == -EIO, "拒绝越界物理地址");

	int sm = syscall(__NR_memfd_secret, 0);
	if (sm >= 0) {
		ftruncate(sm, P);
		char *s = mmap(0, P, 3, MAP_SHARED, sm, 0);
		if (s != MAP_FAILED) {
			s[0] = 1;
			CHECK(rd(CTFDBG_READ_MEM, getpid(), (uintptr_t)s, b, 8) == -EFAULT,
			      "secretmem 不会让内核崩溃");
			munmap(s, P);
		}
		close(sm);
	}

	/* maps 与 /proc/pid/maps 逐行比较 */
	struct ctfdbg_vma *v = calloc(512, sizeof(*v));
	size_t n = 0;
	struct ctfdbg_maps m = { .pid = p };
	do {
		m.count = 5;
		m.vmas = (uintptr_t)(v + n);
		if (ioctl(fd, CTFDBG_GET_MAPS, &m))
			break;
		n += m.count;
	} while (m.count);
	snprintf(path, sizeof(path), "/proc/%d/maps", p);
	FILE *f = fopen(path, "r");
	char line[512];
	size_t i = 0;
	int same = 1;
	while (fgets(line, sizeof(line), f)) {
		unsigned long long s, e, off, ino;
		char pr[8], name[256] = "";
		sscanf(line, "%llx-%llx %7s %llx %*s %llu %255[^\n]", &s, &e, pr,
		       &off, &ino, name);
		if (i >= n || v[i].start != s || v[i].end != e ||
		    v[i].offset != off || v[i].inode != ino ||
		    strcmp(v[i].name, name) ||
		    !(v[i].prot & 1) != (pr[0] == '-') ||
		    !(v[i].prot & 2) != (pr[1] == '-') ||
		    !(v[i].prot & 4) != (pr[2] == '-')) {
			printf("  差异: %s   得到: %s\n", line, i < n ? v[i].name : "-");
			same = 0;
		}
		i++;
	}
	fclose(f);
	CHECK(same && i == n && n > 5, "maps 与 /proc/pid/maps 一致 (%zu 项)", n);
	struct ctfdbg_mm mm = { .pid = p };
	CHECK(!ioctl(fd, CTFDBG_GET_MM, &mm) && mm.map_count >= n - 1 &&
	      mm.start_code <= (uintptr_t)main && (uintptr_t)main < mm.end_code,
	      "GET_MM");
	reap(p);
}

static char *huge;
static void test_huge(void)
{
	size_t M = 2 << 20;
	char *raw = mmap(0, 2 * M, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	huge = (char *)(((uintptr_t)raw + M - 1) & ~(M - 1));
	madvise(huge, M, MADV_HUGEPAGE);
	memset(huge, 0x5a, M);
	strcpy(huge + 0x123456, "huge-page-data");

	char b[16] = "";
	struct ctfdbg_vtop t = { .pid = getpid(), .vaddr = (uintptr_t)huge + 0x123456 };
	int r = ioctl(fd, CTFDBG_VTOP, &t);
	if (!r && t.map_size != M)
		printf("  注意: 本内核没给出大页 (map_size=%llu)\n", (unsigned long long)t.map_size);
	CHECK(!r && rd(CTFDBG_READ_MEM, getpid(), t.vaddr, b, 15) == 15 &&
	      !strcmp(b, "huge-page-data") &&
	      rd(CTFDBG_READ_PHYS, 0, t.paddr, b, 15) == 15 &&
	      !strcmp(b, "huge-page-data"), "大页 map_size=%lluK", (unsigned long long)t.map_size >> 10);
	munmap(raw, 2 * M);
}

/* ---- 执行断点 ---- */
static uint64_t (*xom_fn)(uint64_t);
static void child_xom(void)
{
	wait_go();
	for (int i = 0; i < 10; i++)
		sh->result += xom_fn(i);
	sh->done = 1;
	for (;;) pause();
}

/* 断点打在只可执行页的分支指令上，驱动必须能取到指令才能算对下一条 */
static void test_xom(void)
{
	static const uint32_t code[] = {
		0xb4000040,	/* cbz x0, +8 */
		0xd65f03c0,	/* ret */
		0xd2800c80,	/* mov x0, #100 */
		0xd65f03c0,	/* ret */
	};
	struct ctfdbg_event e;
	int n = 0;
	char *m = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	memcpy(m, code, sizeof(code));
	__builtin___clear_cache(m, m + sizeof(code));
	mprotect(m, 4096, PROT_EXEC);
	xom_fn = (void *)m;
	pid_t p = spawn(child_xom);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)m, 4, 0, NULL);
	sh->go = 1;
	wait_done(3000);
	while (next_event(&e, 0)) n++;
	CHECK(sh->done && sh->result == 145 && n == 10, "[%s] 只可执行页上的断点 (n=%d)", kind, n);
	del_all();
	reap(p);
}

static uint64_t (*seq_fn)(uint64_t) = branches;
static uint64_t seq_arg = 6;
static void child_branches(void)
{
	wait_go();
	sh->result = seq_fn(seq_arg);
	sh->done = 1;
	for (;;) pause();
}

/* 独立基准：用 ptrace 单步统计 branches(6) 每条指令的执行次数 */
static void count_by_ptrace(uint32_t *start, uint32_t *end, int *cnt)
{
	struct user_regs_struct r;
	struct iovec io = { &r, sizeof(r) };
	int st;
	pid_t p = spawn(child_branches);

	ptrace(PTRACE_ATTACH, p, 0, 0);
	waitpid(p, &st, 0);
	sh->go = 1;
	while (!sh->done) {
		if (ptrace(PTRACE_GETREGSET, p, NT_PRSTATUS, &io))
			break;
		uint32_t *pc = (uint32_t *)r.pc;
		if (pc >= start && pc < end)
			cnt[pc - start]++;
		ptrace(PTRACE_SINGLESTEP, p, 0, 0);
		waitpid(p, &st, 0);
	}
	reap(p);
}

static void test_seq(uint64_t (*fn)(uint64_t), uint32_t *end, uint64_t arg, const char *what)
{
	static int expect[1024];
	uint64_t want = fn(arg);
	uint32_t *start = (uint32_t *)fn;

	seq_fn = fn;
	seq_arg = arg;
	int bad = 0, total = 0;

	/* 避免编译器对两个独立符号的比较做假设 */
	asm volatile("" : "+r"(start), "+r"(end));
	memset(expect, 0, sizeof(expect));
	count_by_ptrace(start, end, expect);
	for (uint32_t *pc = start; pc < end; pc++) {
		struct ctfdbg_event e;
		int hits = 0, wrong = 0;
		pid_t p = spawn(child_branches);

		if (add_bp(p, CTFDBG_BP_X, (uintptr_t)pc, 4, 0, NULL)) {
			bad++;
			reap(p);
			continue;
		}
		sh->go = 1;
		if (!wait_done(3000))
			wrong = 1;
		while (next_event(&e, 0)) {
			hits++;
			if (e.pc != (uintptr_t)pc)
				wrong = 1;
		}
		int idx = pc - start;
		if (sh->result != want || wrong || hits != expect[idx]) {
			printf("  +%d insn=%08x hits=%d/%d result=%llx want=%llx\n",
			       idx * 4, *pc, hits, expect[idx], (unsigned long long)sh->result,
			       (unsigned long long)want);
			bad++;
		}
		total += hits;
		del_all();
		reap(p);
	}
	printf("[%s] ", kind);
	CHECK(!bad && end - start > 100 && expect[0] == 1, "%s逐条下断，结果不变，命中次数与 ptrace 单步一致 (%zu 条, %d 次命中)",
	      what, (size_t)(end - start), total);
}
static void test_branches(void) { test_seq(branches, branches_end, 6, "跳转指令"); }

static void child_calls(void)
{
	wait_go();
	for (uint64_t i = 0; i < 100; i++) {
		target_fn(i);
		sh->counter++;
		watched[0] = i;
		((volatile uint8_t *)watched)[8] = i;
	}
	sh->done = 1;
	for (;;) pause();
}

static void test_trace(void)
{
	struct ctfdbg_event e;
	int n = 0, ok = 1;
	pid_t p = spawn(child_calls);

	CHECK(!add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL), "[%s] 执行断点安装", kind);
	sh->go = 1;
	wait_done(3000);
	while (next_event(&e, 0)) {
		ok &= e.regs[0] == (uint64_t)n && e.pc == (uintptr_t)target_fn &&
		      e.tid == p;
		n++;
	}
	CHECK(ok && n == 100 && sh->done, "[%s] 命中 100 次且 x0 正确 (n=%d)", kind, n);
	del_all();
	reap(p);

	p = spawn(child_calls);
	CHECK(!add_bp(p, CTFDBG_BP_W, (uintptr_t)&watched[1], 1, 0, NULL), "写观察点安装");
	sh->go = 1;
	wait_done(3000);
	for (n = 0, ok = 1; next_event(&e, 0); n++)
		ok &= e.hit_addr == (uintptr_t)&watched[1];
	CHECK(ok && n == 100 && sh->done, "写观察点只命中目标字节 (n=%d)", n);
	del_all();
	reap(p);

	/* 同一位置同时有断点和下一条指令的断点 */
	p = spawn(child_calls);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn + 4, 4, 0, NULL);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	sh->go = 1;
	wait_done(3000);
	for (n = 0; next_event(&e, 0); n++)
		;
	CHECK(n == 300 && sh->done, "[%s] 相邻和重复断点 (n=%d)", kind, n);
	del_all();
	reap(p);
}

static void test_stop(void)
{
	struct ctfdbg_event e;
	pid_t p = spawn(child_calls);
	int32_t tid;

	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_STOP, NULL);
	sh->go = 1;
	int ok = next_event(&e, 2000) && e.stopped;
	usleep(100000);
	CHECK(ok && sh->counter == 0, "[%s] 命中后线程停住", kind);
	tid = e.tid;
	ok = !ioctl(fd, CTFDBG_CONT, &tid) && next_event(&e, 2000);
	usleep(50000);
	CHECK(ok && sh->counter == 1 && e.regs[0] == 1, "[%s] CONT 后运行到下次命中", kind);
	del_all();
	CHECK(wait_done(3000) && sh->counter == 100, "[%s] 删除断点会放行停住的线程", kind);
	reap(p);

	p = spawn(child_calls);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_STOP, NULL);
	sh->go = 1;
	next_event(&e, 2000);
	close(fd);
	CHECK(wait_done(3000), "[%s] 关闭 fd 会放行停住的线程", kind);
	fd = open(CTFDBG_DEV, O_RDWR);
	reap(p);

	p = spawn(child_calls);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_STOP, NULL);
	sh->go = 1;
	next_event(&e, 2000);
	kill(p, SIGKILL);
	int st, i;
	for (i = 0; i < 2000 && waitpid(p, &st, WNOHANG) != p; i++)
		usleep(1000);
	CHECK(i < 2000, "[%s] 停住的线程可以被 SIGKILL", kind);
	del_all();
}

/* ---- 多线程 / exec / 参数检查 ---- */
static void *thr(void *a)
{
	sh->tid2 = gettid();
	while (!sh->go) usleep(1000);
	for (int i = 0; i < 1000; i++) { target_fn(i); __sync_fetch_and_add(&sh->counter, 1); }
	return a;
}
static void child_threads(void)
{
	pthread_t t[8];

	for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, thr, 0);
	usleep(100000);
	sh->result = 1;
	while (sh->result != 2) usleep(1000);
	for (int i = 4; i < 8; i++) pthread_create(&t[i], 0, thr, 0);
	usleep(100000);
	sh->result = 3;
	for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
	sh->done = 1;
	for (;;) pause();
}

static void test_threads(void)
{
	struct ctfdbg_event e;
	struct ctfdbg_bp b;
	int n = 0;
	pid_t p = spawn(child_threads);

	while (sh->result != 1) usleep(1000);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, &b);
	sh->result = 2;
	while (sh->result != 3) usleep(1000);
	sh->go = 1;
	uint64_t lost = 0;
	for (int i = 0; i < 30000 && !(sh->done && !next_event(&e, 0)); i++)
		if (next_event(&e, 1)) { n++; lost = e.lost; }
	(void)n;
	CHECK(sh->done && sh->counter == 8000, "[%s] 8 线程并发命中后全部完成", kind);
	(void)lost;
	CHECK(!ioctl(fd, CTFDBG_BP_SYNC), "清理已退出线程");
	del_all();
	reap(p);
}

static void child_exec(void)
{
	wait_go();
	target_fn(1);
	execl("/proc/self/exe", "init", "exec-child", NULL);
	_exit(1);
}

static void test_misc(void)
{
	struct ctfdbg_event e;
	int st = -1, n = 0;
	pid_t p = spawn(child_exec);

	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	sh->go = 1;
	waitpid(p, &st, 0);
	while (next_event(&e, 0)) n++;
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42 && n == 1,
	      "[%s] execve 后旧断点自动失效 (n=%d st=%x)", kind, n, st);
	del_all();

	p = spawn(child_sleep);
	CHECK(add_bp(p, CTFDBG_BP_X, 0xffff800080000000ull & ~(0xffull << 56), 4, 0, 0) == -EINVAL &&
	      add_bp(p, CTFDBG_BP_X, 0x1002, 4, 0, 0) == -EINVAL &&
	      add_bp(p, CTFDBG_BP_W, 0x1006, 4, 0, 0) == -EINVAL &&
	      add_bp(p, 8, 0x1000, 4, 0, 0) == -EINVAL &&
	      add_bp(getpid(), CTFDBG_BP_X, 0x1000, 4, 0, 0) == -EINVAL &&
	      add_bp(999999, CTFDBG_BP_X, 0x1000, 4, 0, 0) == -ESRCH, "非法参数被拒绝");
	struct ctfdbg_info inf;
	int i, r = 0;
	if (xflags)
		goto race;
	ioctl(fd, CTFDBG_GET_INFO, &inf);
	for (i = 0; i < 32 && !(r = add_bp(p, CTFDBG_BP_X, 0x1000 + i * 4, 4, 0, 0)); i++)
		;
	CHECK(i == (int)inf.num_brps && r == -ENOSPC, "槽用尽返回 ENOSPC (%d)", i);
	del_all();
	CHECK(!add_bp(p, CTFDBG_BP_X, 0x1000, 4, 0, 0), "删除后槽可复用");
	del_all();
	reap(p);

	/* 反复安装/删除/杀进程，配合命中，找竞态 */
race:
	for (i = 0; i < 400; i++) {
		p = spawn(child_calls);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, i & 1, NULL);
		add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, i & 1, NULL);
		sh->go = 1;
		usleep(i * 97 % 5000);
		if (i % 3 == 0) kill(p, SIGKILL);
		del_all();
		if (i % 3 && !wait_done(3000)) { CHECK(0, "竞态测试卡住 i=%d", i); break; }
		reap(p);
		while (next_event(&e, 0)) ;
	}
	CHECK(i == 400, "[%s] 安装/删除/退出竞态 400 轮", kind);
}

/* ---- 影子页专属 ---- */
#define PAGE_OF(p) ((uintptr_t)(p) & ~4095ul)

/* 两页：第 0 页 f(x)=lit+x，字面量在同页；第 1 页同样内容 */
static uint32_t *mkcode(uint32_t lit, int prot)
{
	uint32_t *m = mmap(0, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	for (int k = 0; k < 2; k++) {
		uint32_t *c = m + k * 1024;
		c[0] = 0x18000081;	/* ldr w1, [pc, #16] */
		c[1] = 0x8b010000;	/* add x0, x0, x1 */
		c[2] = 0xd65f03c0;	/* ret */
		c[4] = lit;
	}
	__builtin___clear_cache((char *)m, (char *)m + 8192);
	mprotect(m, 8192, prot);
	return m;
}

static uint32_t *code;
typedef uint64_t (*fn_t)(uint64_t);

static uint64_t sum_page(const void *p)
{
	uint64_t h = 1469598103934665603ull;

	for (int i = 0; i < 512; i++)
		h = (h ^ ((volatile uint64_t *)PAGE_OF(p))[i]) * 1099511628211ull;
	return h;
}

/* 边执行被下断的函数边校验代码页 */
static void child_selfcheck(void)
{
	uint64_t h = sum_page(target_fn);

	sh->tid2 = 1;
	wait_go();
	for (int i = 0; i < 50; i++) {
		char b[4096];
		int pfd[2];

		if (target_fn(i) != (uint64_t)i + 1) sh->result |= 1;
		if (sum_page(target_fn) != h) sh->result |= 2;
		/* 由内核 copy_from_user 读代码 */
		pipe(pfd);
		if (write(pfd[1], (void *)PAGE_OF(target_fn), 4096) != 4096 ||
		    read(pfd[0], b, 4096) != 4096 ||
		    memcmp(b, (void *)PAGE_OF(target_fn), 4096)) sh->result |= 4;
		close(pfd[0]); close(pfd[1]);
	}
	sh->done = 1;
	for (;;) pause();
}

static void child_literal(void)
{
	wait_go();
	for (int i = 0; i < 100; i++)
		if (((fn_t)code)(i) != 1000u + i) sh->result = 1;
	sh->done = 1;
	for (;;) pause();
}

/* 类似加壳：改写自己的代码页后继续执行 */
static void child_patch(void)
{
	wait_go();
	sh->result = ((fn_t)code)(0);
	mprotect(code, 8192, 3);
	code[4] = 2000;
	mprotect(code, 8192, 5);
	sh->done = 1;
	wait_go();
	sh->result = ((fn_t)code)(0);
	sh->done = 2;
	wait_go();
	/* fork 的子进程不受影响，父进程仍正常 */
	pid_t c = fork();
	if (!c) _exit(((fn_t)code)(5) == 2005 ? 7 : 8);
	int st;
	waitpid(c, &st, 0);
	sh->tid2 = st;
	sh->result = ((fn_t)code)(1);
	munmap(code, 8192);
	sh->done = 3;
	for (;;) pause();
}

static volatile int stop_all;
static void *thr_exec(void *a)
{
	while (!stop_all) {
		if (((fn_t)code)(3) != 1003) __sync_fetch_and_or(&sh->result, 1);
		if (((fn_t)(code + 1024))(4) != 1004) __sync_fetch_and_or(&sh->result, 1);
		__sync_fetch_and_add(&sh->counter, 1);
	}
	return a;
}
static void *thr_read(void *a)
{
	uint64_t h = (uint64_t)a;

	while (!stop_all) {
		if (sum_page(code) != h) __sync_fetch_and_or(&sh->result, 2);
		usleep(100);
	}
	return a;
}
static void child_mixed(void)
{
	pthread_t t[5];
	void *h = (void *)sum_page(code);

	for (int i = 0; i < 3; i++) pthread_create(&t[i], 0, thr_exec, 0);
	for (int i = 3; i < 5; i++) pthread_create(&t[i], 0, thr_read, h);
	wait_go();
	stop_all = 1;
	for (int i = 0; i < 5; i++) pthread_join(t[i], 0);
	sh->done = 1;
	for (;;) pause();
}

/* 目标自己的 BRK 必须照常变成 SIGTRAP */
static void on_trap(int s, siginfo_t *si, void *uc)
{
	(void)s; (void)si;
	sh->tid2++;
	((ucontext_t *)uc)->uc_mcontext.pc += 4;
}
static void child_brk(void)
{
	struct sigaction sa = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO };

	sigaction(SIGTRAP, &sa, 0);
	wait_go();
	for (int i = 0; i < 10; i++) ((fn_t)code)(0);
	sh->done = 1;
	for (;;) pause();
}

/* 8 线程各 1000 次，最后单独再执行一次用来取回最终的丢弃计数 */
static void *thr_hot(void *a)
{
	for (int i = 0; i < 1000; i++) ((fn_t)code)(i);
	return a;
}
static void child_hot(void)
{
	pthread_t t[8];

	wait_go();
	for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, thr_hot, 0);
	for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
	sh->done = 1;
	wait_go();
	((fn_t)code)(0);
	sh->done = 2;
	for (;;) pause();
}

static void test_hot(int off, const char *what)
{
	struct ctfdbg_event e, first = { 0 };
	pid_t p = spawn(child_hot);

	add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + off), 4, 0, NULL);
	sh->go = 1;
	while (!sh->done || first.seq == 0) {
		if (next_event(&e, 5) && !first.seq) first = e;
	}
	while (next_event(&e, 0)) ;
	sh->go = 1;
	next_event(&e, 2000);
	long total = e.seq + e.lost - first.seq - first.lost;	/* 不含最后一次 */
	CHECK(total == 8000, "8 线程热点函数，%s：命中 %ld/8000", what, total);
	del_all();
	reap(p);
}

/* 信号不断打断；处理函数里看到的 pc 不能落在 vDSO 的槽位里 */
static uintptr_t vdso_end(void)
{
	char l[256];
	unsigned long a, b, r = 0;
	FILE *f = fopen("/proc/self/maps", "r");

	while (fgets(l, sizeof(l), f))
		if (strstr(l, "[vdso]") && sscanf(l, "%lx-%lx", &a, &b) == 2) r = b;
	fclose(f);
	return r;
}
static uintptr_t vend;
static void on_alrm(int s, siginfo_t *si, void *uc)
{
	uintptr_t pc = ((ucontext_t *)uc)->uc_mcontext.pc;

	(void)s; (void)si;
	sh->counter++;
	/* 槽位在 vDSO 尾部，那里读出来应是 0 */
	if (pc >= vend - 4096 && pc < vend && !*(uint32_t *)pc) sh->result |= 2;
	if (((fn_t)code)(7) != 1007) sh->result |= 4;	/* 处理函数里也命中 */
}
static void child_signal(void)
{
	struct sigaction sa = { .sa_sigaction = on_alrm, .sa_flags = SA_SIGINFO };
	pid_t me = getpid();

	vend = vdso_end();
	sigaction(SIGUSR1, &sa, 0);
	wait_go();
	if (!fork()) {			/* 高频发信号；fork 会使断点被卸下并重装 */
		while (!sh->done && getppid() == me) { kill(me, SIGUSR1); usleep(100); }
		_exit(0);
	}
	for (int i = 0; i < 5000; i++)
		if (((fn_t)code)(i) != 1000u + i) sh->result |= 1;
	signal(SIGUSR1, SIG_IGN);
	sh->done = 1;
	wait_go();
	((fn_t)code)(0);		/* 用来取回最终的丢弃计数 */
	for (;;) pause();
}

/* 字面量加载各形式：结果相加，逐条下断比较 */
uint64_t literals(uint64_t x);
extern uint32_t literals_end[];
asm(".text\n.balign 4096\n.global literals\nliterals:\n"
"	ldr w1, 1f\n	ldr x2, 2f\n	ldrsw x3, 1f\n"
"	ldr s0, 1f\n	ldr d1, 2f\n	ldr q2, 2f\n	prfm pldl1keep, 1f\n"
"	ldr x4, 2f\n	ldr w0, 1f\n"
"	fmov w5, s0\n	fmov x6, d1\n	mov x7, v2.d[1]\n"
"	adr x8, 1f\n	ldr w8, [x8, #4]\n"
"	add x0, x0, x1\n	eor x0, x0, x2, lsl #1\n	add x0, x0, x3\n"
"	eor x0, x0, x4, lsl #3\n	add x0, x0, x5\n	eor x0, x0, x6, lsl #5\n"
"	add x0, x0, x7\n	add x0, x0, x8\n	ret\n"
".global literals_end\nliterals_end:\n"
"	.balign 16\n2:	.quad 0x123456789abcdef1, 0x0fedcba987654321\n1:	.word 0x87654321, 0x1234\n"
"	.balign 4096\n");
static void child_lit2(void) { wait_go(); sh->result = literals(0); sh->done = 1; for (;;) pause(); }
uint64_t do_svc(void);
asm(".global do_svc\ndo_svc:\n	mov x8, #172\n	svc #0\n	ret\n");

/* 批量读并设上限：目标产生事件可能比这里读得快 */
static int drain(void)
{
	static struct ctfdbg_event ev[32];
	struct pollfd pf = { .fd = fd, .events = POLLIN };
	int n = 0;

	for (int k = 0; k < 400 && poll(&pf, 1, 0) == 1; k++) {
		ssize_t r = read(fd, ev, sizeof(ev));

		if (r <= 0) break;
		n += r / sizeof(ev[0]);
	}
	return n;
}

static void test_shadow(void)
{
	uint32_t want[4], got[4];
	pid_t p = spawn(child_selfcheck);
	int n, r;

	while (!sh->tid2) usleep(1000);
	memcpy(want, target_fn, 16);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	CHECK(!r && rd(CTFDBG_READ_MEM, p, (uintptr_t)target_fn, got, 16) == 16 &&
	      !memcmp(want, got, 16), "驱动读内存得到原始代码");
	struct ctfdbg_vtop t = { .pid = p, .vaddr = (uintptr_t)target_fn };
	CHECK(!ioctl(fd, CTFDBG_VTOP, &t) &&
	      rd(CTFDBG_READ_PHYS, 0, t.paddr, got, 16) == 16 &&
	      !memcmp(want, got, 16), "vtop 得到原始物理页");
	{
		char a[64], m1[8192], m2[8192] = "";
		static char v1[4096], v2[4096];
		uintptr_t ve = vdso_end();
		snprintf(a, sizeof(a), "/proc/%d/maps", p);
		int f2 = open(a, O_RDONLY), f1;
		int l2 = read(f2, m2, sizeof(m2));
		close(f2);
		del_all();
		f1 = open(a, O_RDONLY);
		int l1 = read(f1, m1, sizeof(m1));
		close(f1);
		memcpy(v1, (void *)(ve - 4096), 4096);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
		rd(CTFDBG_READ_MEM, p, ve - 4096, v2, 4096);
		CHECK(l1 == l2 && l1 > 0 && !memcmp(m1, m2, l1) && !memcmp(v1, v2, 4096),
		      "下断前后 maps 和 vDSO 可读内容不变");
	}
	sh->go = 1;
	r = wait_done(5000);
	n = drain();
	CHECK(r && !sh->result && n == 50, "边命中边自校验，代码始终是原样 (n=%d err=%d)", n, (int)sh->result);
	/* 不看读权限、直接按页表取页的路径 */
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", p);
	int m = open(path, O_RDONLY);
	r = pread(m, got, 16, (uintptr_t)target_fn);
	close(m);
	CHECK(r == 16 && !memcmp(want, got, 16), "/proc/pid/mem 读到原始代码");
	del_all();
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	struct iovec lo = { got, 16 }, re = { (void *)target_fn, 16 };
	memset(got, 0, 16);
	r = process_vm_readv(p, &lo, 1, &re, 1, 0);
	CHECK(r == 16 && !memcmp(want, got, 16), "process_vm_readv 读到原始代码");
	del_all();
	reap(p);

	code = mkcode(1000, PROT_READ | PROT_EXEC);
	for (int k = 0; k < 2; k++) {
		p = spawn(child_literal);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + k), 4, 0, NULL);
		sh->go = 1;
		r = wait_done(5000);
		n = drain();
		CHECK(r && !sh->result && n == 100, "代码读同页字面量，断点在+%d (n=%d)", k * 4, n);
		del_all();
		reap(p);
	}

	test_hot(0, "模拟指令");
	test_hot(1, "XOL 指令");

	uint32_t *ls = (uint32_t *)literals, *le = literals_end;
	uint64_t lw = literals(0);
	int lbad = 0;
	for (uint32_t *pc = ls; pc != le; pc++) {
		p = spawn(child_lit2);
		r = add_bp(p, CTFDBG_BP_X, (uintptr_t)pc, 4, 0, NULL);
		sh->go = 1;
		int d = wait_done(2000);
		n = drain();
		if (r || !d || sh->result != lw || n != 1) {
			printf("  字面量 +%ld insn=%08x r=%d done=%d n=%d\n", (long)(pc - ls) * 4, *pc, r, d, n);
			lbad++;
		}
		del_all();
		reap(p);
	}
	CHECK(!lbad && le - ls == 23, "字面量加载(含 SIMD)逐条下断 (%ld 条)", (long)(le - ls));

	p = spawn(child_sleep);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)do_svc + 4, 4, 0, NULL);
	CHECK(r == -EOPNOTSUPP && !add_bp(p, CTFDBG_BP_X, (uintptr_t)do_svc + 8, 4, 0, NULL),
	      "svc 上拒绝下断，相邻指令可以");
	del_all();
	reap(p);

	for (int k = 0; k < 2; k++) {
		p = spawn(child_signal);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + k), 4, 0, NULL);
		sh->go = 1;
		long got = 0;
		struct ctfdbg_event e = { 0 };
		uint64_t s0 = 0;
		for (int i = 0; i < 8000 && !sh->done; i++)
			while (next_event(&e, 1)) { if (!s0) s0 = e.seq + e.lost; got++; }
		while (next_event(&e, 10)) got++;
		sh->go = 1;
		next_event(&e, 2000);
		long total = got ? e.seq + e.lost - s0 : 0;
		long want = 5000 + sh->counter;		/* 处理函数里每次也命中一次 */
		CHECK(sh->done && !sh->result && sh->counter > 20 && total == want,
		      "信号打断 %d 次，断点在+%d：命中 %ld/%ld err=%d", (int)sh->counter, k * 4, total, want, (int)sh->result);
		del_all();
		reap(p);
	}

	p = spawn(child_mixed);
	usleep(20000);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)code, 4, 0, NULL);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + 1), 4, 0, NULL);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + 1024), 4, 0, NULL);
	uint64_t c0 = sh->counter;
	n = 0;
	for (int i = 0; i < 100; i++) { n += drain(); usleep(10000); if (i % 10 == 0) ioctl(fd, CTFDBG_BP_SYNC); }
	uint64_t c1 = sh->counter;
	sh->go = 1;
	r = wait_done(5000);
	CHECK(r && !sh->result && c1 > c0 + 10 && n > 10,
	      "3 线程执行 + 2 线程校验 (执行 %llu 次, 命中 %d, err=%d)", (unsigned long long)(c1 - c0), n, (int)sh->result);
	del_all();
	reap(p);

	p = spawn(child_patch);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)code, 4, 0, NULL);
	sh->go = 1;
	r = wait_done(3000) && sh->result == 1000 && drain() == 1;
	sh->go = 1;
	for (n = 0; sh->done < 2 && n < 3000; n++) usleep(1000);
	n = drain();
	CHECK(r && sh->result == 2000 && n == 1, "mprotect 改写代码后自动重装 (r=%d n=%d result=%d)", r, n, (int)sh->result);
	sh->go = 1;
	for (n = 0; sh->done < 3 && n < 3000; n++) usleep(1000);
	CHECK(sh->done == 3 && drain() == 1 && sh->result == 2001 && WIFEXITED(sh->tid2) && WEXITSTATUS(sh->tid2) == 7,
	      "fork 与 munmap (st=%x)", sh->tid2);
	CHECK(!ioctl(fd, CTFDBG_BP_SYNC), "映射消失后 SYNC 无副作用");
	del_all();
	reap(p);

	mprotect(code, 8192, 3);
	code[1] = 0xd4200000;		/* 目标自带的 brk #0 */
	mprotect(code, 8192, 5);
	for (int k = 0; k < 2; k++) {
		p = spawn(child_brk);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + k), 4, 0, NULL);
		sh->go = 1;
		r = wait_done(3000);
		n = drain();
		CHECK(r && sh->tid2 == 10 && n == 10, "目标自带 BRK 仍收到 SIGTRAP，断点在+%d (n=%d trap=%d)", k * 4, n, sh->tid2);
		del_all();
		reap(p);
	}
	munmap(code, 8192);

	/* 数量不受硬件槽限制，且不占槽 */
	struct ctfdbg_info inf;
	ioctl(fd, CTFDBG_GET_INFO, &inf);
	p = spawn(child_calls);
	uint32_t *b = (uint32_t *)branches;
	for (n = 0; n < 64 && !add_bp(p, CTFDBG_BP_X, (uintptr_t)(b + n), 4, 0, NULL); n++) ;
	xflags = 0;
	for (r = 0; r < 32 && !add_bp(p, CTFDBG_BP_X, 0x1000 + r * 4, 4, 0, NULL); r++) ;
	xflags = CTFDBG_BPF_SHADOW;
	CHECK(n == 64 && r == (int)inf.num_brps, "64 个影子页断点，硬件槽仍全部空闲 (%d/%d)", r, inf.num_brps);
	sh->go = 1;
	CHECK(wait_done(3000), "目标运行正常");
	del_all();
	reap(p);
	CHECK(add_bp(getpid(), CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL) == -EINVAL, "拒绝调试自己");
}

/* ---- 观察点 ---- */
/* x0 指向 128 字节对齐的缓冲区，观察 [x0, x0+8)；每条访存各触发一次 */
uint64_t accesses(void *buf);
extern uint32_t accesses_end[];
asm(".text\n.arch armv8.3-a\n.balign 4\n.global accesses\naccesses:\n"
"	mov x1, #0x1122\n	mov x9, x0\n"
"	str x1, [x0]\n	ldr x2, [x0]\n	strb w1, [x0, #3]\n	ldrsh x3, [x0, #6]\n"
"	stp x1, x2, [x0]\n	ldp x4, x5, [x0]\n"
"	str x1, [x9], #8\n	ldr x6, [x9, #-8]!\n"
"	fmov d0, x1\n	str q0, [x0]\n	ldr d1, [x0]\n	st1 {v0.16b}, [x9]\n	ldp q2, q3, [x0]\n"
"	stlr x1, [x0]\n	ldar x7, [x0]\n"
"	swpal x1, x2, [x0]\n	ldaddal x1, x3, [x0]\n	casal x2, x1, [x0]\n"
"	ldxr x4, [x0]\n	clrex\n"
"	dc zva, x0\n"
"	str x5, [x0, #64]\n"		/* 不在范围内 */
"	str x1, [x0]\n"
"	ldr x10, [x0]\n"
"	add x0, x10, x9\n	sub x0, x0, x9\n	add x0, x0, x3\n	add x0, x0, x2\n	ret\n"
".global accesses_end\naccesses_end:\n");
static uint8_t wbuf[256] __attribute__((aligned(128)));

static void child_access(void)
{
	for (;;) {
		wait_go();
		memset(wbuf, 0x5a, sizeof(wbuf));
		sh->result = accesses(wbuf);
		sh->done = 1;
	}
}

static int is_access(uint32_t i)		/* 上面用到的访存指令 */
{
	return (i & 0x0a000000) == 0x08000000 || (i & 0xffffffe0) == 0xd50b7420;
}

static void *thr_write(void *a)
{
	for (int i = 0; i < 1000; i++) __atomic_fetch_add((uint64_t *)watched, 1, 5);
	return a;
}
static void child_wthreads(void)		/* 全部线程都在下断之后创建 */
{
	pthread_t t[8];

	wait_go();
	if (!fork()) { watched[0] = 1; _exit(0); }	/* 另一个进程，不应命中 */
	for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, thr_write, 0);
	for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
	sh->result = *(volatile uint64_t *)watched;
	sh->done = 1;
	wait_go();
	thr_write(0);
	sh->done = 2;
	for (;;) pause();
}

static void on_wsig(int s, siginfo_t *si, void *uc)
{
	uintptr_t pc = ((ucontext_t *)uc)->uc_mcontext.pc;

	(void)s; (void)si;
	sh->counter++;
	if (pc >= vend - 4096 && pc < vend && !*(uint32_t *)pc) sh->result |= 2;
	__atomic_fetch_add((uint64_t *)watched, 1, 5);
}
static void child_wsignal(void)
{
	struct sigaction sa = { .sa_sigaction = on_wsig, .sa_flags = SA_SIGINFO };
	pid_t me = getpid();

	vend = vdso_end();
	sigaction(SIGUSR1, &sa, 0);
	wait_go();
	if (!fork()) {
		while (!sh->done && getppid() == me) { kill(me, SIGUSR1); usleep(100); }
		_exit(0);
	}
	for (int i = 0; i < 5; i++) thr_write(0);
	signal(SIGUSR1, SIG_IGN);
	sh->tid2 = *(volatile uint64_t *)watched;
	sh->done = 1;
	wait_go();
	thr_write(0);
	for (;;) pause();
}

/* 收事件直到目标做完，再让它触发一次以取回最终计数。返回命中总数 */
static long count_hits(int ms)
{
	struct ctfdbg_event e = { 0 };
	uint64_t s0 = 0;
	long got = 0;

	for (int i = 0; i < ms && !sh->done; i++)
		while (next_event(&e, 1)) { if (!s0) s0 = e.seq + e.lost; got++; }
	while (next_event(&e, 20)) { if (!s0) s0 = e.seq + e.lost; got++; }
	if (!sh->done || !got) return -1;
	sh->go = 1;
	next_event(&e, 2000);
	return e.seq + e.lost - s0;
}

static int perf_wp(pid_t p, volatile void *addr, int disabled)
{
	struct perf_event_attr a = {
		.type = PERF_TYPE_BREAKPOINT, .size = sizeof(a),
		.bp_type = HW_BREAKPOINT_W, .bp_addr = (uintptr_t)addr, .bp_len = 8,
		.disabled = disabled, .exclude_kernel = 1, .exclude_hv = 1, .sample_period = 1 << 30,
	};
	return syscall(SYS_perf_event_open, &a, p, -1, -1, 0);
}

static void test_watch(void)
{
	struct ctfdbg_event e;
	struct ctfdbg_info inf;
	int i, n, m, r, ok, pf[32];
	pid_t p;

	/* 逐类访存指令：命中的 pc 依次等于每条访存指令，结果不变 */
	memset(wbuf, 0x5a, sizeof(wbuf));
	uint64_t want = accesses(wbuf);
	int nacc = 0, len = accesses_end - (uint32_t *)accesses;
	for (i = 0; i < len; i++) nacc += is_access(((uint32_t *)accesses)[i]);
	p = spawn(child_access);
	for (int t = 0; t < 3; t++) {
		static const int types[] = { CTFDBG_BP_RW, CTFDBG_BP_W, CTFDBG_BP_R };
		r = add_bp(p, types[t], (uintptr_t)wbuf, 8, 0, NULL);
		sh->done = 0;
		sh->go = 1;
		ok = wait_done(3000);
		uint32_t *pc = (uint32_t *)accesses;
		for (n = 0; next_event(&e, 0); ) {
			if (e.pc < (uintptr_t)accesses || e.pc >= (uintptr_t)accesses_end)
				continue;	/* memset */
			n++;
			if (t) continue;
			while (pc < accesses_end && (!is_access(*pc) || *pc == 0xf9002005)) pc++;
			if (e.pc != (uintptr_t)pc || e.type != CTFDBG_BP_RW) {
				printf("  期望 +%ld，实际 +%ld\n", (long)((char *)pc - (char *)accesses), (long)(e.pc - (uintptr_t)accesses));
				ok = 0;
			}
			pc++;
		}
		/* 三个原子操作既读又写 */
		static const char *nm[] = { "读写", "只写", "只读" };
		int exp = t == 0 ? nacc - 1 : t == 1 ? 12 : 12;
		CHECK(!r && ok && n == exp && sh->result == want, "观察点[%s] 覆盖各类访存指令 (n=%d/%d %d)", nm[t], n, exp, sh->result == want);
		del_all();
	}
	reap(p);

	p = spawn(child_wthreads);
	watched[0] = 0;
	r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, NULL);
	sh->go = 1;
	long total = count_hits(20000);
	CHECK(!r && total == 8000 && sh->result == 8000, "观察点自动覆盖新线程且不漏 (%ld/8000)", total);
	del_all();
	reap(p);

	p = spawn(child_wsignal);
	r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, NULL);
	sh->go = 1;
	total = count_hits(20000);
	long exp = 5000 + sh->counter;
	CHECK(!r && total == exp && sh->tid2 == exp && !sh->result && sh->counter > 20,
	      "信号打断 %d 次：观察点命中 %ld/%ld err=%d", (int)sh->counter, total, exp, (int)sh->result);
	del_all();
	reap(p);

	/* 执行断点和观察点在同一条指令上 */
	uint32_t *st = (uint32_t *)accesses + 2, *ld = st + 1;
	for (int k = 0; k < 2; k++) {
		uint32_t *at = k ? ld : st;
		int x = 0, w = 0;
		uint32_t bid = 0;
		struct ctfdbg_bp b;
		p = spawn(child_access);
		r = add_bp(p, CTFDBG_BP_X, (uintptr_t)at, 4, CTFDBG_BPF_SHADOW, &b);
		bid = b.id;
		r |= add_bp(p, CTFDBG_BP_RW, (uintptr_t)wbuf, 8, 0, NULL);
		sh->go = 1;
		ok = wait_done(3000);
		while (next_event(&e, 0)) {
			if (e.pc != (uintptr_t)at) continue;
			if (e.bp_id == bid) x++; else w++;
		}
		CHECK(!r && ok && x == 1 && w == 1 && sh->result == want, "断点与观察点在同一条%s指令上 (%d,%d)", k ? "读" : "写", x, w);
		del_all();
		reap(p);
	}

	/* 停住时访问尚未发生 */
	p = spawn(child_calls);
	r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, CTFDBG_BPF_STOP, NULL);
	int32_t all = 0;
	sh->go = 1;
	for (i = 0, ok = 1; i < 3; i++) {
		uint64_t v = 99;
		ok &= next_event(&e, 2000) && e.stopped && e.hit_addr == (uintptr_t)watched;
		rd(CTFDBG_READ_MEM, p, (uintptr_t)watched, &v, 8);
		ok &= (uint8_t)v == (i ? i - 1 : (uint8_t)watched[0]);
		ioctl(fd, CTFDBG_CONT, &all);
	}
	CHECK(!r && ok, "观察点停住时写入尚未发生");
	del_all();
	CHECK(wait_done(3000) && sh->counter == 100, "删除观察点会放行停住的线程");
	reap(p);

	/* 不占 perf 槽位；数量上限 */
	ioctl(fd, CTFDBG_GET_INFO, &inf);
	p = spawn(child_sleep);
	for (n = 0; n < 32 && !(r = add_bp(p, CTFDBG_BP_W, (uintptr_t)wbuf + n * 8, 8, 0, NULL)); n++) ;
	for (m = 0; m < 32 && (pf[m] = perf_wp(p, watched, 1)) >= 0; m++) ;
	CHECK(n == (int)inf.num_wrps && r == -ENOSPC && m == n, "装满 %d 个观察点后，perf 槽位仍全部空闲 (%d)", n, m);
	for (i = 0; i < m; i++) close(pf[i]);
	del_all();
	reap(p);

	/* 与目标自己的 perf 观察点共存 */
	p = spawn(child_calls);
	int f = perf_wp(p, watched, 0);
	r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, NULL);
	sh->go = 1;
	ok = wait_done(5000);
	for (n = 0; next_event(&e, 0); n++) ;
	uint64_t cnt = 0;
	ok &= read(f, &cnt, 8) == 8;
	close(f);
	CHECK(!r && ok && n == 100 && cnt == 100, "与 perf 观察点共存，互不影响 (%d,%d)", n, (int)cnt);
	del_all();
	reap(p);

	/* 目标把观察点寄存器占满/只剩一个：不抢它的，装不上要能查到 */
	for (int full = 1; full >= 0; full--) {
		static volatile uint64_t other[16];
		struct ctfdbg_bp b;
		struct ctfdbg_bp_stat st;

		p = spawn(child_calls);
		pf[0] = perf_wp(p, watched, 0);
		for (i = 1; i < (int)inf.num_wrps - !full; i++) pf[i] = perf_wp(p, &other[i], 0);
		r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, &b);
		sh->go = 1;
		ok = wait_done(5000);
		for (n = 0; next_event(&e, 0); n++) ;
		st = (struct ctfdbg_bp_stat){ .id = b.id };
		r |= ioctl(fd, CTFDBG_BP_STAT, &st);
		cnt = 0;
		ok &= read(pf[0], &cnt, 8) == 8;
		for (i = 0; i < (int)inf.num_wrps - !full; i++) close(pf[i]);
		if (full)
			CHECK(!r && ok && n == 0 && st.unarmed > 0 && cnt == 100, "目标占满观察点寄存器：不抢占，并记下未装上 (%d,%d,%llu)", n, (int)cnt, (unsigned long long)st.unarmed);
		else
			CHECK(!r && ok && n == 100 && st.unarmed == 0 && cnt == 100, "目标留出一个寄存器时正常命中 (%d,%d)", n, (int)cnt);
		del_all();
		reap(p);
	}
	p = spawn(child_sleep);
	wait_done(1000);
	del_all();
	reap(p);
}

/* ---- 多线程在槽位里执行时，另一个线程改 vDSO 的保护属性 ---- */
static uint32_t *fcode;
static void *thr_xol(void *a)
{
	for (int i = 0; !sh->tid2; i++)
		if (((fn_t)fcode)(i) != (uint64_t)i + 1) __sync_fetch_and_or(&sh->result, 1);
	return a;
}
static void child_forkxol(void)
{
	pthread_t t[3];

	wait_go();
	for (int i = 0; i < 3; i++) pthread_create(&t[i], 0, thr_xol, 0);
	char l[256];
	unsigned long a = 0, b = 0;
	FILE *f = fopen("/proc/self/maps", "r");

	while (fgets(l, sizeof(l), f))
		if (strstr(l, "[vdso]")) sscanf(l, "%lx-%lx", &a, &b);
	fclose(f);
	for (int i = 0; i < 300; i++) {
		/* 每次都会让驱动卸下槽位所在的副本 */
		/* 6.15 起 vDSO 被封存，改不了，也就没有这个问题 */
		if (mprotect((void *)a, b - a, i & 1 ? 5 : 7) && errno != EPERM) sh->result |= 2;
		usleep(1000);
		sh->counter++;
	}
	sh->tid2 = 1;
	for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
	sh->done = 1;
	for (;;) pause();
}
static void test_forkxol(void)
{
	fcode = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	fcode[0] = 0x9e670000;	/* fmov d0, x0：只能挪走执行 */
	fcode[1] = 0x9e660000;	/* fmov x0, d0 */
	fcode[2] = 0x91000400;	/* add x0, x0, #1 */
	fcode[3] = 0xd65f03c0;	/* ret */
	__builtin___clear_cache((char *)fcode, (char *)fcode + 16);
	mprotect(fcode, 4096, 5);
	for (int k = 0; k < 2; k++) {
		pid_t p = spawn(child_forkxol);
		int st = 0, n = 0;

		add_bp(p, CTFDBG_BP_X, (uintptr_t)fcode, 4, k ? CTFDBG_BPF_SHADOW : 0, NULL);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)(fcode + 1), 4, k ? CTFDBG_BPF_SHADOW : 0, NULL);
		sh->go = 1;
		for (int i = 0; i < 3000 && !sh->done && waitpid(p, &st, WNOHANG) != p; i++) {
			n += drain();
			usleep(10000);
			if (i % 10 == 0) ioctl(fd, CTFDBG_BP_SYNC);
		}
		n += drain();
		CHECK(sh->done && !sh->result && sh->counter == 300 && n > 1000,
		      "[%s] 线程在槽位里执行时另一线程 mprotect vDSO，目标不崩溃 (命中 %d, mprotect %d, done=%d err=%d st=%x)",
		      k ? "影子页" : "硬件", n, (int)sh->counter, sh->done, (int)sh->result, st);
		del_all();
		if (sh->done) reap(p);
	}
	munmap(fcode, 4096);
}

/* ---- 计时补偿 ---- */
static inline uint64_t cntvct(void) { uint64_t v; asm volatile("isb\n mrs %0, cntvct_el0" : "=r"(v)); return v; }
static void child_time(void)
{
	uint64_t last = 0, sum = 0;

	wait_go();
	for (int i = 0; i < 3; i++) {
		uint64_t a = cntvct();

		target_fn(i);
		sum += cntvct() - a;
	}
	for (int i = 0; i < 2000; i++) {	/* 自己看到的时间不能倒退 */
		uint64_t v = cntvct();

		if (v < last) sh->result |= 1;
		last = v;
		if (i % 100 == 0) target_fn(1000 + i);
	}
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);	/* vDSO 里也读计数器 */
	if (!ts.tv_sec && !ts.tv_nsec) sh->result |= 2;
	sh->counter = sum;
	sh->done = 1;
	for (;;) pause();
}
/* 每次命中都让目标停 100ms；返回目标自己量到的三次调用总耗时(tick) */
static uint64_t time_round(int mode, int flags, uint64_t trap_ticks)
{
	struct ctfdbg_event e;
	pid_t p = spawn(child_time);
	struct ctfdbg_timing tm = { .pid = p, .enable = 1, .trap_ticks = trap_ticks };
	int r = 0;

	if (mode) r = ioctl(fd, CTFDBG_SET_TIMING, &tm);
	if (mode == 2) { tm.enable = 0; r |= ioctl(fd, CTFDBG_SET_TIMING, &tm); }
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, flags | CTFDBG_BPF_STOP, NULL);
	sh->go = 1;
	for (int i = 0; i < 3000 && !sh->done; i++) {
		if (!next_event(&e, 10)) continue;
		if (e.regs[0] < 1000) usleep(100000);
		int32_t tid = e.tid;
		ioctl(fd, CTFDBG_CONT, &tid);
	}
	uint64_t sum = sh->done && !sh->result && !r ? sh->counter : ~0ull;
	del_all();
	reap(p);
	return sum;
}
static void test_timing(void)
{
	uint64_t hz, me0 = cntvct();
	asm volatile("mrs %0, cntfrq_el0" : "=r"(hz));

	for (int k = 0; k < 2; k++) {
		int fl = k ? CTFDBG_BPF_SHADOW : 0;
		uint64_t off = time_round(0, fl, 0), on = time_round(1, fl, 0), again = time_round(2, fl, 0);

		CHECK(off != ~0ull && off > hz * 3 / 10 && on < hz / 20 && again != ~0ull && again > hz * 3 / 10,
		      "[%s] 计时补偿：停住 300ms，目标量到 %llu ms，开启后 %llu ms，关闭后 %llu ms", k ? "影子页" : "硬件",
		      (unsigned long long)(off * 1000 / hz), (unsigned long long)(on * 1000 / hz), (unsigned long long)(again * 1000 / hz));
	}
	/* trap_ticks 给得离谱也不能让时间倒退 */
	uint64_t big = time_round(1, CTFDBG_BPF_SHADOW, hz);
	pid_t p = spawn(child_sleep);
	struct ctfdbg_timing tm = { .pid = p, .enable = 1 }, bad = { .pid = 999999, .enable = 1 };
	int fd2 = open(CTFDBG_DEV, O_RDWR);
	int r1 = ioctl(fd, CTFDBG_SET_TIMING, &tm), r2 = ioctl(fd2, CTFDBG_SET_TIMING, &tm), e2 = errno;
	int r3 = ioctl(fd, CTFDBG_SET_TIMING, &bad), e3 = errno;
	close(fd2);
	tm.enable = 0;
	int r4 = ioctl(fd, CTFDBG_SET_TIMING, &tm);
	CHECK(big != ~0ull && !r1 && r2 == -1 && e2 == EBUSY && r3 == -1 && e3 == ESRCH && !r4 && cntvct() > me0,
	      "计时补偿：时间不倒退，参数检查，其他进程不受影响");
	reap(p);
}

/* ---- 目标自带的断点检测(按样本里的做法实现一遍)，带着断点跑都不应察觉 ---- */
uint64_t det_data(void *lock, void *target);	/* 返回 20 轮里 STXR 失败的次数 */
uint64_t det_exec(void *lock, void *fn);
uint64_t llsc_inc(volatile uint64_t *p, uint64_t n);
extern uint32_t llsc_mid[];
asm(".text\n.balign 4\n.global det_data\n.type det_data,%function\n"
"det_data:\n"
"	mov x5, #20\n	mov x6, #0\n"
"1:	ldxr w2, [x0]\n"
"	ldr w3, [x1]\n"
"	stxr w4, w2, [x0]\n"
"	add x6, x6, x4\n	subs x5, x5, #1\n	b.ne 1b\n"
"	mov x0, x6\n	ret\n"
".global det_exec\n.type det_exec,%function\n"
"det_exec:\n"
"	mov x7, x30\n	mov x5, #20\n	mov x6, #0\n"
"1:	ldxr x2, [x0]\n"
"	blr x1\n"
"	stxr w4, x2, [x0]\n"
"	add x6, x6, x4\n	subs x5, x5, #1\n	b.ne 1b\n"
"	mov x0, x6\n	ret x7\n"
/* 普通的 LL/SC 自增；返回重试次数 */
".global llsc_inc\n.type llsc_inc,%function\n.global llsc_mid\n"
"llsc_inc:\n"
"	mov x6, #0\n"
"1:	ldxr x2, [x0]\n"
"llsc_mid:\n"
"	add x2, x2, #1\n"
"	stxr w4, x2, [x0]\n"
"	add x6, x6, x4\n"
"	cbnz w4, 1b\n"
"	subs x1, x1, #1\n	b.ne 1b\n"
"	mov x0, x6\n	ret\n");

static int det_mode;
static uint32_t *dcode;
static volatile uint64_t det_lock __attribute__((aligned(16)));
static volatile uint32_t self_data __attribute__((aligned(16)));
void self_nop(void);
asm(".text\n.balign 4\n.global self_nop\n.type self_nop,%function\nself_nop:\n	nop\n	ret\n");
static volatile int traps;
static void on_selftrap(int s, siginfo_t *si, void *uc)
{
	traps++;
	sh->tid2 = traps;
	((ucontext_t *)uc)->uc_mcontext.pc += 4;
}
static void *thr_llsc(void *a)
{
	llsc_inc(&watched[1], 3000);
	return NULL;
}
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x402
#define NT_ARM_HW_WATCH 0x403
#endif
struct hwdbg { uint32_t dbg_info, pad; struct { uint64_t addr; uint32_t ctrl, pad; } dbg_regs[16]; };
/* 样本的做法：短命子进程 ptrace 附加，读、写回读调试寄存器，再留下自检断点 */
static int ptrace_probe(pid_t t)
{
	struct hwdbg st, st2;
	struct iovec iov = { &st, sizeof(st) };
	int bad = 0, st_;

	if (ptrace(PTRACE_ATTACH, t, 0, 0)) return 1;
	waitpid(t, &st_, __WALL);
	for (int w = 0; w < 2; w++) {
		int set = w ? NT_ARM_HW_WATCH : NT_ARM_HW_BREAK;

		memset(&st, 0xff, sizeof(st));
		iov.iov_base = &st; iov.iov_len = sizeof(st);
		if (ptrace(PTRACE_GETREGSET, t, set, &iov)) return 2;
		int n = st.dbg_info & 0xff;
		for (int i = 0; i < n; i++)		/* 读取：应当全空 */
			if (st.dbg_regs[i].addr || st.dbg_regs[i].ctrl) bad |= 4;
		for (int i = 0; i < n; i++) {		/* 写满全部槽位再回读 */
			st.dbg_regs[i].addr = w ? (uintptr_t)&self_data + 64 + 8 * i : (uintptr_t)main + 4 * i;
			st.dbg_regs[i].ctrl = w ? 0x1f5 : 0x1e5;
		}
		iov.iov_len = 8 + 16 * n;
		if (ptrace(PTRACE_SETREGSET, t, set, &iov)) bad |= errno == ENOSPC ? 8 : 16;
		memset(&st2, 0, sizeof(st2));
		iov.iov_base = &st2; iov.iov_len = sizeof(st2);
		ptrace(PTRACE_GETREGSET, t, set, &iov);
		for (int i = 0; i < n; i++)
			if (st2.dbg_regs[i].addr != st.dbg_regs[i].addr || !(st2.dbg_regs[i].ctrl & 1)) bad |= 32;
		/* 只留一个自检点 */
		memset(&st.dbg_regs, 0, sizeof(st.dbg_regs));
		st.dbg_regs[0].addr = w ? (uintptr_t)&self_data : (uintptr_t)self_nop;
		st.dbg_regs[0].ctrl = w ? 0x1f5 : 0x1e5;
		iov.iov_base = &st; iov.iov_len = 8 + 16 * n;
		if (ptrace(PTRACE_SETREGSET, t, set, &iov)) bad |= 64;
	}
	ptrace(PTRACE_DETACH, t, 0, 0);
	return bad;
}
static void child_detect(void)
{
	wait_go();
	switch (det_mode) {
	case 0:		/* 独占监视器，数据访问：目标地址上有观察点 */
		sh->result = det_data((void *)&det_lock, (void *)&watched[0]);
		break;
	case 1:		/* 独占监视器，指令执行：目标处的 RET 上有断点 */
		sh->result = det_exec((void *)&det_lock, dcode + 2);
		break;
	case 2:		/* 独占监视器，读一张下了断点的代码页 */
		sh->result = det_data((void *)&det_lock, dcode + 2);
		break;
	case 3: {	/* 页表切换测量：同一页交替读和执行 */
		uint64_t t[2][10][2], base[2] = { ~0ull, ~0ull }, hz;
		int det = 0;

		asm volatile("mrs %0, cntfrq_el0" : "=r"(hz));
		for (int pg_ = 1; pg_ >= 0; pg_--)	/* 第 1 页没有断点，取基线 */
			for (int i = 0; i < 10; i++) {
				uint32_t *ret = dcode + pg_ * 1024 + 2;
				uint64_t a = cntvct();
				uint32_t v = *(volatile uint32_t *)ret;
				uint64_t b = cntvct();
				((void (*)(void))ret)();
				uint64_t c = cntvct();
				if (v != 0xd65f03c0) sh->result |= 1ull << 32;
				t[pg_][i][0] = b - a; t[pg_][i][1] = c - b;
				if (pg_) for (int k = 0; k < 2; k++) if (t[1][i][k] < base[k]) base[k] = t[1][i][k];
			}
		for (int i = 0; i < 10; i++)
			det += t[0][i][0] > 10 * base[0] && t[0][i][1] > 10 * base[1] &&
			       t[0][i][0] * 2000000 > hz && t[0][i][1] * 2000000 > hz;
		sh->result |= det;
		sh->counter = ((uint64_t (*)(uint64_t))dcode)(1);	/* 断点还在 */
		break;
	}
	case 4: {	/* 断点/观察点落在 LL/SC 序列里：不能死循环，也不能丢更新 */
		pthread_t th[2];

		watched[1] = 0;
		for (int i = 0; i < 2; i++) pthread_create(&th[i], NULL, thr_llsc, NULL);
		for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);
		sh->result = watched[1];
		break;
	}
	case 5: {	/* 寄存器读取、写入回读、自检断点、TracerPid */
		struct sigaction sa = { .sa_sigaction = on_selftrap, .sa_flags = SA_SIGINFO };
		char l[128];
		int st = 0, tracer = -1;
		pid_t me = getpid(), h = fork();

		if (!h) _exit(ptrace_probe(me));
		waitpid(h, &st, 0);
		sh->result = WEXITSTATUS(st);
		sh->counter = 1;
		sigaction(SIGTRAP, &sa, NULL);
		self_nop();
		self_data = 1;
		if (traps != 2) sh->result |= 128;
		sh->counter = 2;
		FILE *f = fopen("/proc/self/status", "r");
		while (fgets(l, sizeof(l), f)) sscanf(l, "TracerPid: %d", &tracer);
		fclose(f);
		if (tracer) sh->result |= 256;
		for (int i = 0; i < 5; i++) { target_fn(i); watched[0] = i; }
		break;
	}
	}
	sh->done = 1;
	for (;;) pause();
}
static int det_run(int mode, int ms, uint64_t *res)
{
	struct ctfdbg_event e;
	int n = 0;

	double end = now_s() + ms / 1000.0;

	sh->go = 1;
	while (!sh->done && now_s() < end)
		if (next_event(&e, 1)) n++;
	while (now_s() < end && next_event(&e, 30)) n++;
	*res = sh->done ? sh->result : ~0ull;
	return n;
}
static void test_detect(void)
{
	int saved = xflags;
	uint64_t r;
	pid_t p;
	int n;

	xflags = 0;
	dcode = mkcode(7, 5);

	det_mode = 0;
	p = spawn(child_detect);
	add_bp(p, CTFDBG_BP_R, (uintptr_t)&watched[0], 4, 0, NULL);
	n = det_run(0, 3000, &r);
	CHECK(n == 20 && r <= 1, "独占监视器检测(数据访问)：观察点命中 %d 次，STXR 失败 %lld/20", n, (long long)r);
	del_all(); reap(p);

	for (int k = 0; k < 2; k++) {
		det_mode = 1;
		p = spawn(child_detect);
		add_bp(p, CTFDBG_BP_X, (uintptr_t)(dcode + 2), 4, k ? CTFDBG_BPF_SHADOW : 0, NULL);
		n = det_run(1, 3000, &r);
		CHECK(n == 20 && r <= 1, "[%s] 独占监视器检测(指令执行)：断点命中 %d 次，STXR 失败 %lld/20",
		      k ? "影子页" : "硬件", n, (long long)r);
		del_all(); reap(p);
	}

	det_mode = 2;
	p = spawn(child_detect);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)dcode, 4, CTFDBG_BPF_SHADOW, NULL);
	n = det_run(2, 3000, &r);
	CHECK(!n && r <= 1, "独占监视器检测(读下了断点的代码页)：STXR 失败 %lld/20", (long long)r);
	del_all(); reap(p);

	det_mode = 3;
	p = spawn(child_detect);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)dcode, 4, CTFDBG_BPF_SHADOW, NULL);
	n = det_run(3, 3000, &r);
	/* 模拟器里偶尔有一两轮被时钟中断拖慢 */
	CHECK(n == 1 && r <= 3 && sh->counter == 8, "页表切换测量：读与执行交替 10 轮，判为异常 %lld 轮(阈值 6)，断点仍有效 (%d)",
	      (long long)r, n);
	del_all(); reap(p);

	for (int k = 0; k < 4; k++) {
		static const char *what[] = { "硬件断点在序列中间", "影子页断点在序列中间", "写观察点", "读写观察点" };

		det_mode = 4;
		p = spawn(child_detect);
		if (k < 2) add_bp(p, CTFDBG_BP_X, (uintptr_t)llsc_mid, 4, k ? CTFDBG_BPF_SHADOW : 0, NULL);
		else add_bp(p, k == 2 ? CTFDBG_BP_W : CTFDBG_BP_RW, (uintptr_t)&watched[1], 8, 0, NULL);
		n = det_run(4, 60000, &r);
		CHECK(r == 6000 && n >= 6000, "LL/SC 自增 2 线程各 3000 次，%s：结果 %lld，命中 %d", what[k], (long long)r, n);
		del_all(); reap(p);
	}

	det_mode = 5;
	p = spawn(child_detect);
	n = det_run(5, 5000, &r);
	CHECK(!r && !n, "对照：不下断点时同一套检测的结果 (%llx, 进度 %d, trap %d)", (unsigned long long)r, (int)sh->counter, sh->tid2);
	reap(p);
	p = spawn(child_detect);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	add_bp(p, CTFDBG_BP_W, (uintptr_t)&watched[0], 8, 0, NULL);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target2, 4, CTFDBG_BPF_SHADOW, NULL);
	n = det_run(5, 5000, &r);
	CHECK(!r && n == 10, "ptrace 读调试寄存器为空、写满回读一致、自检断点照常收到 SIGTRAP、TracerPid 为 0 (结果 %llx，我们的命中 %d, 进度 %d/%llx)",
	      (unsigned long long)r, n, (int)sh->counter, (unsigned long long)sh->result);
	del_all(); reap(p);

	munmap(dcode, 8192);
	xflags = saved;
}

/* ---- 大页映射的代码 ---- */
static uint32_t *hcode;
static void child_thp(void)
{
	wait_go();
	for (int i = 0; i < 10; i++) sh->result += ((fn_t)hcode)(i);
	sh->done = 1;
	for (;;) pause();
}
static void test_thp(void)
{
	size_t M = 2 << 20;
	char *raw = mmap(0, 2 * M, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *h = (char *)(((uintptr_t)raw + M - 1) & ~(M - 1));
	struct ctfdbg_vtop t0, t1;
	uint32_t got[2] = { 0 };

	madvise(h, M, MADV_HUGEPAGE);
	memset(h, 0, M);
	hcode = (uint32_t *)(h + 0x154000);
	hcode[0] = 0x91000400;	/* add x0, x0, #1 */
	hcode[1] = 0xd65f03c0;	/* ret */
	__builtin___clear_cache((char *)hcode, (char *)hcode + 8);
	mprotect(h, M, 5);
	pid_t p = spawn(child_thp);
	t0 = t1 = (struct ctfdbg_vtop){ .pid = p, .vaddr = (uintptr_t)hcode };
	ioctl(fd, CTFDBG_VTOP, &t0);
	int r = add_bp(p, CTFDBG_BP_X, (uintptr_t)hcode, 4, CTFDBG_BPF_SHADOW, NULL);
	ioctl(fd, CTFDBG_VTOP, &t1);
	sh->go = 1;
	wait_done(3000);
	int n = drain();
	if (t0.map_size != M)
		printf("  注意: 本内核没给出大页 (map_size=%llu)\n", (unsigned long long)t0.map_size);
	CHECK(!r && n == 10 && sh->result == 55 && t1.map_size == 4096 &&
	      rd(CTFDBG_READ_MEM, p, (uintptr_t)hcode, got, 8) == 8 && got[0] == 0x91000400,
	      "大页映射的代码上下影子页断点 (%lluK -> %lluK, n=%d)", (unsigned long long)t0.map_size >> 10,
	      (unsigned long long)t1.map_size >> 10, n);
	del_all();
	reap(p);
	munmap(raw, 2 * M);
}

/* ---- 条件、采集、mmap 缓冲 ---- */
static int add_bp_ex(struct ctfdbg_bp *b)
{
	if (b->type == CTFDBG_BP_X) b->flags |= xflags;
	if (!b->len) b->len = b->type == CTFDBG_BP_X ? 4 : 8;
	return ioctl(fd, CTFDBG_BP_ADD, b) ? -errno : 0;
}
static int run_calls(struct ctfdbg_bp *b, struct ctfdbg_event *first)
{
	struct ctfdbg_event e;
	pid_t p = spawn(child_calls);
	int n = 0;

	b->pid = p;
	if (b->tid == -1) b->tid = p;
	if (add_bp_ex(b)) n = -1000;
	sh->go = 1;
	if (!wait_done(5000)) n = -2000;
	while (next_event(&e, 0)) if (!n++ && first) *first = e;
	del_all();
	reap(p);
	return n;
}
extern char __executable_start[], etext[];
static void child_cap(void)
{
	static char buf[32] = "captured-by-ctfdbg";

	wait_go();
	for (int i = 0; i < 3; i++) target2(buf, i);
	sh->done = 1;
	for (;;) pause();
}
static void test_filter(void)
{
	struct ctfdbg_event e;
	struct ctfdbg_bp b;
	int n, m, k, j;

	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .ncond = 2,
		.cond = { { .reg = 0, .op = CTFDBG_CMP_GE, .value = 10 }, { .reg = 0, .op = CTFDBG_CMP_LT, .value = 20 } } };
	n = run_calls(&b, &e);
	b.skip = 3;
	m = run_calls(&b, &e);
	CHECK(n == 10 && m == 7 && e.regs[0] == 13, "[%s] 条件断点 10<=x0<20 命中 %d，再跳过 3 次命中 %d", kind, n, m);

	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .ncond = 3,
		.cond = { { .reg = 0, .op = CTFDBG_CMP_AND, .value = 1 }, { .reg = CTFDBG_REG_PC, .op = CTFDBG_CMP_EQ, .value = (uintptr_t)target_fn },
			  { .reg = 0, .op = CTFDBG_CMP_NE, .value = 7 } } };
	n = run_calls(&b, NULL);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .tid = -1 };
	m = run_calls(&b, NULL);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .tid = 1 };
	k = run_calls(&b, NULL);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .flags = CTFDBG_BPF_STOP, .ncond = 1,
		.cond = { { .reg = 0, .op = CTFDBG_CMP_GT, .value = 1000 } } };
	j = run_calls(&b, NULL);
	CHECK(n == 49 && m == 100 && k == 0 && j == 0, "[%s] 位测试/!=/pc 条件 %d，按线程过滤 %d/%d，条件不成立时不停住 (%d)", kind, n, m, k, j);

	pid_t q = spawn(child_calls);
	b = (struct ctfdbg_bp){ .pid = q, .type = CTFDBG_BP_X, .addr = (uintptr_t)target_fn, .ncond = 1,
		.cond = { { .reg = 0, .op = CTFDBG_CMP_LT, .value = 10 } } };
	n = add_bp_ex(&b);
	sh->go = 1;
	wait_done(5000);
	struct ctfdbg_bp_stat st = { .id = b.id }, st2 = { .id = b.id + 1000 };
	n |= ioctl(fd, CTFDBG_BP_STAT, &st);
	CHECK(!n && st.hits == 100 && st.reported == 10 && !st.unarmed &&
	      ioctl(fd, CTFDBG_BP_STAT, &st2) == -1 && errno == ENOENT, "[%s] 断点统计：触发 %llu，上报 %llu", kind,
	      (unsigned long long)st.hits, (unsigned long long)st.reported);
	del_all();
	reap(q);

	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = 0x1000, .ncond = 5 };
	n = add_bp_ex(&b);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = 0x1000, .ncond = 1, .cond = { { .reg = 33 } } };
	m = add_bp_ex(&b);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = 0x1000, .cap = { { .reg = 0, .len = 65 } } };
	k = add_bp_ex(&b);
	b = (struct ctfdbg_bp){ .type = CTFDBG_BP_X, .addr = 0x1000, .flags = 8 };
	j = add_bp_ex(&b);
	CHECK(n == -EINVAL && m == -EINVAL && k == -EINVAL && j == -EINVAL, "非法的条件和采集参数被拒绝");

	pid_t p = spawn(child_cap);
	b = (struct ctfdbg_bp){ .pid = p, .type = CTFDBG_BP_X, .addr = (uintptr_t)target2, .flags = CTFDBG_BPF_BACKTRACE,
		.cap = { { .reg = 0, .len = 19, .offset = 0 }, { .reg = 0, .len = 8, .offset = 0x7f000000 } } };
	n = add_bp_ex(&b);
	sh->go = 1;
	wait_done(3000);
	n |= !next_event(&e, 100);
	CHECK(!n && e.cap[0].len == 19 && !strcmp((char *)e.cap[0].data, "captured-by-ctfdbg") && e.cap[0].addr == e.regs[0] &&
	      e.cap[1].len == 0 && e.cap[1].addr == e.regs[0] + 0x7f000000,
	      "[%s] 命中时采集内存，读不到的留空", kind);
	CHECK(!n && e.bt_len >= 3 && e.bt[0] == e.regs[30] && e.bt[0] - (uintptr_t)child_cap < 256 &&
	      e.bt[1] > (uintptr_t)__executable_start && e.bt[1] < (uintptr_t)etext && e.bt[2] < (uintptr_t)etext,
	      "[%s] 调用栈回溯并去掉 PAC (%u 层)", kind, e.bt_len);
	del_all();
	reap(p);
}
static void *ring_ev(struct ctfdbg_ring *r, uint64_t i) { return (char *)r + r->data_off + (i % r->size) * r->event_size; }
static void test_ring(void)
{
	struct ctfdbg_info inf;
	struct ctfdbg_event e, *q;
	struct pollfd pf = { .events = POLLIN };
	int main_fd = fd, ok = 1, n;

	ioctl(fd, CTFDBG_GET_INFO, &inf);
	fd = open(CTFDBG_DEV, O_RDWR);
	struct ctfdbg_ring *r = mmap(0, inf.ring_bytes, 3, MAP_SHARED, fd, 0);
	CHECK(r != MAP_FAILED && r->size >= 4096 && r->event_size == sizeof(e) && !r->head &&
	      mmap(0, inf.ring_bytes + 4096, 3, MAP_SHARED, fd, 0) == MAP_FAILED, "mmap 事件缓冲 (%u 字节)", inf.ring_bytes);
	if (r == MAP_FAILED) { close(fd); fd = main_fd; return; }
	pf.fd = fd;

	pid_t p = spawn(child_calls);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_SHADOW, NULL);
	sh->go = 1;
	wait_done(3000);
	n = poll(&pf, 1, 0);
	for (uint64_t i = 0; i < r->head; i++) {
		q = ring_ev(r, i);
		ok &= q->regs[0] == i && q->seq == i + 1 && q->pc == (uintptr_t)target_fn;
	}
	ok &= r->head == 100 && n == 1;
	r->tail = r->head;
	CHECK(ok && poll(&pf, 1, 0) == 0, "通过 mmap 读到 100 个事件，写回 tail 后 poll 为空");
	del_all();
	reap(p);

	/* 不取走：写满后丢弃并计数；read() 与 mmap 看到的是同一队列 */
	code = mkcode(1000, 5);
	p = spawn(child_hot);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)code, 4, CTFDBG_BPF_SHADOW, NULL);
	sh->go = 1;
	wait_done(20000);
	uint64_t h = r->head, t = r->tail;
	ok = h - t == r->size && r->lost == 8000 - r->size && read(fd, &e, sizeof(e)) == sizeof(e) &&
	     e.seq == 101 && r->tail == t + 1;
	CHECK(ok, "缓冲写满后丢弃并计数 (%llu 个，丢 %llu)", (unsigned long long)(h - t), (unsigned long long)r->lost);
	/* tail 写坏：驱动当作已读完，不越界 */
	r->tail = ~0ull;
	r->size = 0;
	r->data_off = 1 << 30;
	sh->go = 1;
	usleep(100000);
	ok = r->head == h + 1 && poll(&pf, 1, 0) == 0;
	r->tail = h;
	n = read(fd, &e, sizeof(e));
	CHECK(ok && n == sizeof(e) && e.seq == 4197 && e.lost == 3904 && r->tail == h + 1, "用户态写坏缓冲头后驱动仍正常");
	del_all();
	reap(p);
	munmap(code, 8192);
	close(fd);
	ok = r->head == h + 1;		/* 映射还在，内存不能被释放 */
	munmap(r, inf.ring_bytes);
	fd = main_fd;
	CHECK(ok, "关闭 fd 后映射仍可读");
}

/* ---- 硬件执行断点专属 ---- */
extern long raw_fork(void);
asm(".text\n.balign 4\n.global raw_fork\nraw_fork:\n	mov x0, #17\n	mov x1, #0\n	mov x2, #0\n"
"	mov x3, #0\n	mov x4, #0\n	mov x8, #220\n	svc #0\n	ret\n");

static void *thr_svc(void *a)
{
	uint64_t me = getpid();

	for (int i = 0; i < 1000; i++)
		if (do_svc() != me) __sync_fetch_and_or(&sh->result, 1);
	return a;
}
static void child_svc_threads(void)
{
	pthread_t t[8];

	wait_go();
	for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, thr_svc, 0);
	for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
	sh->done = 1;
	wait_go();
	do_svc();
	for (;;) pause();
}
static void on_ssig(int s, siginfo_t *si, void *uc)
{
	(void)s; (void)si; (void)uc;
	sh->counter++;
	do_svc();
}
static void child_svc_signal(void)
{
	struct sigaction sa = { .sa_sigaction = on_ssig, .sa_flags = SA_SIGINFO };
	pid_t me = getpid();

	sigaction(SIGUSR1, &sa, 0);
	wait_go();
	if (!fork()) {
		while (!sh->done && getppid() == me) { kill(me, SIGUSR1); usleep(100); }
		_exit(0);
	}
	for (int i = 0; i < 5; i++) thr_svc(0);
	signal(SIGUSR1, SIG_IGN);
	sh->done = 1;
	wait_go();
	do_svc();
	for (;;) pause();
}
static void child_fork20(void)
{
	wait_go();
	for (int i = 0; i < 20; i++) {
		int st = -1;
		long c = raw_fork();
		if (!c) syscall(SYS_exit_group, 7);
		if (waitpid(c, &st, 0) != c || WEXITSTATUS(st) != 7) sh->result = 1;
	}
	sh->done = 1;
	for (;;) pause();
}
static int perf_x(pid_t p, void *addr, int disabled)
{
	struct perf_event_attr a = {
		.type = PERF_TYPE_BREAKPOINT, .size = sizeof(a),
		.bp_type = HW_BREAKPOINT_X, .bp_addr = (uintptr_t)addr, .bp_len = 4,
		.disabled = disabled, .exclude_kernel = 1, .exclude_hv = 1, .sample_period = 1 << 30,
	};
	return syscall(SYS_perf_event_open, &a, p, -1, -1, 0);
}

static void test_hwx(void)
{
	struct ctfdbg_event e;
	struct ctfdbg_info inf;
	int i, n, m, r, ok, pf[32];
	long total;
	pid_t p;

	code = mkcode(1000, 5);
	test_hot(0, "[硬件] 字面量指令");
	test_hot(1, "[硬件] XOL 指令");
	munmap(code, 8192);

	void (*fn[2])(void) = { child_svc_threads, child_svc_signal };
	for (int k = 0; k < 2; k++) {
		p = spawn(fn[k]);
		r = add_bp(p, CTFDBG_BP_X, (uintptr_t)do_svc + 4, 4, 0, NULL);
		sh->go = 1;
		total = count_hits(20000);
		long want = k ? 5000 + sh->counter : 8000;
		CHECK(!r && total == want && !sh->result, "[硬件] 断在 svc 上，%s：命中 %ld/%ld",
		      k ? "信号打断" : "8 线程", total, want);
		del_all();
		reap(p);
	}

	/* svc 和其后一条同时下断 */
	p = spawn(child_svc_threads);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)do_svc + 4, 4, 0, NULL);
	r |= add_bp(p, CTFDBG_BP_X, (uintptr_t)do_svc + 8, 4, 0, NULL);
	sh->go = 1;
	total = count_hits(20000);
	CHECK(!r && total == 16000 && !sh->result, "[硬件] svc 与下一条同时下断：命中 %ld/16000", total);
	del_all();
	reap(p);

	p = spawn(child_fork20);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)raw_fork + 24, 4, 0, NULL);
	sh->go = 1;
	ok = wait_done(10000);
	n = drain();
	CHECK(!r && ok && n == 20 && !sh->result, "[硬件] 断在 fork 的 svc 上，子进程正常 (%d)", n);
	del_all();
	reap(p);

	/* 目标自己的 BRK；x 与 hx 同处一地 */
	code = mkcode(1000, 7);
	code[1] = 0xd4200000;
	__builtin___clear_cache((char *)code, (char *)code + 16);
	mprotect(code, 8192, 5);
	for (int k = 0; k < 2; k++) {
		p = spawn(child_brk);
		r = add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + 1), 4, 0, NULL);
		if (k) r |= add_bp(p, CTFDBG_BP_X, (uintptr_t)(code + 1), 4, CTFDBG_BPF_SHADOW, NULL);
		sh->go = 1;
		ok = wait_done(3000);
		n = drain();
		CHECK(!r && ok && sh->tid2 == 10 && n == 10 + k * 10, "[硬件] 目标自带 BRK 仍收到 SIGTRAP (x+hx=%d n=%d trap=%d)", k, n, sh->tid2);
		del_all();
		reap(p);
	}
	munmap(code, 8192);
	p = spawn(child_calls);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	r |= add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_SHADOW, NULL);
	sh->go = 1;
	ok = wait_done(3000);
	n = drain();
	CHECK(!r && ok && n == 200, "x 与 hx 在同一地址各命中一次 (%d/200)", n);
	del_all();
	reap(p);

	/* 不占 perf 槽位 */
	ioctl(fd, CTFDBG_GET_INFO, &inf);
	p = spawn(child_sleep);
	for (n = 0; n < 32 && !add_bp(p, CTFDBG_BP_X, 0x1000 + n * 4, 4, 0, NULL); n++) ;
	for (m = 0; m < 32 && (pf[m] = perf_x(p, target_fn, 1)) >= 0; m++) ;
	CHECK(n == (int)inf.num_brps && m == n, "[硬件] 装满 %d 个后，perf 槽位仍全部空闲 (%d)", n, m);
	for (i = 0; i < m; i++) close(pf[i]);
	del_all();
	reap(p);

	p = spawn(child_calls);
	int f = perf_x(p, target_fn, 0);
	r = add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL);
	sh->go = 1;
	ok = wait_done(5000);
	n = drain();
	uint64_t cnt = 0;
	ok &= read(f, &cnt, 8) == 8;
	close(f);
	(void)e;
	CHECK(!r && ok && n == 100 && cnt == 100, "[硬件] 与 perf 执行断点共存 (%d,%d)", n, (int)cnt);
	del_all();
	reap(p);
}

/* ---- 命令行工具 ---- */
static int cli(char *out, size_t n, char *const argv[])
{
	int pp[2], st = -1;
	ssize_t got, len = 0;

	pipe(pp);
	pid_t c = fork();
	if (!c) { dup2(pp[1], 1); close(pp[0]); close(pp[1]); execv("/ctfdbg", argv); _exit(127); }
	close(pp[1]);
	while ((got = read(pp[0], out + len, n - 1 - len)) > 0) {
		len += got;
		out[len] = 0;
		/* 断点都装好了，放行目标 */
		if (strstr(out, "Ctrl-C")) sh->go = 1;
	}
	out[len] = 0;
	close(pp[0]);
	waitpid(c, &st, 0);
	return st;
}
/* 造一个 APK：里面的 libt.so 未压缩、按页对齐；子进程把它直接映射进来 */
#define APK_SO_OFF 8192
static void *apk_map;
static void child_apk(void)
{
	int f = open("/t.apk", O_RDONLY);

	apk_map = mmap(0, 8192, PROT_READ | PROT_EXEC, MAP_PRIVATE, f, APK_SO_OFF);
	sh->result = (uintptr_t)apk_map;
	sh->done = 1;
	wait_go();
	for (int i = 0; i < 3; i++) ((fn_t)apk_map)(i);
	sh->done = 2;
	for (;;) pause();
}
static void put16(uint8_t *p, unsigned v) { p[0] = v; p[1] = v >> 8; }
static void put32(uint8_t *p, unsigned v) { put16(p, v); put16(p + 2, v >> 16); }
static void make_apk(void)
{
	static const char name[] = "lib/arm64-v8a/libt.so";
	static const uint32_t body[] = { 0x91000400 /* add x0, x0, #1 */, 0xd65f03c0 /* ret */ };
	unsigned nl = sizeof(name) - 1, extra = APK_SO_OFF - 30 - nl, size = 8192, cd = APK_SO_OFF + size;
	uint8_t *b = calloc(1, cd + 46 + nl + 22);

	put32(b, 0x04034b50); put32(b + 18, size); put32(b + 22, size); put16(b + 26, nl); put16(b + 28, extra);
	memcpy(b + 30, name, nl);
	memcpy(b + APK_SO_OFF, body, sizeof(body));
	put32(b + cd, 0x02014b50); put32(b + cd + 20, size); put32(b + cd + 24, size); put16(b + cd + 28, nl);
	memcpy(b + cd + 46, name, nl);
	uint8_t *e = b + cd + 46 + nl;
	put32(e, 0x06054b50); put16(e + 8, 1); put16(e + 10, 1); put32(e + 12, 46 + nl); put32(e + 16, cd);
	int f = open("/t.apk", O_CREAT | O_WRONLY | O_TRUNC, 0644);
	write(f, b, cd + 46 + nl + 22);
	close(f);
	free(b);
}
static void test_cli(void)
{
	static char out[16384];
	char s[16], a[64], want[64];
	pid_t p = spawn(child_calls);
	int ok = 1;

	add_bp(p, CTFDBG_BP_X, 0x1000, 4, 0, 0);
	snprintf(s, sizeof(s), "%d", p);
	char *cmds[][8] = { { "ctfdbg", "info" }, { "ctfdbg", "mm", s }, { "ctfdbg", "read", s, "init+0", "32" },
			    { "ctfdbg", "vtop", s, "init+0" }, { "ctfdbg", "maps", s } };
	for (unsigned i = 0; i < sizeof(cmds) / sizeof(*cmds); i++)
		CHECK(!cli(out, sizeof(out), cmds[i]) && out[0], "CLI %s", cmds[i][1]);
	del_all();
	reap(p);

	make_apk();
	p = spawn(child_apk);
	wait_done(3000);
	snprintf(s, sizeof(s), "%d", p);
	char *c1[] = { "ctfdbg", "addr", s, "libt.so+0x4", 0 };
	snprintf(want, sizeof(want), "%llx t.apk!libt.so+0x4\n", (unsigned long long)sh->result + 4);
	ok = !cli(out, sizeof(out), c1) && !strcmp(out, want);
	CHECK(ok, "CLI 按名字找到 APK 内直接映射的 so (%s)", strtok(out, "\n"));
	snprintf(a, sizeof(a), "0x%llx", (unsigned long long)(uintptr_t)target_fn + 4);
	char *c2[] = { "ctfdbg", "addr", s, a, 0 };
	snprintf(want, sizeof(want), "init+0x%llx", (unsigned long long)((uintptr_t)target_fn + 4 - (uintptr_t)__executable_start));
	CHECK(!cli(out, sizeof(out), c2) && strstr(out, want), "CLI 地址显示为 模块+偏移 (%s)", strtok(out, "\n"));

	/* 一次下两个断点，带条件、采集和回溯 */
	char *c3[] = { "ctfdbg", "bp", s, "x", "libt.so", "-if", "x0>=1", "-cap", "sp:16", "-bt",
		       "hx", "libt.so+4", "-if", "x0==3", "-skip", "0", "-n", "3", 0 };
	int st = cli(out, sizeof(out), c3);
	int n1 = 0, n2 = 0;
	for (char *q = out; (q = strstr(q, "] bp1 exec")); q++) n1++;
	for (char *q = out; (q = strstr(q, "] bp2 exec")); q++) n2++;
	CHECK(!st && n1 == 2 && n2 == 1 && strstr(out, "t.apk!libt.so+0x4") && strstr(out, "  #0 ") && strstr(out, "init+0x"),
	      "CLI 多个断点、条件、采集、回溯 (st=%d bp1=%d bp2=%d)", st, n1, n2);
	if (st || n1 != 2 || n2 != 1) printf("%.1500s\n", out);
	reap(p);
	unlink("/t.apk");
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "exec-child")) {
		target_fn(2);
		return 42;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	mkdir("/proc", 0755); mkdir("/dev", 0755); mkdir("/sys", 0755);
	mount("proc", "/proc", "proc", 0, 0);
	mount("dev", "/dev", "devtmpfs", 0, 0);
	mount("sys", "/sys", "sysfs", 0, 0);
	if (!isatty(1)) { int c = open("/dev/console", O_RDWR); dup2(c, 1); dup2(c, 2); }
	sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

	klogctl(5, NULL, 0);	/* 忽略加载驱动之前的内核日志 */
	int k = open("/ctfdbg.ko", O_RDONLY);
	int r = syscall(__NR_finit_module, k, "", 0);
	CHECK(!r, "加载模块 (%s)", r ? strerror(errno) : "ok");
	/* GKI 没有 devtmpfs，真机上由 ueventd 创建节点 */
	unsigned int maj = 0, min = 0;
	FILE *df = fopen("/sys/class/misc/ctfdbg/dev", "r");
	if (df) { fscanf(df, "%u:%u", &maj, &min); fclose(df); }
	mknod(CTFDBG_DEV, S_IFCHR | 0600, makedev(maj, min));
	fd = open(CTFDBG_DEV, O_RDWR);
	CHECK(fd >= 0, "打开设备");
	if (fd >= 0) {
		test_mem();
		test_huge();
		test_branches();
		test_xom();
		test_trace();
		test_stop();
		test_threads();
		test_misc();
		test_hwx();
		test_filter();
		xflags = CTFDBG_BPF_SHADOW;
		kind = "影子页";
		test_branches();
		test_xom();
		test_trace();
		test_stop();
		test_threads();
		test_misc();
		test_shadow();
		test_filter();
		test_seq(emu_seq, emu_seq_end, 0x3141592653589793ull, "模拟的整数指令");
		test_ring();
		test_thp();
		test_forkxol();
		test_timing();
		test_detect();
		test_watch();
		xflags = 0;
		test_cli();
		close(fd);
		CHECK(!syscall(__NR_delete_module, "ctfdbg", 0), "卸载模块");
	}
	static char log[1 << 20];
	int n = klogctl(3, log, sizeof(log) - 1);
	log[n > 0 ? n : 0] = 0;
	const char *bad[] = { "WARNING:", "BUG:", "Oops", "CFI failure", "ctfdbg: bp", "hooks failed", "not found", "Unknown symbol", "Bad page", "Bad rss" };
	int dirty = 0;
	for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
		char *q = strstr(log, bad[i]);
		if (q) { printf("  日志: %.1500s\n", q); dirty = 1; }
	}
	CHECK(!dirty, "内核日志无异常");
	printf("RESULT fails=%d\n", fails);
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
