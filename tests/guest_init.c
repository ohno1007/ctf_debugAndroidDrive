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
#define CHECK(c, ...) do { \
	int ok_ = !!(c); \
	printf("%s: ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); puts(""); \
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

static void child_branches(void)
{
	wait_go();
	sh->result = branches(6);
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

static void test_branches(void)
{
	static int expect[1024];
	uint64_t want = branches(6);
	uint32_t *start = (uint32_t *)branches, *end = branches_end;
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
	CHECK(!bad && end - start > 100 && expect[0] == 1, "逐条指令下断，命中次数与 ptrace 单步一致 (%zu 条, %d 次命中)",
	      (size_t)(end - start), total);
}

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

static int drain(void) { struct ctfdbg_event e; int n = 0; while (next_event(&e, 0)) n++; return n; }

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
		xflags = CTFDBG_BPF_SHADOW;
		kind = "影子页";
		test_branches();
		test_xom();
		test_trace();
		test_stop();
		test_threads();
		test_misc();
		test_shadow();
		test_watch();
		xflags = 0;
		pid_t p = spawn(child_calls);
		char s[16], a[32];
		add_bp(p, CTFDBG_BP_X, 0x1000, 4, 0, 0);
		snprintf(s, sizeof(s), "%d", p);
		snprintf(a, sizeof(a), "init+0x%llx", 0ull);
		for (int i = 0; i < 4; i++) {
			char *cmds[4][8] = {
				{ "ctfdbg", "info" }, { "ctfdbg", "mm", s },
				{ "ctfdbg", "read", s, a, "32" }, { "ctfdbg", "vtop", s, a } };
			pid_t c = fork();
			if (!c) { execv("/ctfdbg", cmds[i]); _exit(127); }
			int st;
			waitpid(c, &st, 0);
			CHECK(!st, "CLI %s", cmds[i][1]);
		}
		reap(p);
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
