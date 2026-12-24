// SPDX-License-Identifier: GPL-2.0
/* 在 QEMU 里作为 /init 运行：加载驱动、逐项测试、关机 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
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
#include <unistd.h>

#include "../driver/ctfdbg_uapi.h"

static int fd, fails;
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
"12:	mov x3, #0x7fffffffffffffff\n"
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

static pid_t spawn(void (*fn)(void))
{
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
	CHECK(sh->done && sh->result == 145 && n == 10, "只可执行页上的断点 (n=%d)", n);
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

	CHECK(!add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, 0, NULL), "执行断点安装");
	sh->go = 1;
	wait_done(3000);
	while (next_event(&e, 0)) {
		ok &= e.regs[0] == (uint64_t)n && e.pc == (uintptr_t)target_fn &&
		      e.tid == p;
		n++;
	}
	CHECK(ok && n == 100 && sh->done, "命中 100 次且 x0 正确 (n=%d)", n);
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
	CHECK(n == 300 && sh->done, "相邻和重复断点 (n=%d)", n);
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
	CHECK(ok && sh->counter == 0, "命中后线程停住");
	tid = e.tid;
	ok = !ioctl(fd, CTFDBG_CONT, &tid) && next_event(&e, 2000);
	usleep(50000);
	CHECK(ok && sh->counter == 1 && e.regs[0] == 1, "CONT 后运行到下次命中");
	del_all();
	CHECK(wait_done(3000) && sh->counter == 100, "删除断点会放行停住的线程");
	reap(p);

	p = spawn(child_calls);
	add_bp(p, CTFDBG_BP_X, (uintptr_t)target_fn, 4, CTFDBG_BPF_STOP, NULL);
	sh->go = 1;
	next_event(&e, 2000);
	close(fd);
	CHECK(wait_done(3000), "关闭 fd 会放行停住的线程");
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
	CHECK(i < 2000, "停住的线程可以被 SIGKILL");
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
	CHECK(b.threads == 5, "安装到全部线程 (%u)", b.threads);
	sh->result = 2;
	while (sh->result != 3) usleep(1000);
	CHECK(!ioctl(fd, CTFDBG_BP_SYNC), "BP_SYNC 覆盖新线程");
	sh->go = 1;
	uint64_t lost = 0;
	for (int i = 0; i < 30000 && !(sh->done && !next_event(&e, 0)); i++)
		if (next_event(&e, 1)) { n++; lost = e.lost; }
	(void)n;
	CHECK(sh->done && sh->counter == 8000, "8 线程并发命中后全部完成");
	/* 事件总数 = 成功序号 + 丢弃数 */
	printf("  seq=%llu lost>=%llu\n", (unsigned long long)e.seq, (unsigned long long)lost);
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
	      "execve 后旧断点自动失效 (n=%d st=%x)", n, st);
	del_all();

	p = spawn(child_sleep);
	CHECK(add_bp(p, CTFDBG_BP_X, 0xffff800080000000ull & ~(0xffull << 56), 4, 0, 0) == -EINVAL &&
	      add_bp(p, CTFDBG_BP_X, 0x1002, 4, 0, 0) == -EINVAL &&
	      add_bp(p, CTFDBG_BP_W, 0x1006, 4, 0, 0) == -EINVAL &&
	      add_bp(p, 8, 0x1000, 4, 0, 0) == -EINVAL &&
	      add_bp(getpid(), CTFDBG_BP_X, 0x1000, 4, 0, 0) == -EINVAL &&
	      add_bp(999999, CTFDBG_BP_X, 0x1000, 4, 0, 0) == -ESRCH, "非法参数被拒绝");
	struct ctfdbg_info inf;
	ioctl(fd, CTFDBG_GET_INFO, &inf);
	int i, r = 0;
	for (i = 0; i < 32 && !(r = add_bp(p, CTFDBG_BP_X, 0x1000 + i * 4, 4, 0, 0)); i++)
		;
	CHECK(i == (int)inf.num_brps && r == -ENOSPC, "槽用尽返回 ENOSPC (%d)", i);
	del_all();
	CHECK(!add_bp(p, CTFDBG_BP_X, 0x1000, 4, 0, 0), "删除后槽可复用");
	del_all();
	reap(p);

	/* 执行断点几乎占满时观察点仍须工作；完全占满则安装时就报错 */
	p = spawn(child_calls);
	for (i = 0; i < (int)inf.num_brps - 1; i++)
		add_bp(p, CTFDBG_BP_X, 0x1000 + i * 4, 4, 0, 0);
	r = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, 0);
	int r2 = add_bp(p, CTFDBG_BP_W, (uintptr_t)watched, 8, 0, 0);
	sh->go = 1;
	wait_done(3000);
	for (n = 0; next_event(&e, 0); n++) ;
	CHECK(!r && r2 == -ENOSPC && n == 100, "断点槽占满时的观察点 (n=%d)", n);
	del_all();
	reap(p);

	/* 反复安装/删除/杀进程，配合命中，找竞态 */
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
	CHECK(i == 400, "安装/删除/退出竞态 400 轮");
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
	const char *bad[] = { "WARNING:", "BUG:", "Oops", "CFI failure", "ctfdbg: bp" };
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
