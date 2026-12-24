// SPDX-License-Identifier: GPL-2.0
/* ctfdbg 命令行工具 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "../driver/ctfdbg_uapi.h"

typedef unsigned long long ull;

static int fd;
static volatile sig_atomic_t quit;

static void die(const char *what)
{
	fprintf(stderr, "%s: %s\n", what, strerror(errno));
	exit(1);
}

static uint64_t parse_num(const char *s)
{
	char *end;
	uint64_t v;

	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno || end == s || *end) {
		fprintf(stderr, "无效的数字: %s\n", s);
		exit(1);
	}
	return v;
}

/* ---- maps ---- */

static struct ctfdbg_vma *get_maps(int pid, size_t *count)
{
	struct ctfdbg_vma *v = NULL;
	size_t n = 0, cap = 0;
	struct ctfdbg_maps m = { .pid = pid };

	for (;;) {
		if (cap - n < 256) {
			cap = cap ? cap * 2 : 1024;
			v = realloc(v, cap * sizeof(*v));
			if (!v)
				die("realloc");
		}
		m.vmas = (uintptr_t)(v + n);
		m.count = cap - n;
		if (ioctl(fd, CTFDBG_GET_MAPS, &m))
			die("GET_MAPS");
		if (!m.count)
			break;
		n += m.count;
	}
	*count = n;
	return v;
}

static const char *prot_str(uint32_t p, char *b)
{
	b[0] = p & CTFDBG_PROT_R ? 'r' : '-';
	b[1] = p & CTFDBG_PROT_W ? 'w' : '-';
	b[2] = p & CTFDBG_PROT_X ? 'x' : '-';
	b[3] = p & CTFDBG_PROT_SHARED ? 's' : 'p';
	b[4] = 0;
	return b;
}

static int name_matches(const char *path, const char *name)
{
	const char *base = strrchr(path, '/');

	return !strcmp(path, name) || (base && !strcmp(base + 1, name));
}

/* 地址写法：0x1234 / libfoo.so / libfoo.so+0x1234 (相对模块基址) */
static uint64_t parse_addr(int pid, const char *s)
{
	char name[256], *plus;
	struct ctfdbg_vma *v;
	uint64_t off = 0;
	size_t n, i;

	if (s[0] >= '0' && s[0] <= '9')
		return parse_num(s);
	snprintf(name, sizeof(name), "%s", s);
	plus = strrchr(name, '+');
	if (plus && plus[1] >= '0' && plus[1] <= '9') {
		*plus = 0;
		off = parse_num(plus + 1);
	}
	v = get_maps(pid, &n);
	for (i = 0; i < n; i++) {
		if (name_matches(v[i].name, name)) {
			uint64_t base = v[i].start;

			free(v);
			return base + off;
		}
	}
	fprintf(stderr, "进程 %d 中没有模块 %s\n", pid, name);
	exit(1);
}

static void cmd_maps(int pid, const char *filter)
{
	size_t n, i;
	struct ctfdbg_vma *v = get_maps(pid, &n);
	char p[5];

	for (i = 0; i < n; i++) {
		if (filter && !strstr(v[i].name, filter))
			continue;
		printf("%012llx-%012llx %s %08llx %-8llu %s\n",
		       (ull)v[i].start, (ull)v[i].end, prot_str(v[i].prot, p),
		       (ull)v[i].offset, (ull)v[i].inode, v[i].name);
	}
	free(v);
}

static void cmd_mm(int pid)
{
	struct ctfdbg_mm m = { .pid = pid };

	if (ioctl(fd, CTFDBG_GET_MM, &m))
		die("GET_MM");
	printf("code      %012llx-%012llx\n", (ull)m.start_code, (ull)m.end_code);
	printf("data      %012llx-%012llx\n", (ull)m.start_data, (ull)m.end_data);
	printf("heap      %012llx-%012llx\n", (ull)m.start_brk, (ull)m.brk);
	printf("args      %012llx-%012llx\n", (ull)m.arg_start, (ull)m.arg_end);
	printf("env       %012llx-%012llx\n", (ull)m.env_start, (ull)m.env_end);
	printf("stack     %012llx\n", (ull)m.start_stack);
	printf("mmap_base %012llx\n", (ull)m.mmap_base);
	printf("task_size %012llx\n", (ull)m.task_size);
	printf("vma count %u\n", m.map_count);
}

/* ---- 读内存 ---- */

static ssize_t read_mem(unsigned long req, int pid, uint64_t addr, void *buf,
			size_t len)
{
	struct ctfdbg_read r = {
		.pid = pid, .addr = addr, .size = len, .buf = (uintptr_t)buf,
	};

	return ioctl(fd, req, &r) ? -1 : (ssize_t)r.done;
}

static void hexdump(uint64_t addr, const uint8_t *b, size_t len)
{
	size_t i, j;

	for (i = 0; i < len; i += 16) {
		printf("%012llx  ", (ull)(addr + i));
		for (j = 0; j < 16; j++)
			i + j < len ? printf("%02x ", b[i + j]) : printf("   ");
		printf(" |");
		for (j = 0; j < 16 && i + j < len; j++)
			putchar(b[i + j] >= 32 && b[i + j] < 127 ? b[i + j] : '.');
		printf("|\n");
	}
}

/* 打印；中途遇到不可读的页时如实说明 */
static int show_mem(unsigned long req, int pid, uint64_t addr, size_t len)
{
	uint8_t *buf = malloc(len ? len : 1);
	ssize_t got;

	if (!buf)
		die("malloc");
	got = read_mem(req, pid, addr, buf, len);
	if (got < 0)
		fprintf(stderr, "读取 %llx 失败: %s\n", (ull)addr, strerror(errno));
	else
		hexdump(addr, buf, got);
	if (got >= 0 && (size_t)got < len)
		fprintf(stderr, "只读到 %zd/%zu 字节：%llx 处的页不在内存中\n",
			got, len, (ull)(addr + got));
	free(buf);
	return got == (ssize_t)len ? 0 : 1;
}

/* 导出到文件，不在内存的页填 0 */
static int dump(int pid, uint64_t start, uint64_t end, const char *path)
{
	size_t page = sysconf(_SC_PAGESIZE), missing = 0, total = 0;
	uint8_t *buf = malloc(page);
	FILE *f = fopen(path, "wb");

	if (!f || !buf)
		die(path);
	while (start < end) {
		size_t n = page - start % page;
		ssize_t got;

		if (n > end - start)
			n = end - start;
		got = read_mem(CTFDBG_READ_MEM, pid, start, buf, n);
		if (got < 0 && errno == ESRCH)
			die("dump");
		if (got != (ssize_t)n) {
			memset(buf, 0, n);
			missing++;
		}
		if (fwrite(buf, 1, n, f) != n)
			die(path);
		start += n;
		total++;
	}
	if (fclose(f))
		die(path);
	printf("%s: %zu 页，其中 %zu 页不在内存中(已填 0)\n", path, total, missing);
	free(buf);
	return 0;
}

static int cmd_dumpso(int pid, const char *name, const char *path)
{
	uint64_t start = 0, end = 0;
	size_t n, i;
	struct ctfdbg_vma *v = get_maps(pid, &n);

	for (i = 0; i < n; i++) {
		if (!name_matches(v[i].name, name))
			continue;
		if (!start)
			start = v[i].start;
		end = v[i].end;
	}
	free(v);
	if (!start) {
		fprintf(stderr, "进程 %d 中没有模块 %s\n", pid, name);
		return 1;
	}
	printf("%s: %llx-%llx\n", name, (ull)start, (ull)end);
	return dump(pid, start, end, path);
}

static void cmd_vtop(int pid, uint64_t va)
{
	struct ctfdbg_vtop t = { .pid = pid, .vaddr = va };
	char p[5];

	if (ioctl(fd, CTFDBG_VTOP, &t))
		die("VTOP");
	prot_str(t.prot, p);
	p[3] = 0;
	printf("va %012llx -> pa %012llx  %s  map=%lluK  entry=%016llx\n",
	       (ull)va, (ull)t.paddr, p, (ull)t.map_size >> 10, (ull)t.entry);
}

/* ---- 断点 ---- */

static const char *type_str(uint32_t t)
{
	return t == CTFDBG_BP_X ? "exec" : t == CTFDBG_BP_R ? "read" :
	       t == CTFDBG_BP_W ? "write" : "rw";
}

static void print_event(const struct ctfdbg_event *e)
{
	int i;

	printf("\n#%llu [%s] bp%u %s tid=%d (%s) pc=%llx addr=%llx\n",
	       (ull)e->seq, e->stopped ? "STOP" : "TRACE", e->bp_id,
	       type_str(e->type), e->tid, e->comm, (ull)e->pc, (ull)e->hit_addr);
	for (i = 0; i < 31; i++)
		printf("x%-2d %016llx%s", i, (ull)e->regs[i],
		       i % 4 == 3 ? "\n" : "  ");
	printf("sp  %016llx\npstate %llx", (ull)e->sp, (ull)e->pstate);
	if (e->lost)
		printf("  (累计丢弃 %llu 个事件)", (ull)e->lost);
	printf("\n");
	fflush(stdout);
}

/* 停住时的小交互。返回 0 继续，1 退出 */
static int prompt(int pid, const struct ctfdbg_event *e)
{
	char line[256], cmd[8], a[128], b[32];
	int32_t tid = e->tid;

	for (;;) {
		int n;

		printf("(c 继续 | x 地址 [长度] | q 退出) > ");
		fflush(stdout);
		if (!fgets(line, sizeof(line), stdin))
			return 1;
		n = sscanf(line, "%7s %127s %31s", cmd, a, b);
		if (n < 1 || !strcmp(cmd, "c")) {
			if (ioctl(fd, CTFDBG_CONT, &tid) && errno != ESRCH)
				die("CONT");
			return 0;
		}
		if (!strcmp(cmd, "q"))
			return 1;
		if (!strcmp(cmd, "x") && n >= 2)
			show_mem(CTFDBG_READ_MEM, pid, parse_addr(pid, a),
				 n > 2 ? parse_num(b) : 64);
		else
			printf("未知命令\n");
	}
}

static void on_sigint(int sig)
{
	(void)sig;
	quit = 1;
}

static uint64_t time_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000ull + ts.tv_nsec / 1000000;
}

static int cmd_bp(int pid, int argc, char **argv)
{
	struct ctfdbg_bp bp = { .pid = pid, .len = 4 };
	struct sigaction sa = { .sa_handler = on_sigint };
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	unsigned long max = 0, seen = 0;
	uint64_t synced = time_ms();
	struct ctfdbg_event ev;
	int i;

	if (!strcmp(argv[0], "x")) {
		bp.type = CTFDBG_BP_X;
		bp.flags = CTFDBG_BPF_SHADOW;
	} else if (!strcmp(argv[0], "hx"))
		bp.type = CTFDBG_BP_X;
	else if (!strcmp(argv[0], "r"))
		bp.type = CTFDBG_BP_R;
	else if (!strcmp(argv[0], "w"))
		bp.type = CTFDBG_BP_W;
	else if (!strcmp(argv[0], "rw"))
		bp.type = CTFDBG_BP_RW;
	else {
		fprintf(stderr, "断点类型应为 x/hx/r/w/rw\n");
		return 1;
	}
	bp.addr = parse_addr(pid, argv[1]);
	for (i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "-s"))
			bp.flags |= CTFDBG_BPF_STOP;
		else if (!strcmp(argv[i], "-n") && i + 1 < argc)
			max = parse_num(argv[++i]);
		else if (!strcmp(argv[i], "-l") && i + 1 < argc)
			bp.len = parse_num(argv[++i]);
		else {
			fprintf(stderr, "未知参数: %s\n", argv[i]);
			return 1;
		}
	}

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	if (ioctl(fd, CTFDBG_BP_ADD, &bp)) {
		if (errno == ENOSPC)
			fprintf(stderr, "断点槽已用完\n");
		if (errno == EOPNOTSUPP && (bp.flags & CTFDBG_BPF_SHADOW))
			fprintf(stderr, "此处不能用影子页断点(svc 等指令、大页或无 vDSO)，"
				"可下在相邻指令或改用 hx\n");
		else if (errno == EOPNOTSUPP)
			fprintf(stderr, "不支持该进程(32 位或无 vDSO)\n");
		die("BP_ADD");
	}
	if (bp.flags & CTFDBG_BPF_SHADOW)
		printf("bp%u exec(影子页) @ %llx，Ctrl-C 结束\n", bp.id,
		       (ull)bp.addr);
	else if (bp.type != CTFDBG_BP_X)
		printf("bp%u %s @ %llx，长度 %u，作用于所有线程，Ctrl-C 结束\n",
		       bp.id, type_str(bp.type), (ull)bp.addr, bp.len);
	else
		printf("bp%u %s(硬件) @ %llx，已装到 %u 个线程，Ctrl-C 结束\n",
		       bp.id, type_str(bp.type), (ull)bp.addr, bp.threads);
	fflush(stdout);

	while (!quit && (!max || seen < max)) {
		int n = poll(&pfd, 1, 200);

		if (n < 0)
			break;
		/* 定期给新线程补装 perf 断点、重装失效的影子页，事件密集时也不能停 */
		if (time_ms() - synced >= 200) {
			synced = time_ms();
			if (kill(pid, 0) && errno == ESRCH) {
				printf("目标进程已退出\n");
				break;
			}
			if (ioctl(fd, CTFDBG_BP_SYNC))
				perror("BP_SYNC");
		}
		if (n == 0)
			continue;
		if (read(fd, &ev, sizeof(ev)) != sizeof(ev))
			break;
		print_event(&ev);
		seen++;
		if (ev.stopped && prompt(pid, &ev))
			break;
	}
	return 0;	/* 关闭 fd 时驱动会移除断点并放行所有线程 */
}

static int usage(void)
{
	fprintf(stderr,
		"用法:\n"
		"  ctfdbg info                              硬件断点槽数量\n"
		"  ctfdbg maps  PID [过滤]                  内存映射\n"
		"  ctfdbg mm    PID                         代码/堆/栈等区间\n"
		"  ctfdbg vtop  PID ADDR                    虚拟地址转物理地址\n"
		"  ctfdbg read  PID ADDR LEN                读虚拟地址\n"
		"  ctfdbg readp PADDR LEN                   读物理地址\n"
		"  ctfdbg dump  PID START END FILE          导出一段内存\n"
		"  ctfdbg dumpso PID MODULE FILE            导出整个模块\n"
		"  ctfdbg bp    PID x|hx|r|w|rw ADDR [-l LEN] [-s] [-n N]\n"
		"               x 影子页执行断点  hx perf 硬件执行断点  r/w/rw 观察点\n"
		"               -s 命中时停住线程  -n 命中 N 次后退出\n"
		"ADDR 可写成 0x7a00001234 或 libfoo.so+0x1234\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *c = argc > 1 ? argv[1] : "";
	int pid;

	if (argc < 2)
		return usage();
	fd = open(CTFDBG_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		die(CTFDBG_DEV);

	if (!strcmp(c, "info")) {
		struct ctfdbg_info i;

		if (ioctl(fd, CTFDBG_GET_INFO, &i))
			die("GET_INFO");
		printf("abi=%u page=%u 执行断点=%u 观察点=%u\n", i.abi_version,
		       i.page_size, i.num_brps, i.num_wrps);
		return 0;
	}
	if (!strcmp(c, "readp") && argc == 4)
		return show_mem(CTFDBG_READ_PHYS, 0, parse_num(argv[2]),
				parse_num(argv[3]));
	if (argc < 3)
		return usage();

	pid = parse_num(argv[2]);
	if (!strcmp(c, "maps") && argc <= 4)
		cmd_maps(pid, argc > 3 ? argv[3] : NULL);
	else if (!strcmp(c, "mm") && argc == 3)
		cmd_mm(pid);
	else if (!strcmp(c, "vtop") && argc == 4)
		cmd_vtop(pid, parse_addr(pid, argv[3]));
	else if (!strcmp(c, "read") && argc == 5)
		return show_mem(CTFDBG_READ_MEM, pid, parse_addr(pid, argv[3]),
				parse_num(argv[4]));
	else if (!strcmp(c, "dump") && argc == 6)
		return dump(pid, parse_addr(pid, argv[3]),
			    parse_addr(pid, argv[4]), argv[5]);
	else if (!strcmp(c, "dumpso") && argc == 5)
		return cmd_dumpso(pid, argv[3], argv[4]);
	else if (!strcmp(c, "bp") && argc >= 5)
		return cmd_bp(pid, argc - 3, argv + 3);
	else
		return usage();
	return 0;
}
