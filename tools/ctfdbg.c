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
#include <sys/mman.h>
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

/* ---- APK 内未压缩、直接映射的 so ---- */

struct zent {
	char name[128];
	uint64_t off, size;	/* 数据在 APK 文件内的位置 */
};

struct apk {
	char path[CTFDBG_NAME_LEN];
	struct zent *ent;
	size_t n;
};

static struct apk apks[16];
static size_t napks;

static uint32_t le(const uint8_t *p, int n)
{
	uint32_t v = 0;

	while (n--)
		v = v << 8 | p[n];
	return v;
}

/* 只收未压缩的 .so，压缩过的不可能被直接映射 */
static void apk_load(struct apk *a, int pid)
{
	char path[CTFDBG_NAME_LEN + 32];
	uint8_t tail[65536 + 22], h[46], lh[30];
	long size, got, i;
	uint32_t n, cd;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%d/root%s", pid, a->path);
	f = fopen(path, "rb");
	if (!f)
		f = fopen(a->path, "rb");
	if (!f)
		return;
	fseek(f, 0, SEEK_END);
	size = ftell(f);
	got = size < (long)sizeof(tail) ? size : (long)sizeof(tail);
	fseek(f, size - got, SEEK_SET);
	if (fread(tail, 1, got, f) != (size_t)got)
		goto out;
	for (i = got - 22; i >= 0 && le(tail + i, 4) != 0x06054b50; i--)
		;
	if (i < 0)
		goto out;
	n = le(tail + i + 10, 2);
	cd = le(tail + i + 16, 4);
	a->ent = calloc(n ? n : 1, sizeof(*a->ent));
	while (a->ent && n-- && !fseek(f, cd, SEEK_SET) &&
	       fread(h, 1, 46, f) == 46 && le(h, 4) == 0x02014b50) {
		uint32_t nl = le(h + 28, 2), lho = le(h + 42, 4);
		struct zent *e = &a->ent[a->n];
		char name[256] = "";

		if (fread(name, 1, nl < 255 ? nl : 255, f) != (nl < 255 ? nl : 255))
			break;
		cd += 46 + nl + le(h + 30, 2) + le(h + 32, 2);
		if (le(h + 10, 2) || nl < 4 || nl > 255 || strcmp(name + nl - 3, ".so") ||
		    fseek(f, lho, SEEK_SET) || fread(lh, 1, 30, f) != 30)
			continue;
		snprintf(e->name, sizeof(e->name), "%s",
			 strrchr(name, '/') ? strrchr(name, '/') + 1 : name);
		e->off = lho + 30 + le(lh + 26, 2) + le(lh + 28, 2);
		e->size = le(h + 24, 4);
		a->n++;
	}
out:
	fclose(f);
}

static struct apk *apk_get(int pid, const char *path)
{
	size_t i, len = strlen(path);

	if (len < 4 || strcmp(path + len - 4, ".apk"))
		return NULL;
	for (i = 0; i < napks; i++)
		if (!strcmp(apks[i].path, path))
			return &apks[i];
	if (napks == sizeof(apks) / sizeof(*apks))
		return NULL;
	snprintf(apks[napks].path, sizeof(apks[napks].path), "%s", path);
	apk_load(&apks[napks], pid);
	return &apks[napks++];
}

/* 映射 v 中文件偏移 off 所属的 so */
static struct zent *apk_entry(int pid, const struct ctfdbg_vma *v, uint64_t off)
{
	struct apk *a = apk_get(pid, v->name);
	size_t i;

	for (i = 0; a && i < a->n; i++)
		if (off >= a->ent[i].off && off - a->ent[i].off < a->ent[i].size)
			return &a->ent[i];
	return NULL;
}

/* 模块基址；找不到返回 0 */
static uint64_t module_base(int pid, const char *name)
{
	size_t n, i, j;
	struct ctfdbg_vma *v = get_maps(pid, &n);
	uint64_t base = 0;

	for (i = 0; i < n && !base; i++)
		if (name_matches(v[i].name, name))
			base = v[i].start;
	for (i = 0; i < n && !base; i++) {
		struct apk *a = apk_get(pid, v[i].name);

		for (j = 0; a && j < a->n && !base; j++)
			if (!strcmp(a->ent[j].name, name) &&
			    a->ent[j].off >= v[i].offset &&
			    a->ent[j].off < v[i].offset + (v[i].end - v[i].start))
				base = v[i].start + (a->ent[j].off - v[i].offset);
	}
	free(v);
	return base;
}

/* 地址写法：0x1234 / libfoo.so / libfoo.so+0x1234 (相对模块基址) */
static uint64_t parse_addr(int pid, const char *s)
{
	char name[256], *plus;
	uint64_t off = 0, base;

	if (s[0] >= '0' && s[0] <= '9')
		return parse_num(s);
	snprintf(name, sizeof(name), "%s", s);
	plus = strrchr(name, '+');
	if (plus && plus[1] >= '0' && plus[1] <= '9') {
		*plus = 0;
		off = parse_num(plus + 1);
	}
	base = module_base(pid, name);
	if (!base) {
		fprintf(stderr, "进程 %d 中没有模块 %s\n", pid, name);
		exit(1);
	}
	return base + off;
}

/* 把地址写成 "模块+偏移"；不在任何文件映射里时返回空串 */
static struct ctfdbg_vma *sym_maps;
static size_t sym_n;

static const char *sym_lookup(int pid, uint64_t addr, char *buf, size_t len)
{
	int pass;
	size_t i, j;

	buf[0] = 0;
	for (pass = 0; pass < 2; pass++) {
		if (!sym_maps)
			sym_maps = get_maps(pid, &sym_n);
		for (i = 0; i < sym_n; i++)
			if (addr >= sym_maps[i].start && addr < sym_maps[i].end)
				break;
		if (i < sym_n || pass)
			break;
		free(sym_maps);		/* 可能是新加载的模块 */
		sym_maps = NULL;
	}
	if (i < sym_n && sym_maps[i].name[0]) {
		const struct ctfdbg_vma *v = &sym_maps[i];
		const char *base = strrchr(v->name, '/');
		uint64_t off = v->offset + (addr - v->start);
		struct zent *e = apk_entry(pid, v, off);

		base = base ? base + 1 : v->name;
		if (e) {
			snprintf(buf, len, "%s!%s+0x%llx", base, e->name,
				 (ull)(off - e->off));
			return buf;
		}
		/* 同名映射中最低的那个是模块基址 */
		for (j = 0; j < sym_n; j++)
			if (!strcmp(sym_maps[j].name, v->name))
				break;
		snprintf(buf, len, "%s+0x%llx", base,
			 (ull)(addr - sym_maps[j].start));
	}
	return buf;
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

static void print_event(int pid, const struct ctfdbg_event *e)
{
	char sym[400];
	unsigned int i;

	printf("\n#%llu [%s] bp%u %s tid=%d (%s) pc=%llx addr=%llx",
	       (ull)e->seq, e->stopped ? "STOP" : "TRACE", e->bp_id,
	       type_str(e->type), e->tid, e->comm, (ull)e->pc, (ull)e->hit_addr);
	if (*sym_lookup(pid, e->pc, sym, sizeof(sym)))
		printf("  %s", sym);
	printf("\n");
	for (i = 0; i < 31; i++)
		printf("x%-2d %016llx%s", i, (ull)e->regs[i],
		       i % 4 == 3 ? "\n" : "  ");
	printf("sp  %016llx\npstate %llx", (ull)e->sp, (ull)e->pstate);
	if (e->lost)
		printf("  (累计丢弃 %llu 个事件)", (ull)e->lost);
	printf("\n");
	for (i = 0; i < CTFDBG_MAX_CAP; i++) {
		if (e->cap[i].len)
			hexdump(e->cap[i].addr, e->cap[i].data, e->cap[i].len);
		else if (e->cap[i].addr)
			printf("%012llx  (读不到)\n", (ull)e->cap[i].addr);
	}
	for (i = 0; i < e->bt_len; i++)
		printf("  #%-2u %012llx  %s\n", i, (ull)e->bt[i],
		       sym_lookup(pid, e->bt[i], sym, sizeof(sym)));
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

/* x0..x30、sp、pc；失败返回 -1 */
static int parse_reg(const char *s, int allow_pc)
{
	char *end;
	long n;

	if (!strcmp(s, "sp"))
		return CTFDBG_REG_SP;
	if (!strcmp(s, "pc") && allow_pc)
		return CTFDBG_REG_PC;
	if (!strcmp(s, "lr"))
		return 30;
	if (!strcmp(s, "fp"))
		return 29;
	if (s[0] != 'x' || !s[1])
		return -1;
	n = strtol(s + 1, &end, 10);
	return *end || n < 0 || n > 30 ? -1 : n;
}

/* 条件：x0==5  x1!=0  x2<0x10  x2<=  x2>  x2>=  x3&0x80 */
static int parse_cond(const char *s, struct ctfdbg_cond *c)
{
	static const struct { const char *s; int op; } ops[] = {
		{ "==", CTFDBG_CMP_EQ }, { "!=", CTFDBG_CMP_NE },
		{ "<=", CTFDBG_CMP_LE }, { ">=", CTFDBG_CMP_GE },
		{ "<", CTFDBG_CMP_LT }, { ">", CTFDBG_CMP_GT },
		{ "&", CTFDBG_CMP_AND }, { "=", CTFDBG_CMP_EQ },
	};
	char reg[8];
	size_t i, n = strcspn(s, "=!<>&");
	int r;

	if (!n || n >= sizeof(reg))
		return -1;
	memcpy(reg, s, n);
	reg[n] = 0;
	r = parse_reg(reg, 1);
	for (i = 0; i < sizeof(ops) / sizeof(*ops); i++)
		if (!strncmp(s + n, ops[i].s, strlen(ops[i].s)))
			break;
	if (r < 0 || i == sizeof(ops) / sizeof(*ops))
		return -1;
	c->reg = r;
	c->op = ops[i].op;
	c->value = parse_num(s + n + strlen(ops[i].s));
	return 0;
}

/* 采集：x0:32  x1+0x10:16  sp-8:8 */
static int parse_cap(const char *s, struct ctfdbg_capture *c)
{
	char reg[8];
	size_t n = strcspn(s, "+-:");
	const char *colon = strchr(s, ':');
	int r;

	if (!n || n >= sizeof(reg) || !colon)
		return -1;
	memcpy(reg, s, n);
	reg[n] = 0;
	r = parse_reg(reg, 0);
	if (r < 0)
		return -1;
	c->reg = r;
	c->offset = s + n < colon ? strtol(s + n, NULL, 0) : 0;
	c->len = parse_num(colon + 1);
	return c->len && c->len <= CTFDBG_CAP_LEN ? 0 : -1;
}

static int bp_type(const char *s, struct ctfdbg_bp *bp)
{
	bp->flags = 0;
	if (!strcmp(s, "x")) {
		bp->type = CTFDBG_BP_X;
		bp->flags = CTFDBG_BPF_SHADOW;
	} else if (!strcmp(s, "hx"))
		bp->type = CTFDBG_BP_X;
	else if (!strcmp(s, "r"))
		bp->type = CTFDBG_BP_R;
	else if (!strcmp(s, "w"))
		bp->type = CTFDBG_BP_W;
	else if (!strcmp(s, "rw"))
		bp->type = CTFDBG_BP_RW;
	else
		return -1;
	return 0;
}

static uint32_t bp_ids[64];
static int bp_warned[64], nbps;

/* 目标自己占满调试寄存器时，硬件断点会漏，要让用户知道 */
static void check_unarmed(void)
{
	int i;

	for (i = 0; i < nbps; i++) {
		struct ctfdbg_bp_stat st = { .id = bp_ids[i] };

		if (bp_warned[i] || ioctl(fd, CTFDBG_BP_STAT, &st) || !st.unarmed)
			continue;
		bp_warned[i] = 1;
		printf("警告: bp%u 有时装不上——目标自己占满了调试寄存器，命中会漏。"
		       "执行断点可改用 x\n", st.id);
	}
}

static void print_stats(void)
{
	int i;

	for (i = 0; i < nbps; i++) {
		struct ctfdbg_bp_stat st = { .id = bp_ids[i] };

		if (!ioctl(fd, CTFDBG_BP_STAT, &st))
			printf("bp%u: 触发 %llu 次，上报 %llu 次\n", st.id,
			       (ull)st.hits, (ull)st.reported);
	}
}

static void add_one(struct ctfdbg_bp *bp)
{
	if (ioctl(fd, CTFDBG_BP_ADD, bp)) {
		if (errno == ENOSPC)
			fprintf(stderr, "断点槽已用完\n");
		if (errno == EOPNOTSUPP && (bp->flags & CTFDBG_BPF_SHADOW))
			fprintf(stderr, "此处不能用影子页断点(svc 等指令、大页或无 vDSO)，"
				"可下在相邻指令或改用 hx\n");
		else if (errno == EOPNOTSUPP)
			fprintf(stderr, "不支持该进程(32 位或无 vDSO)\n");
		die("BP_ADD");
	}
	if (nbps < 64)
		bp_ids[nbps++] = bp->id;
	printf("bp%u %s%s @ %llx", bp->id, type_str(bp->type),
	       bp->type != CTFDBG_BP_X ? "" :
	       bp->flags & CTFDBG_BPF_SHADOW ? "(影子页)" : "(硬件)",
	       (ull)bp->addr);
	if (bp->type != CTFDBG_BP_X)
		printf("，长度 %u", bp->len);
	printf("\n");
}

static int cmd_bp(int pid, int argc, char **argv)
{
	struct sigaction sa = { .sa_handler = on_sigint };
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	unsigned long max = 0, seen = 0;
	uint64_t synced = time_ms();
	struct ctfdbg_bp bp = { 0 };
	struct ctfdbg_info info;
	struct ctfdbg_ring *ring;
	struct ctfdbg_timing tm = { .pid = pid };
	int i, have = 0, ncap = 0;

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	/* 类型开始一个新断点，其后的选项只作用于它；-n 是全局的 */
	for (i = 0; i < argc; i++) {
		const char *o = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		struct ctfdbg_bp next = { .pid = pid, .len = 4 };

		if (!bp_type(o, &next) && v) {
			if (have)
				add_one(&bp);
			bp = next;
			bp.addr = parse_addr(pid, argv[++i]);
			have = 1;
			ncap = 0;
		} else if (!strcmp(o, "-n") && v)
			max = parse_num(argv[++i]);
		else if (!strcmp(o, "-timefix"))
			tm.enable = 1;
		else if (!strcmp(o, "-trapcost") && v) {
			tm.enable = 1;
			tm.trap_ticks = parse_num(argv[++i]);
		}
		else if (!have)
			goto bad;
		else if (!strcmp(o, "-s"))
			bp.flags |= CTFDBG_BPF_STOP;
		else if (!strcmp(o, "-bt"))
			bp.flags |= CTFDBG_BPF_BACKTRACE;
		else if (!strcmp(o, "-l") && v)
			bp.len = parse_num(argv[++i]);
		else if (!strcmp(o, "-tid") && v)
			bp.tid = parse_num(argv[++i]);
		else if (!strcmp(o, "-skip") && v)
			bp.skip = parse_num(argv[++i]);
		else if (!strcmp(o, "-if") && v && bp.ncond < CTFDBG_MAX_COND &&
			 !parse_cond(argv[++i], &bp.cond[bp.ncond]))
			bp.ncond++;
		else if (!strcmp(o, "-cap") && v && ncap < CTFDBG_MAX_CAP &&
			 !parse_cap(argv[++i], &bp.cap[ncap]))
			ncap++;
		else
			goto bad;
	}
	if (!have)
		goto bad;
	if (tm.enable && ioctl(fd, CTFDBG_SET_TIMING, &tm))
		die("SET_TIMING");
	add_one(&bp);
	printf("Ctrl-C 结束\n");
	fflush(stdout);

	if (ioctl(fd, CTFDBG_GET_INFO, &info))
		die("GET_INFO");
	ring = mmap(NULL, info.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
		    fd, 0);
	if (ring == MAP_FAILED)
		die("mmap");

	while (!quit && (!max || seen < max)) {
		uint64_t head = __atomic_load_n(&ring->head, __ATOMIC_ACQUIRE);
		struct ctfdbg_event ev;

		/* 定期重装失效的影子页，事件密集时也不能停 */
		if (time_ms() - synced >= 200) {
			synced = time_ms();
			if (kill(pid, 0) && errno == ESRCH) {
				printf("目标进程已退出\n");
				break;
			}
			if (ioctl(fd, CTFDBG_BP_SYNC))
				perror("BP_SYNC");
			check_unarmed();
		}
		if (head == ring->tail) {
			if (poll(&pfd, 1, 200) < 0)
				break;
			continue;
		}
		/* 先拷出来再让出位置 */
		memcpy(&ev, (char *)ring + ring->data_off +
		       (ring->tail % ring->size) * ring->event_size, sizeof(ev));
		__atomic_store_n(&ring->tail, ring->tail + 1, __ATOMIC_RELEASE);
		print_event(pid, &ev);
		seen++;
		if (ev.stopped && prompt(pid, &ev))
			break;
	}
	print_stats();
	return 0;	/* 关闭 fd 时驱动会移除断点并放行所有线程 */
bad:
	fprintf(stderr, "断点参数有误: %s\n", i < argc ? argv[i] : "缺少断点");
	return 2;
}

static int usage(void)
{
	fprintf(stderr,
		"用法:\n"
		"  ctfdbg info                              硬件断点槽数量\n"
		"  ctfdbg maps  PID [过滤]                  内存映射\n"
		"  ctfdbg mm    PID                         代码/堆/栈等区间\n"
		"  ctfdbg addr  PID ADDR                    解析地址，显示所在模块\n"
		"  ctfdbg vtop  PID ADDR                    虚拟地址转物理地址\n"
		"  ctfdbg read  PID ADDR LEN                读虚拟地址\n"
		"  ctfdbg readp PADDR LEN                   读物理地址\n"
		"  ctfdbg dump  PID START END FILE          导出一段内存\n"
		"  ctfdbg dumpso PID MODULE FILE            导出整个模块\n"
		"  ctfdbg bp    PID 断点 [断点...] [-n N] [-timefix] [-trapcost TICKS]\n"
		"               -n N        N 次命中后退出\n"
		"               -timefix    计时补偿：目标读 cntvct_el0 时扣掉断点占用的时间\n"
		"               -trapcost T 同上，并按每次陷入 T 个 tick 估算量不到的开销\n"
		"断点:  x|hx|r|w|rw ADDR [选项...]\n"
		"       x 影子页执行断点  hx 硬件执行断点  r/w/rw 观察点\n"
		"  -s            命中时停住线程\n"
		"  -l LEN        观察点长度 1..8\n"
		"  -if 条件      如 x0==5  x1!=0  x2<0x100  x3&0x80  sp>=...，最多 4 个，同时成立才算\n"
		"  -tid TID      只看这个线程\n"
		"  -skip N       忽略前 N 次命中\n"
		"  -cap 位置:长度  命中时读内存，如 x0:32  x1+0x10:16  sp-8:8，最多 2 处，每处最多 64 字节\n"
		"  -bt           按帧指针回溯调用栈\n"
		"ADDR 可写成 0x7a00001234、libfoo.so+0x1234；直接从 APK 加载的 so 也按名字找\n");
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
	else if (!strcmp(c, "addr") && argc == 4) {
		uint64_t a = parse_addr(pid, argv[3]);
		char sym[400];

		printf("%llx %s\n", (ull)a, sym_lookup(pid, a, sym, sizeof(sym)));
	} else if (!strcmp(c, "vtop") && argc == 4)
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
