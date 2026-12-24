// SPDX-License-Identifier: GPL-2.0
/* A64 指令：计算下一条地址、在内核中模拟、改写成可在别处执行的形式 */
#include <linux/uaccess.h>
#include <asm/ptrace.h>

#include "ctfdbg.h"

static bool cond_holds(u32 cond, u64 pstate)
{
	bool n = pstate & PSR_N_BIT, z = pstate & PSR_Z_BIT;
	bool c = pstate & PSR_C_BIT, v = pstate & PSR_V_BIT;
	bool r;

	switch (cond >> 1) {
	case 0: r = z; break;
	case 1: r = c; break;
	case 2: r = n; break;
	case 3: r = v; break;
	case 4: r = c && !z; break;
	case 5: r = n == v; break;
	case 6: r = n == v && !z; break;
	default: return true;		/* AL / NV */
	}
	return cond & 1 ? !r : r;
}

static u64 reg(struct pt_regs *regs, u32 n)
{
	return n == 31 ? 0 : regs->regs[n];
}

static u64 next_pc(struct pt_regs *regs, u32 insn)
{
	u64 pc = regs->pc, val;
	bool taken;

	/* B / BL */
	if ((insn & 0x7c000000) == 0x14000000)
		return pc + ((s64)sign_extend32(insn, 25) << 2);

	/* B.cond / BC.cond */
	if ((insn & 0xff000000) == 0x54000000) {
		taken = cond_holds(insn & 0xf, regs->pstate);
		goto imm19;
	}

	/* CBZ / CBNZ */
	if ((insn & 0x7e000000) == 0x34000000) {
		val = reg(regs, insn & 0x1f);
		if (!(insn >> 31))
			val = (u32)val;
		taken = (val == 0) != !!(insn & BIT(24));
		goto imm19;
	}

	/* TBZ / TBNZ */
	if ((insn & 0x7e000000) == 0x36000000) {
		u32 bit = ((insn >> 31) << 5) | ((insn >> 19) & 0x1f);

		val = (reg(regs, insn & 0x1f) >> bit) & 1;
		taken = val == !!(insn & BIT(24));
		return pc + (taken ? (s64)sign_extend32(insn >> 5, 13) << 2 : 4);
	}

	/* BR / BLR / RET 及其 PAC 变体 */
	if ((insn & 0xfe000000) == 0xd6000000) {
		u32 opc = (insn >> 21) & 0xf, rn = (insn >> 5) & 0x1f;

		if (opc <= 2 || opc == 8 || opc == 9) {
			if (opc == 2 && (insn & BIT(11)))
				rn = 30;	/* RETAA / RETAB */
			/* 去掉 PAC 和 TBI tag */
			return reg(regs, rn) & (TASK_SIZE_64 - 1);
		}
	}
	return pc + 4;

imm19:
	return pc + (taken ? (s64)sign_extend32(insn >> 5, 18) << 2 : 4);
}

static void set_reg(struct pt_regs *regs, u32 n, u64 val)
{
	if (n != 31)
		regs->regs[n] = val;
}

static u64 reg_sp(struct pt_regs *regs, u32 n)
{
	return n == 31 ? regs->sp : regs->regs[n];
}

static void set_reg_sp(struct pt_regs *regs, u32 n, u64 val)
{
	if (n == 31)
		regs->sp = val;
	else
		regs->regs[n] = val;
}

static u64 ones(unsigned int n)
{
	return n >= 64 ? ~0ULL : (1ULL << n) - 1;
}

static u64 ror(u64 v, unsigned int n, unsigned int size)
{
	v &= ones(size);
	n %= size;
	return n ? ((v >> n) | (v << (size - n))) & ones(size) : v;
}

static u64 replicate(u64 v, unsigned int esize)
{
	u64 r = 0;
	unsigned int i;

	for (i = 0; i < 64; i += esize)
		r |= v << i;
	return r;
}

/* 手册中的 DecodeBitMasks()。编码无效时返回 false */
static bool bitmasks(u32 n, u32 imms, u32 immr, bool imm, u64 *wmask, u64 *tmask)
{
	int len = fls((n << 6) | (~imms & 0x3f)) - 1;
	u32 levels, s, r, esize;

	if (len < 1)
		return false;
	levels = (1 << len) - 1;
	if (imm && (imms & levels) == levels)
		return false;
	s = imms & levels;
	r = immr & levels;
	esize = 1 << len;
	*wmask = replicate(ror(ones(s + 1), r, esize), esize);
	*tmask = replicate(ones(((s - r) & levels) + 1), esize);
	return true;
}

static void set_nzcv(struct pt_regs *regs, bool n, bool z, bool c, bool v)
{
	regs->pstate &= ~(PSR_N_BIT | PSR_Z_BIT | PSR_C_BIT | PSR_V_BIT);
	regs->pstate |= (n ? PSR_N_BIT : 0) | (z ? PSR_Z_BIT : 0) |
			(c ? PSR_C_BIT : 0) | (v ? PSR_V_BIT : 0);
}

/* 手册中的 AddWithCarry() */
static u64 add_carry(struct pt_regs *regs, u64 x, u64 y, bool carry, bool sf,
		     bool setflags)
{
	unsigned int size = sf ? 64 : 32;
	u64 m = ones(size), r;
	bool c;

	x &= m;
	y &= m;
	r = (x + y + carry) & m;
	if (setflags) {
		c = sf ? r < x || (carry && r == x) : (x + y + carry) >> 32;
		set_nzcv(regs, r >> (size - 1), !r, c,
			 (~(x ^ y) & (x ^ r)) >> (size - 1) & 1);
	}
	return r;
}

static bool shifted(u64 v, u32 type, u32 amount, bool sf, u64 *out)
{
	unsigned int size = sf ? 64 : 32;

	if (amount >= size)
		return false;
	v &= ones(size);
	switch (type) {
	case 0: v <<= amount; break;
	case 1: v >>= amount; break;
	case 2: v = sf ? (u64)((s64)v >> amount) : (u32)((s32)v >> amount); break;
	default: v = ror(v, amount, size); break;
	}
	*out = v & ones(size);
	return true;
}

/* guard: 会碰到观察点的访存不代劳，留给真正的指令去触发 */
static bool store(bool g, u64 addr, const void *buf, unsigned int size)
{
	if (g && shadow_watch_covers(addr, size, true))
		return false;
	return !copy_to_user((void __user *)addr, buf, size);
}

static bool load_g(bool g, u64 addr, unsigned int size, bool sign, bool to64,
		   u64 *out)
{
	u64 v = 0;

	if (g && shadow_watch_covers(addr, size, false))
		return false;
	/* 装了影子页的代码页读原页，不必为此切换视图 */
	if (!shadow_peek(addr, &v, size) &&
	    copy_from_user(&v, (void __user *)addr, size))
		return false;
	if (sign) {
		v = sign_extend64(v, size * 8 - 1);
		if (!to64)
			v = (u32)v;
	}
	*out = v;
	return true;
}

/*
 * 在目标线程的可睡眠上下文中模拟一条指令。返回 false 表示不支持或访存失败，
 * 此时应改用 XOL(访存失败时由真正的指令去触发该有的异常)。比 XOL 少陷入一次，
 * 所以尽量覆盖常见的整数指令；浮点/SIMD 和 PAC 不在此列。
 */
bool insn_emulate_ex(struct pt_regs *regs, u32 insn, bool g)
{
	u32 rd = insn & 0x1f, rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f;
	u32 rt2 = (insn >> 10) & 0x1f;
	u64 next = regs->pc + 4, addr, val, a, b = 0, wmask, tmask;
	bool sf = insn >> 31;

	/* NOP、BTI */
	if (insn == 0xd503201f || (insn & 0xffffff3f) == 0xd503241f)
		goto done;

	/* B、BL */
	if ((insn & 0x7c000000) == 0x14000000) {
		next = next_pc(regs, insn);
		if (insn >> 31)
			regs->regs[30] = regs->pc + 4;
		goto done;
	}
	/* B.cond/BC.cond、CBZ/CBNZ、TBZ/TBNZ */
	if ((insn & 0xff000000) == 0x54000000 || (insn & 0x7c000000) == 0x34000000) {
		next = next_pc(regs, insn);
		goto done;
	}
	/* BR、BLR、RET (不含 PAC 变体，那需要真正做校验) */
	if ((insn & 0xff9ffc1f) == 0xd61f0000 && ((insn >> 21) & 3) != 3) {
		next = sign_extend64(reg(regs, rn), 55);	/* TBI */
		if (((insn >> 21) & 3) == 1)
			regs->regs[30] = regs->pc + 4;
		goto done;
	}

	/* ADD/SUB/ADDS/SUBS 立即数 */
	if ((insn & 0x1f800000) == 0x11000000) {
		bool sub = insn & BIT(30), s = insn & BIT(29);

		b = (insn >> 10) & 0xfff;
		if (insn & BIT(22))
			b <<= 12;
		val = add_carry(regs, reg_sp(regs, rn), sub ? ~b : b, sub, sf, s);
		if (s)
			set_reg(regs, rd, val);
		else
			set_reg_sp(regs, rd, val);
		goto done;
	}
	/* AND/ORR/EOR/ANDS 立即数 */
	if ((insn & 0x1f800000) == 0x12000000) {
		u32 opc = (insn >> 29) & 3;

		if ((!sf && (insn & BIT(22))) ||
		    !bitmasks((insn >> 22) & 1, (insn >> 10) & 0x3f,
			      (insn >> 16) & 0x3f, true, &wmask, &tmask))
			return false;
		a = reg(regs, rn);
		val = opc == 1 ? a | wmask : opc == 2 ? a ^ wmask : a & wmask;
		if (!sf)
			val = (u32)val;
		if (opc == 3) {
			set_nzcv(regs, val >> (sf ? 63 : 31), !val, 0, 0);
			set_reg(regs, rd, val);
		} else {
			set_reg_sp(regs, rd, val);
		}
		goto done;
	}
	/* MOVN、MOVZ、MOVK */
	if ((insn & 0x1f800000) == 0x12800000) {
		u32 opc = (insn >> 29) & 3, hw = (insn >> 21) & 3;
		u64 imm = (u64)((insn >> 5) & 0xffff) << (hw * 16);

		if (opc == 1 || (!sf && hw > 1))
			return false;
		val = opc == 0 ? ~imm : opc == 2 ? imm :
		      (reg(regs, rd) & ~(0xffffULL << (hw * 16))) | imm;
		set_reg(regs, rd, sf ? val : (u32)val);
		goto done;
	}
	/* SBFM、BFM、UBFM：移位、位域、符号/零扩展 */
	if ((insn & 0x1f800000) == 0x13000000) {
		u32 opc = (insn >> 29) & 3, n = (insn >> 22) & 1;
		u32 immr = (insn >> 16) & 0x3f, imms = (insn >> 10) & 0x3f;
		unsigned int size = sf ? 64 : 32;
		u64 dst, src, bot, top;

		if (opc == 3 || n != sf || (!sf && ((immr | imms) & 0x20)) ||
		    !bitmasks(n, imms, immr, false, &wmask, &tmask))
			return false;
		dst = opc == 1 ? reg(regs, rd) : 0;
		src = reg(regs, rn) & ones(size);
		bot = (dst & ~wmask) | (ror(src, immr, size) & wmask);
		top = opc ? dst : (src >> imms) & 1 ? ~0ULL : 0;
		val = (top & ~tmask) | (bot & tmask);
		set_reg(regs, rd, sf ? val : (u32)val);
		goto done;
	}
	/* AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS 移位寄存器，含 MOV、MVN、TST */
	if ((insn & 0x1f000000) == 0x0a000000) {
		u32 opc = (insn >> 29) & 3;

		if (!shifted(reg(regs, rm), (insn >> 22) & 3, (insn >> 10) & 0x3f,
			     sf, &b))
			return false;
		if (insn & BIT(21))
			b = ~b;
		a = reg(regs, rn);
		val = opc == 1 ? a | b : opc == 2 ? a ^ b : a & b;
		if (!sf)
			val = (u32)val;
		if (opc == 3)
			set_nzcv(regs, val >> (sf ? 63 : 31), !val, 0, 0);
		set_reg(regs, rd, val);
		goto done;
	}
	/* ADD/SUB/ADDS/SUBS 移位寄存器，含 CMP、NEG */
	if ((insn & 0x1f200000) == 0x0b000000) {
		bool sub = insn & BIT(30);
		u32 type = (insn >> 22) & 3;

		if (type == 3 || !shifted(reg(regs, rm), type, (insn >> 10) & 0x3f,
					  sf, &b))
			return false;
		val = add_carry(regs, reg(regs, rn), sub ? ~b : b, sub, sf,
				insn & BIT(29));
		set_reg(regs, rd, val);
		goto done;
	}
	/* CSEL、CSINC、CSINV、CSNEG，含 CSET */
	if ((insn & 0x3fe00800) == 0x1a800000) {
		if (cond_holds((insn >> 12) & 0xf, regs->pstate)) {
			val = reg(regs, rn);
		} else {
			val = reg(regs, rm);
			if (insn & BIT(30))
				val = ~val;
			if (insn & BIT(10))
				val++;
		}
		set_reg(regs, rd, sf ? val : (u32)val);
		goto done;
	}
	/* ADR、ADRP */
	if ((insn & 0x1f000000) == 0x10000000) {
		s64 imm = sign_extend64((((insn >> 5) & 0x7ffff) << 2) |
					((insn >> 29) & 3), 20);

		set_reg(regs, rd, insn >> 31 ? (regs->pc & ~0xfffULL) + imm * 4096 :
					       regs->pc + imm);
		goto done;
	}

	/* 以下访存。SP 未对齐时让真正的指令去触发异常 */

	/* LDR (字面量)：W、X、SW */
	if ((insn & 0xff000000) == 0x18000000 || (insn & 0xff000000) == 0x98000000 ||
	    (insn & 0xff000000) == 0x58000000) {
		addr = regs->pc + ((s64)sign_extend32(insn >> 5, 18) << 2);
		if (!load_g(g, addr, insn >> 24 == 0x58 ? 8 : 4, insn >> 31, true, &val))
			return false;
		set_reg(regs, rd, val);
		goto done;
	}
	/* LDP/STP，W 和 X，三种变址方式 */
	if ((insn & 0x7e000000) == 0x28000000) {
		unsigned int sz = sf ? 8 : 4;
		u32 mode = (insn >> 23) & 3;
		s64 off = (s64)sign_extend32(insn >> 15, 6) * sz;
		u64 base = reg_sp(regs, rn);
		u32 w[2];

		if ((rn == 31 && (base & 15)) ||
		    ((mode & 1) && rn != 31 && (rn == rd || rn == rt2)))
			return false;
		addr = mode == 1 ? base : base + off;
		if (insn & BIT(22)) {
			if (rd == rt2 || !load_g(g, addr, sz, false, true, &a) ||
			    !load_g(g, addr + sz, sz, false, true, &b))
				return false;
			set_reg(regs, rd, a);
			set_reg(regs, rt2, b);
		} else if (sf) {
			u64 x[2] = { reg(regs, rd), reg(regs, rt2) };

			if (!store(g, addr, x, sizeof(x)))
				return false;
		} else {
			w[0] = reg(regs, rd);
			w[1] = reg(regs, rt2);
			if (!store(g, addr, w, sizeof(w)))
				return false;
		}
		if (mode & 1)
			set_reg_sp(regs, rn, base + off);
		goto done;
	}
	/* LDR/STR 各种宽度：无符号偏移、前/后变址、不缩放偏移、寄存器偏移 */
	if ((insn & 0x3f000000) == 0x39000000 || (insn & 0x3f200000) == 0x38000000 ||
	    (insn & 0x3f200c00) == 0x38200800) {
		u32 size = insn >> 30, opc = (insn >> 22) & 3;
		u64 base = reg_sp(regs, rn);
		bool wb = false, post = false;
		s64 off;

		if (insn & BIT(24)) {
			off = ((insn >> 10) & 0xfff) << size;
		} else if (!(insn & BIT(21))) {
			u32 idx = (insn >> 10) & 3;

			if (idx == 2)
				return false;	/* LDTR/STTR */
			off = sign_extend32(insn >> 12, 8);
			wb = idx & 1;
			post = idx == 1;
		} else {
			a = reg(regs, rm);
			switch ((insn >> 13) & 7) {
			case 2: a = (u32)a; break;
			case 6: a = (s64)(s32)a; break;
			case 3: case 7: break;
			default: return false;
			}
			off = a << (insn & BIT(12) ? size : 0);
		}
		if (opc == 2 && size == 3) {	/* PRFM */
			if (wb)
				return false;
			goto done;
		}
		if ((opc == 3 && size >= 2) || (rn == 31 && (base & 15)) ||
		    (wb && rn != 31 && rn == rd))
			return false;
		addr = post ? base : base + off;
		if (!opc) {
			val = reg(regs, rd);
			if (!store(g, addr, &val, 1 << size))
				return false;
		} else {
			if (!load_g(g, addr, 1 << size, opc >= 2, opc == 2, &val))
				return false;
			set_reg(regs, rd, val);
		}
		if (wb)
			set_reg_sp(regs, rn, base + off);
		goto done;
	}
	return false;

done:
	regs->pc = next;
	/* 间接跳转后的 BTI 状态只对紧跟的一条指令有效 */
	regs->pstate &= ~PSR_BTYPE_MASK;
	return true;
}

/*
 * 判断一条指令越过断点的方式。除 "跳转/异常/系统" 类和字面量加载外，A64 指令
 * 都不依赖自身地址，可以原样挪走。
 */
enum insn_kind insn_plan(u32 insn, struct insn_plan *p)
{
	u32 rt = insn & 0x1f, opc = insn >> 30;

	memset(p, 0, sizeof(*p));
	p->insn = insn;
	p->scratch = -1;

	if ((insn & 0x1f000000) == 0x10000000)		/* ADR、ADRP */
		return INSN_EMULATE;

	/* 字面量加载：借一个通用寄存器放地址，事后还原 */
	if ((insn & 0x3b000000) == 0x18000000) {
		static const u32 gpr[] = { 0xb9400000, 0xf9400000, 0xb9800000 };
		static const u32 simd[] = { 0xbd400000, 0xfd400000, 0x3dc00000 };
		bool v = insn & BIT(26);

		if (opc == 3) {
			if (v)
				return INSN_REJECT;	/* 未定义 */
			p->insn = 0xd503201f;		/* PRFM 当 NOP */
			return INSN_XOL;
		}
		p->scratch = !v && rt == 0 ? 1 : 0;
		p->is_literal = true;
		p->literal = (s64)sign_extend32(insn >> 5, 18) << 2;
		p->insn = (v ? simd : gpr)[opc] | p->scratch << 5 | rt;
		return INSN_XOL;
	}

	if ((insn & 0x1c000000) != 0x14000000)
		return INSN_XOL;

	/* 以下是跳转/异常/系统类 */
	if ((insn & 0xffe0001f) == 0xd4200000)
		return INSN_BRK;
	if ((insn & 0xff000000) == 0xd5000000)		/* 系统指令、屏障、hint */
		return INSN_XOL;
	if ((insn & 0x7c000000) == 0x14000000 ||	/* B、BL */
	    (insn & 0xff000000) == 0x54000000 ||	/* B.cond、BC.cond */
	    (insn & 0x7c000000) == 0x34000000)		/* CBZ、TBZ */
		return INSN_EMULATE;
	if ((insn & 0xfe000000) == 0xd6000000) {
		u32 op = (insn >> 21) & 0xf, rn = (insn >> 5) & 0x1f;
		bool key_b = insn & BIT(10), z = !(op & 8);

		if (((insn >> 16) & 0x1f) != 0x1f || (op & 7) > 2)
			return INSN_REJECT;	/* ERET、DRPS 等 */
		if (!((insn >> 10) & 0x3f))
			return op <= 2 && !rt ? INSN_EMULATE : INSN_REJECT;
		if (((insn >> 11) & 0x1f) != 1)
			return INSN_REJECT;

		/* PAC 跳转拆成 AUT* 加普通跳转：槽里只做校验，结果取出后再跳 */
		p->auth = true;
		p->link = (op & 7) == 1;
		if ((op & 7) == 2) {			/* RETAA、RETAB */
			if (op != 2 || rn != 31 || rt != 31)
				return INSN_REJECT;
			p->scratch = 30;
			p->insn = 0xdac11000 | 31 << 5 | 30;
		} else {
			if (rn == 31)
				return INSN_REJECT;
			p->scratch = rn;
			p->insn = z ? 0xdac133e0 | rn :
				      0xdac11000 | rt << 5 | rn;
		}
		if (key_b)
			p->insn |= BIT(10);
		return INSN_XOL;
	}
	/*
	 * SVC：clone 出的线程会从槽位里开始跑，信号打断时的重启判断也依赖 pc，
	 * 无法挪走。其余为 HVC/SMC/HLT 和本驱动不认识的新跳转指令。
	 */
	return INSN_REJECT;
}
