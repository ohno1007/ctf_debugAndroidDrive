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

/*
 * 在目标线程的可睡眠上下文中模拟一条指令。返回 false 表示不支持或访存失败，
 * 此时寄存器未被改动，应改用 XOL。收录全部普通跳转，以及函数入口处常见的指令。
 */
bool insn_emulate(struct pt_regs *regs, u32 insn)
{
	u32 rd = insn & 0x1f, rn = (insn >> 5) & 0x1f, rt2 = (insn >> 10) & 0x1f;
	u64 next = regs->pc + 4, addr, val;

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

	/* ADD/SUB 立即数，不改标志位 */
	if ((insn & 0x3f800000) == 0x11000000) {
		u64 imm = (insn >> 10) & 0xfff;

		if (insn & BIT(22))
			imm <<= 12;
		val = reg_sp(regs, rn);
		val = insn & BIT(30) ? val - imm : val + imm;
		set_reg_sp(regs, rd, insn >> 31 ? val : (u32)val);
		goto done;
	}
	/* MOV (寄存器) */
	if ((insn & 0x7fe0ffe0) == 0x2a0003e0) {
		val = reg(regs, (insn >> 16) & 0x1f);
		set_reg(regs, rd, insn >> 31 ? val : (u32)val);
		goto done;
	}
	/* MOVZ */
	if ((insn & 0x7f800000) == 0x52800000) {
		u32 hw = (insn >> 21) & 3;

		if (!(insn >> 31) && hw > 1)
			return false;
		set_reg(regs, rd, (u64)((insn >> 5) & 0xffff) << (hw * 16));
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

	/* LDR (字面量)：W、X、SW */
	if ((insn & 0xff000000) == 0x18000000 || (insn & 0xff000000) == 0x98000000 ||
	    (insn & 0xff000000) == 0x58000000) {
		addr = regs->pc + ((s64)sign_extend32(insn >> 5, 18) << 2);
		if (insn >> 24 == 0x58) {
			if (get_user(val, (u64 __user *)addr))
				return false;
		} else {
			u32 w;

			if (get_user(w, (u32 __user *)addr))
				return false;
			val = insn >> 31 ? (u64)(s64)(s32)w : w;
		}
		set_reg(regs, rd, val);
		goto done;
	}
	/* STP X，带偏移或前变址 */
	if ((insn & 0xff400000) == 0xa9000000) {
		u64 pair[2] = { reg(regs, rd), reg(regs, rt2) };

		addr = reg_sp(regs, rn) + ((s64)sign_extend32(insn >> 15, 6) << 3);
		if (((rn == 31 ? regs->sp : 0) & 15) || (addr & 7) ||
		    copy_to_user((void __user *)addr, pair, sizeof(pair)))
			return false;
		if (insn & BIT(23))
			set_reg_sp(regs, rn, addr);
		goto done;
	}
	/* STR X，前变址 */
	if ((insn & 0xffe00c00) == 0xf8000c00) {
		addr = reg_sp(regs, rn) + sign_extend32(insn >> 12, 8);
		if (((rn == 31 ? regs->sp : 0) & 15) || (addr & 7) ||
		    put_user(reg(regs, rd), (u64 __user *)addr))
			return false;
		set_reg_sp(regs, rn, addr);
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
