#ifndef FROST_EMULATE_H
#define FROST_EMULATE_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u64 frost_u64;
typedef u32 frost_u32;
#else
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t frost_u64;
typedef uint32_t frost_u32;
#endif

struct frost_arm64_state {
	frost_u64 x[31];
	frost_u64 sp;
	frost_u64 pc;
	frost_u64 pstate;
};

static inline frost_u64 frost_emu_read(const struct frost_arm64_state *s,
				     unsigned int reg, bool sp)
{
	if (reg < 31)
		return s->x[reg];
	return sp ? s->sp : 0;
}

static inline void frost_emu_write(struct frost_arm64_state *s,
				  unsigned int reg, frost_u64 value, bool sp)
{
	if (reg < 31)
		s->x[reg] = value;
	else if (sp)
		s->sp = value;
}

static inline frost_u64 frost_emu_sign(frost_u64 value, unsigned int bits)
{
	frost_u64 sign = (frost_u64)1 << (bits - 1);

	return (value ^ sign) - sign;
}

static inline void frost_emu_flags(struct frost_arm64_state *s,
				   frost_u64 a, frost_u64 b,
				   frost_u64 result, unsigned int bits,
				   bool sub)
{
	frost_u64 sign = (frost_u64)1 << (bits - 1);
	frost_u64 mask = bits == 64 ? ~(frost_u64)0 : 0xffffffffULL;
	bool carry = sub ? a >= b : a > mask - b;
	bool overflow = sub ? ((a ^ b) & (a ^ result) & sign) != 0 :
			      (~(a ^ b) & (a ^ result) & sign) != 0;
	frost_u64 flags = ((frost_u64)((result & sign) != 0) << 31) |
			  ((frost_u64)(result == 0) << 30) |
			  ((frost_u64)carry << 29) |
			  ((frost_u64)overflow << 28);

	s->pstate = (s->pstate & ~0xf0000000ULL) | flags;
}

static inline bool frost_emulate_arm64(frost_u32 insn,
				      struct frost_arm64_state *s)
{
	unsigned int rd = insn & 31;
	unsigned int rn = (insn >> 5) & 31;
	unsigned int rm = (insn >> 16) & 31;
	unsigned int bits = (insn >> 31) ? 64 : 32;
	frost_u64 mask = bits == 64 ? ~(frost_u64)0 : 0xffffffffULL;
	frost_u64 next = s->pc + 4;
	frost_u64 a, b, value;
	unsigned int op, shift, amount;
	bool sub, flags;

	if (insn == 0xd503201fU) {
		s->pc = next;
		return true;
	}
	if ((insn & 0x1f000000U) == 0x10000000U) {
		value = frost_emu_sign(((insn >> 5) & 0x7ffff) * 4ULL |
				       ((insn >> 29) & 3), 21);
		if (insn & 0x80000000U)
			value = (s->pc & ~0xfffULL) + (value << 12);
		else
			value += s->pc;
		frost_emu_write(s, rd, value, false);
		s->pc = next;
		return true;
	}
	if ((insn & 0x1f800000U) == 0x12800000U) {
		op = (insn >> 29) & 3;
		shift = ((insn >> 21) & 3) * 16;
		if (op == 1 || shift >= bits)
			return false;
		value = (frost_u64)((insn >> 5) & 0xffff) << shift;
		if (op == 0)
			value = ~value;
		else if (op == 3)
			value |= frost_emu_read(s, rd, false) & ~(0xffffULL << shift);
		frost_emu_write(s, rd, value & mask, false);
		s->pc = next;
		return true;
	}
	if ((insn & 0x1f000000U) == 0x11000000U) {
		if (insn & 0x00800000U)
			return false;
		sub = (insn >> 30) & 1;
		flags = (insn >> 29) & 1;
		a = frost_emu_read(s, rn, true) & mask;
		b = (insn >> 10) & 0xfff;
		if (insn & (1U << 22))
			b <<= 12;
		value = (sub ? a - b : a + b) & mask;
		if (flags)
			frost_emu_flags(s, a, b, value, bits, sub);
		frost_emu_write(s, rd, value, !flags);
		s->pc = next;
		return true;
	}
	if ((insn & 0x1f200000U) == 0x0b000000U ||
	    (insn & 0x1f000000U) == 0x0a000000U) {
		bool logical = (insn & 0x1f000000U) == 0x0a000000U;

		shift = (insn >> 22) & 3;
		amount = (insn >> 10) & 63;
		if (amount >= bits || (!logical && shift == 3))
			return false;
		a = frost_emu_read(s, rn, false) & mask;
		b = frost_emu_read(s, rm, false) & mask;
		if (shift == 0)
			b = (b << amount) & mask;
		else if (shift == 1)
			b >>= amount;
		else if (shift == 2) {
			if (amount) {
				frost_u64 fill = (b >> (bits - 1)) ?
					mask ^ (mask >> amount) : 0;

				b = (b >> amount) | fill;
			}
		} else if (amount) {
			b = ((b >> amount) | (b << (bits - amount))) & mask;
		}
		if (logical) {
			if (insn & (1U << 21))
				b = ~b & mask;
			op = (insn >> 29) & 3;
			if (op == 0 || op == 3)
				value = a & b;
			else if (op == 1)
				value = a | b;
			else
				value = a ^ b;
			if (op == 3) {
				s->pstate &= ~0xf0000000ULL;
				s->pstate |= ((value >> (bits - 1)) << 31) |
					     ((frost_u64)(value == 0) << 30);
			}
		} else {
			sub = (insn >> 30) & 1;
			value = (sub ? a - b : a + b) & mask;
			if (insn & (1U << 29))
				frost_emu_flags(s, a, b, value, bits, sub);
		}
		frost_emu_write(s, rd, value, false);
		s->pc = next;
		return true;
	}
	if ((insn & 0x7e000000U) == 0x34000000U) {
		bool zero = (frost_emu_read(s, rd, false) & mask) == 0;
		bool branch = (insn & (1U << 24)) ? !zero : zero;

		if (branch)
			next = s->pc + (frost_emu_sign((insn >> 5) & 0x7ffff, 19) << 2);
		s->pc = next;
		return true;
	}
	return false;
}

#endif
