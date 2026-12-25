#ifndef FROST_VECTOR_H
#define FROST_VECTOR_H

#include "frost_emulate.h"

static inline bool frost_emulate_vector(frost_u32 insn, frost_u64 *q)
{
#ifdef __aarch64__
	const frost_u64 *left;
	const frost_u64 *right;
	frost_u64 *output;
	unsigned int lane;

	if ((insn & 0xffc0f400U) != 0x4f809000U)
		return false;
	left = &q[((insn >> 5) & 31) * 2];
	right = &q[((insn >> 16) & 31) * 2];
	output = &q[(insn & 31) * 2];
	lane = ((insn >> 10) & 2) | ((insn >> 21) & 1);
#define FROST_VECTOR_MUL(n) \
	asm volatile( \
		".arch_extension fp\n\t" \
		".arch_extension simd\n\t" \
		"ldr q0, [%0]\n\t" \
		"ldr q1, [%1]\n\t" \
		"fmul v0.4s, v0.4s, v1.s[" #n "]\n\t" \
		"str q0, [%2]\n\t" \
		".arch_extension nosimd\n\t" \
		".arch_extension nofp\n\t" \
		: : "r"(left), "r"(right), "r"(output) : "memory")
	switch (lane) {
	case 0: FROST_VECTOR_MUL(0); break;
	case 1: FROST_VECTOR_MUL(1); break;
	case 2: FROST_VECTOR_MUL(2); break;
	case 3: FROST_VECTOR_MUL(3); break;
	}
#undef FROST_VECTOR_MUL
	return true;
#else
	(void)insn;
	(void)q;
	return false;
#endif
}

static inline bool frost_emulate_compare_zero(frost_u32 insn,
					      const frost_u64 *q,
					      frost_u64 *flags)
{
#ifdef __aarch64__
	const frost_u64 *source;
	frost_u64 result;

	if ((insn & 0xfffffc1fU) != 0x1e202008U)
		return false;
	source = &q[((insn >> 5) & 31) * 2];
	asm volatile(
		".arch_extension fp\n\t"
		".arch_extension simd\n\t"
		"ldr s0, [%1]\n\t"
		"fcmp s0, #0.0\n\t"
		"mrs %0, nzcv\n\t"
		".arch_extension nosimd\n\t"
		".arch_extension nofp\n\t"
		: "=r"(result) : "r"(source) : "memory", "cc");
	*flags = result & 0xf0000000ULL;
	return true;
#else
	(void)insn;
	(void)q;
	(void)flags;
	return false;
#endif
}

#endif
