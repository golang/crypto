// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build arm && !purego && gc

#include "textflag.h"

// Two blocks at a time with NEON. A block is kept in four vectors along its
// diagonals: A = x0 x5 x10 x15, B = x4 x9 x14 x3, C = x8 x13 x2 x7,
// D = x12 x1 x6 x11, so a column round works on A-D as they are and a row
// round after rotating D, C and B by one, two and three words (VEXT).
// The input of each block (constants, key, nonce, counter) is built on the
// stack in that order; the output goes back through the stack, where the
// words are XORed with the input in their own order.
//
// The Go assembler has no NEON: those instructions are WORD encoded.

// func xorKeyStreamNEON(out, in *byte, n uint32, counter *[16]byte, key *[32]byte)
// n is a non-zero multiple of 128; out and in are 4-byte aligned. The block
// counter in counter is advanced by n/64.
TEXT ·xorKeyStreamNEON(SB), NOSPLIT, $260-20
	MOVW	out+0(FP), R0
	MOVW	in+4(FP), R1
	MOVW	n+8(FP), R2
	MOVW	counter+12(FP), R3
	MOVW	key+16(FP), R4
	ADD	R1, R2

	// The templates of both blocks: all but the counter.
	MOVW	12(R4), R5
	MOVW	R5, 20(R13)
	MOVW	R5, 84(R13)
	MOVW	28(R4), R5
	MOVW	R5, 28(R13)
	MOVW	R5, 92(R13)
	MOVW	8(R4), R5
	MOVW	R5, 32(R13)
	MOVW	R5, 96(R13)
	MOVW	24(R4), R5
	MOVW	R5, 40(R13)
	MOVW	R5, 104(R13)
	MOVW	4(R4), R5
	MOVW	R5, 44(R13)
	MOVW	R5, 108(R13)
	MOVW	20(R4), R5
	MOVW	R5, 52(R13)
	MOVW	R5, 116(R13)
	MOVW	0(R4), R5
	MOVW	R5, 56(R13)
	MOVW	R5, 120(R13)
	MOVW	16(R4), R5
	MOVW	R5, 64(R13)
	MOVW	R5, 128(R13)
	MOVW	$0x61707865, R5
	MOVW	R5, 4(R13)
	MOVW	R5, 68(R13)
	MOVW	$0x3320646e, R5
	MOVW	R5, 8(R13)
	MOVW	R5, 72(R13)
	MOVW	$0x79622d32, R5
	MOVW	R5, 12(R13)
	MOVW	R5, 76(R13)
	MOVW	$0x6b206574, R5
	MOVW	R5, 16(R13)
	MOVW	R5, 80(R13)
	MOVW	0(R3), R5
	MOVW	R5, 60(R13)
	MOVW	R5, 124(R13)
	MOVW	4(R3), R5
	MOVW	R5, 48(R13)
	MOVW	R5, 112(R13)
	MOVW	8(R3), R6	// counter, low word
	MOVW	12(R3), R7	// counter, high word

loop:
	// x8 (C lane 0) and x9 (B lane 1): the counter of each block.
	MOVW	R6, 36(R13)
	MOVW	R7, 24(R13)
	ADD.S	$1, R6, R8
	ADC	$0, R7, R9
	MOVW	R8, 100(R13)
	MOVW	R9, 88(R13)
	MOVW	$4(R13), R8
	MOVW	$68(R13), R9
	WORD	$0xf428028d	// vld1.32 {d0, d1, d2, d3}, [r8]!
	WORD	$0xf428428f	// vld1.32 {d4, d5, d6, d7}, [r8]
	WORD	$0xf429828d	// vld1.32 {d8, d9, d10, d11}, [r9]!
	WORD	$0xf429c28f	// vld1.32 {d12, d13, d14, d15}, [r9]
	WORD	$0xf2608150	// vorr q12, q0, q0
	WORD	$0xf262a152	// vorr q13, q1, q1
	WORD	$0xf264c154	// vorr q14, q2, q2
	WORD	$0xf266e156	// vorr q15, q3, q3
	MOVW	$10, R12

rounds:
	WORD	$0xf2600846	// vadd.i32 q8, q0, q3
	WORD	$0xf268484e	// vadd.i32 q10, q4, q7
	WORD	$0xf2e72570	// vshl.i32 q9, q8, #0x7
	WORD	$0xf2e76574	// vshl.i32 q11, q10, #0x7
	WORD	$0xf3e72470	// vsri.32 q9, q8, #0x19
	WORD	$0xf3e76474	// vsri.32 q11, q10, #0x19
	WORD	$0xf3022172	// veor q1, q1, q9
	WORD	$0xf30aa176	// veor q5, q5, q11
	WORD	$0xf2620840	// vadd.i32 q8, q1, q0
	WORD	$0xf26a4848	// vadd.i32 q10, q5, q4
	WORD	$0xf2e92570	// vshl.i32 q9, q8, #0x9
	WORD	$0xf2e96574	// vshl.i32 q11, q10, #0x9
	WORD	$0xf3e92470	// vsri.32 q9, q8, #0x17
	WORD	$0xf3e96474	// vsri.32 q11, q10, #0x17
	WORD	$0xf3044172	// veor q2, q2, q9
	WORD	$0xf30cc176	// veor q6, q6, q11
	WORD	$0xf2640842	// vadd.i32 q8, q2, q1
	WORD	$0xf26c484a	// vadd.i32 q10, q6, q5
	WORD	$0xf2ed2570	// vshl.i32 q9, q8, #0xd
	WORD	$0xf2ed6574	// vshl.i32 q11, q10, #0xd
	WORD	$0xf3ed2470	// vsri.32 q9, q8, #0x13
	WORD	$0xf3ed6474	// vsri.32 q11, q10, #0x13
	WORD	$0xf3066172	// veor q3, q3, q9
	WORD	$0xf30ee176	// veor q7, q7, q11
	WORD	$0xf2660844	// vadd.i32 q8, q3, q2
	WORD	$0xf26e484c	// vadd.i32 q10, q7, q6
	WORD	$0xf2f22570	// vshl.i32 q9, q8, #0x12
	WORD	$0xf2f26574	// vshl.i32 q11, q10, #0x12
	WORD	$0xf3f22470	// vsri.32 q9, q8, #0xe
	WORD	$0xf3f26474	// vsri.32 q11, q10, #0xe
	WORD	$0xf3000172	// veor q0, q0, q9
	WORD	$0xf3088176	// veor q4, q4, q11
	WORD	$0xf2b66446	// vext.32 q3, q3, q3, #0x1
	WORD	$0xf2b44844	// vext.64 q2, q2, q2, #0x1
	WORD	$0xf2b22c42	// vext.32 q1, q1, q1, #0x3
	WORD	$0xf2bee44e	// vext.32 q7, q7, q7, #0x1
	WORD	$0xf2bcc84c	// vext.64 q6, q6, q6, #0x1
	WORD	$0xf2baac4a	// vext.32 q5, q5, q5, #0x3
	WORD	$0xf2600842	// vadd.i32 q8, q0, q1
	WORD	$0xf268484a	// vadd.i32 q10, q4, q5
	WORD	$0xf2e72570	// vshl.i32 q9, q8, #0x7
	WORD	$0xf2e76574	// vshl.i32 q11, q10, #0x7
	WORD	$0xf3e72470	// vsri.32 q9, q8, #0x19
	WORD	$0xf3e76474	// vsri.32 q11, q10, #0x19
	WORD	$0xf3066172	// veor q3, q3, q9
	WORD	$0xf30ee176	// veor q7, q7, q11
	WORD	$0xf2660840	// vadd.i32 q8, q3, q0
	WORD	$0xf26e4848	// vadd.i32 q10, q7, q4
	WORD	$0xf2e92570	// vshl.i32 q9, q8, #0x9
	WORD	$0xf2e96574	// vshl.i32 q11, q10, #0x9
	WORD	$0xf3e92470	// vsri.32 q9, q8, #0x17
	WORD	$0xf3e96474	// vsri.32 q11, q10, #0x17
	WORD	$0xf3044172	// veor q2, q2, q9
	WORD	$0xf30cc176	// veor q6, q6, q11
	WORD	$0xf2640846	// vadd.i32 q8, q2, q3
	WORD	$0xf26c484e	// vadd.i32 q10, q6, q7
	WORD	$0xf2ed2570	// vshl.i32 q9, q8, #0xd
	WORD	$0xf2ed6574	// vshl.i32 q11, q10, #0xd
	WORD	$0xf3ed2470	// vsri.32 q9, q8, #0x13
	WORD	$0xf3ed6474	// vsri.32 q11, q10, #0x13
	WORD	$0xf3022172	// veor q1, q1, q9
	WORD	$0xf30aa176	// veor q5, q5, q11
	WORD	$0xf2620844	// vadd.i32 q8, q1, q2
	WORD	$0xf26a484c	// vadd.i32 q10, q5, q6
	WORD	$0xf2f22570	// vshl.i32 q9, q8, #0x12
	WORD	$0xf2f26574	// vshl.i32 q11, q10, #0x12
	WORD	$0xf3f22470	// vsri.32 q9, q8, #0xe
	WORD	$0xf3f26474	// vsri.32 q11, q10, #0xe
	WORD	$0xf3000172	// veor q0, q0, q9
	WORD	$0xf3088176	// veor q4, q4, q11
	WORD	$0xf2b66c46	// vext.32 q3, q3, q3, #0x3
	WORD	$0xf2b44844	// vext.64 q2, q2, q2, #0x1
	WORD	$0xf2b22442	// vext.32 q1, q1, q1, #0x1
	WORD	$0xf2beec4e	// vext.32 q7, q7, q7, #0x3
	WORD	$0xf2bcc84c	// vext.64 q6, q6, q6, #0x1
	WORD	$0xf2baa44a	// vext.32 q5, q5, q5, #0x1
	SUB.S	$1, R12
	BNE	rounds

	// Add the inputs: block 0's are still in Q12-Q15, block 1's are reloaded.
	MOVW	$68(R13), R9
	WORD	$0xf469028d	// vld1.32 {d16, d17, d18, d19}, [r9]!
	WORD	$0xf469428f	// vld1.32 {d20, d21, d22, d23}, [r9]
	WORD	$0xf2200868	// vadd.i32 q0, q0, q12
	WORD	$0xf222286a	// vadd.i32 q1, q1, q13
	WORD	$0xf224486c	// vadd.i32 q2, q2, q14
	WORD	$0xf226686e	// vadd.i32 q3, q3, q15
	WORD	$0xf2288860	// vadd.i32 q4, q4, q8
	WORD	$0xf22aa862	// vadd.i32 q5, q5, q9
	WORD	$0xf22cc864	// vadd.i32 q6, q6, q10
	WORD	$0xf22ee866	// vadd.i32 q7, q7, q11
	MOVW	$132(R13), R8
	WORD	$0xf408028d	// vst1.32 {d0, d1, d2, d3}, [r8]!
	WORD	$0xf408428d	// vst1.32 {d4, d5, d6, d7}, [r8]!
	WORD	$0xf408828d	// vst1.32 {d8, d9, d10, d11}, [r8]!
	WORD	$0xf408c28f	// vst1.32 {d12, d13, d14, d15}, [r8]

	// XOR with the input, word by word in block order.
	MOVW	132(R13), R8
	MOVW	0(R1), R9
	EOR	R8, R9
	MOVW	R9, 0(R0)
	MOVW	184(R13), R8
	MOVW	4(R1), R9
	EOR	R8, R9
	MOVW	R9, 4(R0)
	MOVW	172(R13), R8
	MOVW	8(R1), R9
	EOR	R8, R9
	MOVW	R9, 8(R0)
	MOVW	160(R13), R8
	MOVW	12(R1), R9
	EOR	R8, R9
	MOVW	R9, 12(R0)
	MOVW	148(R13), R8
	MOVW	16(R1), R9
	EOR	R8, R9
	MOVW	R9, 16(R0)
	MOVW	136(R13), R8
	MOVW	20(R1), R9
	EOR	R8, R9
	MOVW	R9, 20(R0)
	MOVW	188(R13), R8
	MOVW	24(R1), R9
	EOR	R8, R9
	MOVW	R9, 24(R0)
	MOVW	176(R13), R8
	MOVW	28(R1), R9
	EOR	R8, R9
	MOVW	R9, 28(R0)
	MOVW	164(R13), R8
	MOVW	32(R1), R9
	EOR	R8, R9
	MOVW	R9, 32(R0)
	MOVW	152(R13), R8
	MOVW	36(R1), R9
	EOR	R8, R9
	MOVW	R9, 36(R0)
	MOVW	140(R13), R8
	MOVW	40(R1), R9
	EOR	R8, R9
	MOVW	R9, 40(R0)
	MOVW	192(R13), R8
	MOVW	44(R1), R9
	EOR	R8, R9
	MOVW	R9, 44(R0)
	MOVW	180(R13), R8
	MOVW	48(R1), R9
	EOR	R8, R9
	MOVW	R9, 48(R0)
	MOVW	168(R13), R8
	MOVW	52(R1), R9
	EOR	R8, R9
	MOVW	R9, 52(R0)
	MOVW	156(R13), R8
	MOVW	56(R1), R9
	EOR	R8, R9
	MOVW	R9, 56(R0)
	MOVW	144(R13), R8
	MOVW	60(R1), R9
	EOR	R8, R9
	MOVW	R9, 60(R0)
	MOVW	196(R13), R8
	MOVW	64(R1), R9
	EOR	R8, R9
	MOVW	R9, 64(R0)
	MOVW	248(R13), R8
	MOVW	68(R1), R9
	EOR	R8, R9
	MOVW	R9, 68(R0)
	MOVW	236(R13), R8
	MOVW	72(R1), R9
	EOR	R8, R9
	MOVW	R9, 72(R0)
	MOVW	224(R13), R8
	MOVW	76(R1), R9
	EOR	R8, R9
	MOVW	R9, 76(R0)
	MOVW	212(R13), R8
	MOVW	80(R1), R9
	EOR	R8, R9
	MOVW	R9, 80(R0)
	MOVW	200(R13), R8
	MOVW	84(R1), R9
	EOR	R8, R9
	MOVW	R9, 84(R0)
	MOVW	252(R13), R8
	MOVW	88(R1), R9
	EOR	R8, R9
	MOVW	R9, 88(R0)
	MOVW	240(R13), R8
	MOVW	92(R1), R9
	EOR	R8, R9
	MOVW	R9, 92(R0)
	MOVW	228(R13), R8
	MOVW	96(R1), R9
	EOR	R8, R9
	MOVW	R9, 96(R0)
	MOVW	216(R13), R8
	MOVW	100(R1), R9
	EOR	R8, R9
	MOVW	R9, 100(R0)
	MOVW	204(R13), R8
	MOVW	104(R1), R9
	EOR	R8, R9
	MOVW	R9, 104(R0)
	MOVW	256(R13), R8
	MOVW	108(R1), R9
	EOR	R8, R9
	MOVW	R9, 108(R0)
	MOVW	244(R13), R8
	MOVW	112(R1), R9
	EOR	R8, R9
	MOVW	R9, 112(R0)
	MOVW	232(R13), R8
	MOVW	116(R1), R9
	EOR	R8, R9
	MOVW	R9, 116(R0)
	MOVW	220(R13), R8
	MOVW	120(R1), R9
	EOR	R8, R9
	MOVW	R9, 120(R0)
	MOVW	208(R13), R8
	MOVW	124(R1), R9
	EOR	R8, R9
	MOVW	R9, 124(R0)

	ADD	$128, R1
	ADD	$128, R0
	ADD.S	$2, R6
	ADC	$0, R7
	CMP	R2, R1
	BLO	loop

	MOVW	R6, 8(R3)
	MOVW	R7, 12(R3)
	RET
