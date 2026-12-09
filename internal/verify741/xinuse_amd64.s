//go:build amd64 && !purego

#include "textflag.h"

// func cpuidEAX(eaxArg, ecxArg uint32) uint32
TEXT ·cpuidEAX(SB), NOSPLIT, $0-12
	MOVL eaxArg+0(FP), AX
	MOVL ecxArg+4(FP), CX
	CPUID
	MOVL AX, ret+8(FP)
	RET

// func xgetbv1() uint64
TEXT ·xgetbv1(SB), NOSPLIT, $0-8
	MOVL $1, CX
	XGETBV
	SHLQ $32, DX
	ORQ  DX, AX
	MOVQ AX, ret+0(FP)
	RET

// func dirtyUpper()
TEXT ·dirtyUpper(SB), NOSPLIT, $0-0
	VPCMPEQB Y0, Y0, Y0
	RET

// func vzeroupper()
TEXT ·vzeroupper(SB), NOSPLIT, $0-0
	VZEROUPPER
	RET
