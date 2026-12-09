//go:build amd64 && !purego

package verify741

// cpuidEAX executes CPUID with the given leaf and subleaf and returns EAX.
func cpuidEAX(eaxArg, ecxArg uint32) uint32

// xgetbv1 executes XGETBV with ECX=1 and returns XINUSE as EDX:EAX.
func xgetbv1() uint64

// dirtyUpper sets all bits of Y0, so the upper YMM state is in use.
func dirtyUpper()

// vzeroupper executes VZEROUPPER.
func vzeroupper()
