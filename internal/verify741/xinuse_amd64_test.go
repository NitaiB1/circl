//go:build amd64 && !purego

package verify741

import (
	"crypto/sha256"
	"os"
	"runtime"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/simd/keccakf1600"
	"golang.org/x/sys/cpu"
)

const (
	// xinuseAVX is the XINUSE bit for the upper halves of YMM0-YMM15.
	xinuseAVX = 1 << 2
	// reportEnv makes TestUpperCleanAfterAVX2Routines log instead of fail.
	// TestBeforeAfter741 sets it for the pre-fix build.
	reportEnv = "VERIFY741_REPORT"
	rounds    = 200
)

func probeSupported() bool {
	if !cpu.X86.HasAVX2 || !cpu.X86.HasOSXSAVE {
		return false
	}
	// CPUID.(EAX=0DH,ECX=1):EAX[2] reports XGETBV with ECX=1.
	return cpuidEAX(0xd, 1)&(1<<2) != 0
}

func upperDirty() bool { return xgetbv1()&xinuseAVX != 0 }

func needProbe(tb testing.TB) {
	tb.Helper()
	if !probeSupported() {
		tb.Skip("needs AVX2 and XGETBV with ECX=1")
	}
}

type routine struct {
	name string
	run  func()
}

func avx2Routines(tb testing.TB) []routine {
	tb.Helper()
	var seed [mldsa65.SeedSize]byte
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	msg := []byte("cloudflare/circl#741")
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		tb.Fatal(err)
	}
	if !mldsa65.Verify(pk, msg, nil, sig) {
		tb.Fatal("mldsa65.Verify failed")
	}

	kseed := make([]byte, mlkem768.KeySeedSize)
	eseed := make([]byte, mlkem768.EncapsulationSeedSize)
	kpk, ksk := mlkem768.NewKeyFromSeed(kseed)
	ct := make([]byte, mlkem768.CiphertextSize)
	ss := make([]byte, mlkem768.SharedKeySize)
	kpk.EncapsulateTo(ct, ss, eseed)

	var st keccakf1600.StateX4
	st.Initialize(false)

	return []routine{
		{"mldsa65.NewKeyFromSeed", func() { mldsa65.NewKeyFromSeed(&seed) }},
		{"mldsa65.SignTo", func() { _ = mldsa65.SignTo(sk, msg, nil, false, sig) }},
		{"mldsa65.Verify", func() { mldsa65.Verify(pk, msg, nil, sig) }},
		{"mlkem768.NewKeyFromSeed", func() { mlkem768.NewKeyFromSeed(kseed) }},
		{"mlkem768.EncapsulateTo", func() { kpk.EncapsulateTo(ct, ss, eseed) }},
		{"mlkem768.DecapsulateTo", func() { ksk.DecapsulateTo(ss, ct) }},
		{"keccakf1600.StateX4.Permute", st.Permute},
	}
}

// dirtyAfter clears the upper YMM state, runs f, and counts the runs after
// which the upper state is still in use. The caller must lock the OS thread.
func dirtyAfter(f func()) int {
	dirty := 0
	for i := 0; i < rounds; i++ {
		vzeroupper()
		f()
		if upperDirty() {
			dirty++
		}
	}
	return dirty
}

// TestProbeSeesUpperState is the positive control: the probe must see the
// upper state set by a 256-bit instruction and cleared by VZEROUPPER.
func TestProbeSeesUpperState(t *testing.T) {
	needProbe(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	vzeroupper()
	if upperDirty() {
		t.Fatal("upper YMM state in use right after VZEROUPPER")
	}
	dirtyUpper()
	if !upperDirty() {
		t.Fatal("probe does not see the upper YMM state set by VPCMPEQB Y0")
	}
	vzeroupper()
	if upperDirty() {
		t.Fatal("upper YMM state still in use after VZEROUPPER")
	}
}

// TestUpperCleanAfterAVX2Routines checks that the upper YMM state is clean
// after each public API that reaches the AVX2 routines changed by #741.
func TestUpperCleanAfterAVX2Routines(t *testing.T) {
	needProbe(t)
	report := os.Getenv(reportEnv) != ""
	rs := avx2Routines(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	for _, r := range rs {
		dirty := dirtyAfter(r.run)
		t.Logf("XINUSE %s dirty=%d/%d", r.name, dirty, rounds)
		if dirty != 0 && !report {
			t.Errorf("%s left the upper YMM state in use after %d of %d calls", r.name, dirty, rounds)
		}
	}
}

// shaWork is the SHA-256 loop from cloudflare/circl#740.
func shaWork() {
	var buf [64]byte
	for j := 0; j < 2047; j++ {
		h := sha256.Sum256(buf[:])
		buf[0] = h[0]
	}
}

func verifyFixture(b *testing.B) (*mldsa65.PublicKey, []byte, []byte) {
	b.Helper()
	var seed [mldsa65.SeedSize]byte
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	msg := make([]byte, 256)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		b.Fatal(err)
	}
	return pk, msg, sig
}

// BenchmarkVerifySHA256 is the workload from cloudflare/circl#740:
// mldsa65.Verify followed by 2,047 SHA-256 calls on 64 bytes.
func BenchmarkVerifySHA256(b *testing.B) {
	pk, msg, sig := verifyFixture(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mldsa65.Verify(pk, msg, nil, sig)
		shaWork()
	}
}

// BenchmarkVerifyVZUSHA256 is the comparison row of cloudflare/circl#740:
// the same workload with VZEROUPPER issued after Verify.
func BenchmarkVerifyVZUSHA256(b *testing.B) {
	pk, msg, sig := verifyFixture(b)
	hasAVX := cpu.X86.HasAVX
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mldsa65.Verify(pk, msg, nil, sig)
		if hasAVX {
			vzeroupper()
		}
		shaWork()
	}
}
