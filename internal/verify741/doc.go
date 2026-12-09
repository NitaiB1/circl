// Package verify741 is a CI-only check for cloudflare/circl#741, kept on a
// fork test branch. It is not meant for upstream.
//
// On amd64 with AVX2 it reads the XINUSE bit for the upper YMM state
// (XGETBV with ECX=1) after the AVX2 routines that #741 changes. In GitHub
// Actions on linux/amd64 it also builds this test twice, once with the
// assembly at the PR head and once with the pre-fix assembly from
// testdata/prefix (go test -c -overlay), and reports the XINUSE results and
// an ML-DSA-65 Verify + SHA-256 benchmark for both builds on the same runner.
package verify741
