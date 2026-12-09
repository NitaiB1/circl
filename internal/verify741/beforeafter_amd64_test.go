//go:build amd64 && !purego

package verify741

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/cpu"
)

const benchRounds = 5

// prefixAsm maps each assembly file changed by #741 (relative to the module
// root) to its pre-fix copy from 31be93d in testdata/prefix.
var prefixAsm = map[string]string{
	"sign/internal/dilithium/amd64.s":   "dilithium_amd64.s",
	"pke/kyber/internal/common/amd64.s": "kyber_amd64.s",
	"simd/keccakf1600/f1600x4_amd64.s":  "f1600x4_amd64.s",
}

var (
	reXinuse = regexp.MustCompile(`XINUSE (\S+) dirty=(\d+)/\d+`)
	reBench  = regexp.MustCompile(`^(Benchmark\S+?)(?:-\d+)?\s+\d+\s+([0-9.]+) ns/op`)
)

// TestBeforeAfter741 runs on GitHub-hosted linux/amd64 runners only. It
// builds this package's tests with the PR-head assembly ("after") and with
// the pre-fix assembly ("before"), then compares XINUSE and benchmarks.
func TestBeforeAfter741(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || runtime.GOOS != "linux" || os.Getenv(reportEnv) != "" {
		t.Skip("runs only in GitHub Actions on linux/amd64")
	}
	needProbe(t)
	logCPU(t)

	dir := t.TempDir()
	after := buildTest(t, dir, "after", "")
	before := buildTest(t, dir, "before", writeOverlay(t, dir))

	dirtyBefore := probe(t, "before", before)
	dirtyAfter := probe(t, "after", after)
	anyBefore := false
	for name, n := range dirtyAfter {
		if n != 0 {
			t.Errorf("after: %s left the upper YMM state in use (%d/%d)", name, n, rounds)
		}
		if dirtyBefore[name] != 0 {
			anyBefore = true
		} else {
			t.Logf("before: %s reads clean, the runtime probe is not sensitive for it", name)
		}
	}
	if !anyBefore {
		t.Error("before: no routine left the upper state in use; the negative control failed")
	}

	bench(t, before, after)
}

func logCPU(t *testing.T) {
	t.Helper()
	t.Logf("go %s %s/%s, x/sys/cpu: AVX=%v AVX2=%v OSXSAVE=%v BMI2=%v",
		runtime.Version(), runtime.GOOS, runtime.GOARCH,
		cpu.X86.HasAVX, cpu.X86.HasAVX2, cpu.X86.HasOSXSAVE, cpu.X86.HasBMI2)
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, ":")
		k = strings.TrimSpace(k)
		if !ok || seen[k] || (k != "model name" && k != "flags") {
			continue
		}
		seen[k] = true
		t.Logf("cpuinfo %s: %s", k, strings.TrimSpace(v))
		if k == "flags" {
			fl := " " + strings.TrimSpace(v) + " "
			t.Logf("cpuinfo has avx2=%v sha_ni=%v", strings.Contains(fl, " avx2 "), strings.Contains(fl, " sha_ni "))
		}
	}
}

func writeOverlay(t *testing.T, dir string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repl := map[string]string{}
	for dst, src := range prefixAsm {
		repl[filepath.Join(root, filepath.FromSlash(dst))] = filepath.Join(pkg, "testdata", "prefix", src)
	}
	data, err := json.Marshal(map[string]any{"Replace": repl})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "overlay.json")
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("overlay: %s", data)
	return path
}

func buildTest(t *testing.T, dir, name, overlay string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name+".test")
	args := []string{"test", "-c", "-o", out}
	if overlay != "" {
		args = append(args, "-overlay", overlay)
	}
	args = append(args, ".")
	cmd := exec.Command(goBin, args...) //nolint:gosec // fixed test-only command
	if b, cerr := cmd.CombinedOutput(); cerr != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), cerr, b)
	}
	t.Logf("built %s: go %s", name, strings.Join(args, " "))
	return out
}

func runBin(t *testing.T, bin string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...) //nolint:gosec // binary built by this test
	cmd.Env = append(os.Environ(), env...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, b)
	}
	return string(b)
}

// probe runs the XINUSE tests of one build in report mode and returns the
// number of dirty rounds per routine.
func probe(t *testing.T, name, bin string) map[string]int {
	t.Helper()
	out := runBin(t, bin, []string{reportEnv + "=1"},
		"-test.run=^(TestProbeSeesUpperState|TestUpperCleanAfterAVX2Routines)$", "-test.v", "-test.count=1")
	t.Logf("%s probe output:\n%s", name, out)
	res := map[string]int{}
	for _, m := range reXinuse.FindAllStringSubmatch(out, -1) {
		n, err := strconv.Atoi(m[2])
		if err != nil {
			t.Fatal(err)
		}
		res[m[1]] = n
	}
	if len(res) == 0 {
		t.Fatalf("%s: no XINUSE lines in the probe output", name)
	}
	return res
}

// bench runs both builds alternately on this runner and logs the medians.
func bench(t *testing.T, before, after string) {
	t.Helper()
	ns := map[string]map[string][]float64{"before": {}, "after": {}}
	for i := 0; i < benchRounds; i++ {
		order := [][2]string{{"before", before}, {"after", after}}
		if i%2 == 1 {
			order[0], order[1] = order[1], order[0]
		}
		for _, o := range order {
			out := runBin(t, o[1], nil, "-test.run=^$", "-test.bench=.", "-test.benchtime=500ms", "-test.count=1")
			for _, line := range strings.Split(out, "\n") {
				if m := reBench.FindStringSubmatch(line); m != nil {
					v, err := strconv.ParseFloat(m[2], 64)
					if err != nil {
						t.Fatal(err)
					}
					ns[o[0]][m[1]] = append(ns[o[0]][m[1]], v)
				}
			}
		}
	}
	for _, name := range []string{"BenchmarkVerifySHA256", "BenchmarkVerifyVZUSHA256"} {
		b, a := median(ns["before"][name]), median(ns["after"][name])
		t.Logf("BENCH %s before=%.0f ns/op after=%.0f ns/op before/after=%.2fx (median of %d; before %v; after %v)",
			name, b, a, b/a, benchRounds, ns["before"][name], ns["after"][name])
	}
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}
