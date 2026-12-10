package main

import (
	"bytes"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"
)

func buildInfo(v string, ok bool) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}, ok
	}
}

func TestVersion(t *testing.T) {
	cases := []struct {
		name string
		read func() (*debug.BuildInfo, bool)
		want string
	}{
		{"tagged module", buildInfo("v0.1.0", true), "v0.1.0"},
		{"development build", buildInfo("(devel)", true), "dev"},
		{"empty version", buildInfo("", true), "dev"},
		{"no build info", buildInfo("v9.9.9", false), "dev"},
	}
	for _, c := range cases {
		if got := version(c.read); got != c.want {
			t.Errorf("%s: version = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRunDispatchesCommands(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errb, buildInfo("v1.2.3", true)); code != 0 || out.String() != "pqtoken v1.2.3\n" {
		t.Errorf("version: exit %d, stdout %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "cookie"}, strings.NewReader(""), &out, &errb, debug.ReadBuildInfo); code != 1 || !strings.Contains(out.String(), "gate: FAILED: cookie (ML-DSA-65)") {
		t.Errorf("gate: exit %d\n%s", code, out.String())
	}
}

// TestMainProcess covers main itself by re-running the test binary as the
// pqtoken command. Coverage from the child process is merged by go test.
func TestMainProcess(t *testing.T) {
	if os.Getenv("PQTOKEN_TEST_MAIN") == "1" {
		os.Args = append([]string{"pqtoken"}, strings.Fields(os.Getenv("PQTOKEN_TEST_ARGS"))...)
		main()
		return
	}
	cases := []struct {
		args     string
		wantCode int
		wantOut  string
	}{
		{"version", 0, "pqtoken dev\n"},
		{"inspect --sample --algs ES256 --fail-on cookie -v", 0, "ok 306"},
	}
	for _, c := range cases {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainProcess$")
		cmd.Env = append(os.Environ(), "PQTOKEN_TEST_MAIN=1", "PQTOKEN_TEST_ARGS="+c.args)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		code := 0
		if err := cmd.Run(); err != nil {
			ee, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatal(err)
			}
			code = ee.ExitCode()
		}
		if code != c.wantCode || !strings.Contains(out.String(), c.wantOut) {
			t.Errorf("%q: exit %d, want %d; stdout %q, stderr %q", c.args, code, c.wantCode, out.String(), errb.String())
		}
	}
}
