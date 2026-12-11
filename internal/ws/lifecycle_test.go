package ws

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func lifecycleExecutor(t *testing.T, mode string, rt *recRuntime) *Executor {
	t.Helper()
	c, err := configFrom("/cfg", map[string]string{"WS_EXECUTOR": mode, "WS_EXTRA_DOMAINS": "a.example b.example"})
	if err != nil {
		t.Fatal(err)
	}
	return &Executor{Cfg: c, RT: rt, Out: &bytes.Buffer{}}
}

func hasCall(calls []string, want string) bool {
	for _, c := range calls {
		if c == want {
			return true
		}
	}
	return false
}

func TestStartSharedCreates(t *testing.T) {
	rt := &recRuntime{
		resp: map[string]string{"network inspect": "10.89.0.0/24 "},
		fail: map[string]bool{"container inspect": true, "network exists": true},
	}
	x := lifecycleExecutor(t, ExecutorContainer, rt)
	if err := x.StartShared(); err != nil {
		t.Fatal(err)
	}
	n := x.Cfg.Name
	for _, want := range []string{
		"network create --internal " + n + "-int",
		"network create " + n + "-ext",
		strings.Join(ExecutorArgs(x.Cfg), " "),
		"exec " + n + "-executor test -S " + execSocket,
		strings.Join(EgressArgs(x.Cfg, "10.89.0.0/24"), " "),
	} {
		if !hasCall(rt.calls, want) {
			t.Errorf("missing call %q in\n%s", want, strings.Join(rt.calls, "\n"))
		}
	}
	eg := strings.Join(EgressArgs(x.Cfg, "10.89.0.0/24"), " ")
	if !strings.Contains(eg, "WS_EXTRA_DOMAINS=a.example b.example") || !strings.Contains(eg, "--network "+n+"-int --network "+n+"-ext") {
		t.Errorf("egress args: %s", eg)
	}
	ex := strings.Join(ExecutorArgs(x.Cfg), " ")
	for _, w := range []string{"--cap-drop ALL", "--read-only", "--uidmap 0:1:65536", n + "-agent-sock:/run/secure-executor"} {
		if !strings.Contains(ex, w) {
			t.Errorf("executor args lack %q: %s", w, ex)
		}
	}
}

func TestStartSharedRunningAndNone(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x := lifecycleExecutor(t, ExecutorNone, rt)
	if err := x.StartShared(); err != nil {
		t.Fatal(err)
	}
	for _, c := range rt.calls {
		if strings.HasPrefix(c, "run ") || strings.HasPrefix(c, "start ") || strings.Contains(c, "-executor") {
			t.Errorf("unexpected call %q", c)
		}
	}
	if err := lifecycleExecutor(t, ExecutorHost, rt).StartShared(); !errors.Is(err, ErrHostMode) {
		t.Errorf("host mode: %v", err)
	}
}

func TestStartSharedMissingImage(t *testing.T) {
	rt := &recRuntime{fail: map[string]bool{"container inspect": true, "image exists": true}}
	err := lifecycleExecutor(t, ExecutorContainer, rt).StartShared()
	if err == nil || !strings.Contains(err.Error(), "ws build") {
		t.Fatalf("%v", err)
	}
}

func TestStopAndRemoveAll(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"ps -a": "claude-ws-acme\nclaude-ws-beta\n", "container inspect": "running"}}
	x := lifecycleExecutor(t, ExecutorContainer, rt)
	x.StopAll()
	var stops []string
	for _, c := range rt.calls {
		if strings.HasPrefix(c, "stop ") {
			stops = append(stops, strings.TrimPrefix(c, "stop -t 5 "))
		}
	}
	n := x.Cfg.Name
	if got := strings.Join(stops, " "); got != "claude-ws-acme claude-ws-beta "+n+"-egress "+n+"-executor" {
		t.Errorf("stop order: %s", got)
	}
	rt.calls = nil
	x.RemoveAll()
	if !hasCall(rt.calls, "rm -f -t 5 "+n+"-executor") {
		t.Errorf("%v", rt.calls)
	}
}

func TestLogTarget(t *testing.T) {
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": "container"})
	one := &Projects{List: []Project{{Name: "acme"}}}
	two := &Projects{List: []Project{{Name: "acme"}, {Name: "beta"}}}
	for _, tc := range []struct {
		ps         *Projects
		what, want string
	}{
		{one, "", c.Name + "-acme"}, {two, "beta", c.Name + "-beta"}, {two, "executor", c.Name + "-executor"},
		{one, "workspace", c.Name + "-acme"}, {one, "egress", c.Name + "-egress"},
	} {
		if got, err := LogTarget(c, tc.ps, tc.what); err != nil || got != tc.want {
			t.Errorf("%q: %q %v", tc.what, got, err)
		}
	}
	if _, err := LogTarget(c, &Projects{}, ""); err == nil {
		t.Error("no projects and no name must fail")
	}
	if _, err := LogTarget(c, two, ""); err == nil {
		t.Error("two projects and no name must fail")
	}
	if _, err := LogTarget(c, one, "nope"); err == nil {
		t.Error("unknown target must fail")
	}
}

// flakyRuntime fails the first n calls whose args start with prefix the way Podman does while its API is not ready.
type flakyRuntime struct {
	*recRuntime
	prefix string
	n      int
}

func (f *flakyRuntime) Output(args ...string) (string, error) {
	if f.n > 0 && strings.HasPrefix(strings.Join(args, " "), f.prefix) {
		f.n--
		f.calls = append(f.calls, strings.Join(args, " "))
		return "", errors.New("podman " + args[0] + ": Error: Post \"http://d/v5.6.0/libpod/containers/create\": EOF")
	}
	return f.recRuntime.Output(args...)
}

func TestStartSharedRetriesWhileAPINotReady(t *testing.T) {
	sleepFn = func(time.Duration) {}
	rt := &flakyRuntime{recRuntime: &recRuntime{
		resp: map[string]string{"network inspect": "10.89.0.0/24 "},
		fail: map[string]bool{"container inspect": true, "network exists": true},
	}, prefix: "run ", n: 2}
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": ExecutorContainer})
	var out bytes.Buffer
	x := &Executor{Cfg: c, RT: rt, Out: &out}
	if err := x.StartShared(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	runs := 0
	for _, call := range rt.calls {
		if strings.HasPrefix(call, "run ") {
			runs++
		}
	}
	if runs != 4 { // executor: 2 failures + 1 success; egress: 1
		t.Errorf("runs = %d\n%s", runs, strings.Join(rt.calls, "\n"))
	}
	if !strings.Contains(out.String(), "Podman is not answering yet") {
		t.Errorf("output: %s", out.String())
	}
}

func TestStartSharedGivesUpWithHint(t *testing.T) {
	sleepFn = func(time.Duration) {}
	rt := &flakyRuntime{recRuntime: &recRuntime{
		resp: map[string]string{"network inspect": "10.89.0.0/24 "},
		fail: map[string]bool{"container inspect": true, "network exists": true},
	}, prefix: "run ", n: 100}
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": ExecutorContainer})
	err := (&Executor{Cfg: c, RT: rt, Out: &bytes.Buffer{}}).StartShared()
	if err == nil || !strings.Contains(err.Error(), "containers/create") || !strings.Contains(err.Error(), "podman machine start") {
		t.Fatalf("%v", err)
	}
	if rt.n != 100-apiRetries {
		t.Errorf("tries = %d, want %d", 100-rt.n, apiRetries)
	}
}

func TestStartSharedNoRetryOnOtherErrors(t *testing.T) {
	sleepFn = func(time.Duration) {}
	rt := &recRuntime{fail: map[string]bool{"container inspect": true, "image exists": true}}
	err := lifecycleExecutor(t, ExecutorContainer, rt).StartShared()
	if err == nil || strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("%v", err)
	}
	n := 0
	for _, call := range rt.calls {
		if strings.HasPrefix(call, "image exists") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("image exists called %d times", n)
	}
}

func TestAPINotReady(t *testing.T) {
	for msg, want := range map[string]bool{
		"podman run: Error: … containers/create: EOF":                           true,
		"podman start: dial unix /run/podman.sock: connect: connection refused": true,
		"podman run: Error: image not known":                                    false,
		"podman run: Could not process rule: No such file or directory":         false,
	} {
		if got := apiNotReady(errors.New(msg)); got != want {
			t.Errorf("apiNotReady(%q) = %v", msg, got)
		}
	}
}
