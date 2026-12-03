package ws

import (
	"bytes"
	"errors"
	"strings"
	"testing"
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
