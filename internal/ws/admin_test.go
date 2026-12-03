package ws

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func adminExecutor(t *testing.T, mode string, rt *recRuntime) *Executor {
	x := lifecycleExecutor(t, mode, rt)
	x.Now = func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) }
	return x
}

func TestAdminNeedsRunningExecutor(t *testing.T) {
	if err := adminExecutor(t, ExecutorNone, &recRuntime{}).Admin("x"); !errors.Is(err, ErrNoExecutor) {
		t.Errorf("none: %v", err)
	}
	if err := adminExecutor(t, ExecutorHost, &recRuntime{}).Admin("x"); !errors.Is(err, ErrHostMode) {
		t.Errorf("host: %v", err)
	}
	rt := &recRuntime{resp: map[string]string{"container inspect": "exited"}}
	if err := adminExecutor(t, ExecutorContainer, rt).Admin("x"); err == nil || !strings.Contains(err.Error(), "ws start") {
		t.Errorf("stopped: %v", err)
	}
	rt = &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x := adminExecutor(t, ExecutorContainer, rt)
	if err := x.Admin("db-operations", "approve", "op-1"); err != nil {
		t.Fatal(err)
	}
	if want := "TTY exec -it " + x.Cfg.ExecutorContainer() + " secure-exec-admin db-operations approve op-1"; !hasCall(rt.calls, want) {
		t.Errorf("missing %q in %v", want, rt.calls)
	}
}

func TestChangeGrantUsesProjectIdentity(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x := adminExecutor(t, ExecutorContainer, rt)
	x.Project = &Project{Name: "acme", Identity: "claude-acme"}
	if err := x.ChangeGrant("grant", "acme-qa", []string{"test", "query"}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rt.calls, "\n")
	for _, w := range []string{"change propose grant --alias acme-qa --identity claude-acme --ops test,query --out /srv/secex/proposals/ws-grant-acme-qa-",
		"TTY exec -it " + x.Cfg.ExecutorContainer() + " secex-ctl change apply --proposal", "restart -t 5 " + x.Cfg.ExecutorContainer()} {
		if !strings.Contains(joined, w) {
			t.Errorf("missing %q in\n%s", w, joined)
		}
	}
	if err := x.ChangeGrant("delete", "a", nil); err == nil {
		t.Error("unknown kind accepted")
	}
}

func TestAddConnectionManual(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x := adminExecutor(t, ExecutorContainer, rt)
	if err := x.AddConnectionManual([]string{"--engine", "postgresql"}); err == nil {
		t.Error("no alias accepted")
	}
	if err := x.AddConnectionManual([]string{"--alias", "db-qa", "--engine", "postgresql"}); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range rt.calls {
		switch {
		case strings.Contains(c, "connection propose --alias db-qa --engine postgresql --out"):
			order = append(order, "propose")
		case strings.Contains(c, "connection apply --proposal"):
			order = append(order, "apply")
		case strings.Contains(c, "change propose enable --alias db-qa"):
			order = append(order, "enable")
		case strings.HasPrefix(c, "restart -t 5"):
			order = append(order, "restart")
		}
	}
	if got := strings.Join(order, ","); got != "propose,apply,enable,restart" {
		t.Errorf("order %s\n%s", got, strings.Join(rt.calls, "\n"))
	}
}

func TestCheckWorkspace(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x := adminExecutor(t, ExecutorContainer, rt)
	x.Project = &Project{Name: "acme", UID: 1001}
	if err := x.CheckWorkspace(); err != nil {
		t.Fatal(err)
	}
	if last := rt.calls[len(rt.calls)-1]; !strings.HasPrefix(last, "TTY exec --user 1001:1001 --workdir /workspace "+x.Cfg.Name+"-acme sh -c") {
		t.Errorf("%s", last)
	}
	rt = &recRuntime{resp: map[string]string{"container inspect": "exited"}}
	if err := adminExecutor(t, ExecutorContainer, rt).CheckWorkspace(); err == nil {
		t.Error("stopped workspace accepted")
	}
}

// Without a project there is no workspace to act on: the single workspace of earlier versions was retired.
func TestPerProjectMethodsNeedAProject(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "running"}}
	x, _ := newTestExecutor(rt)
	x.Project = nil
	for name, err := range map[string]error{
		"check":  x.CheckWorkspace(),
		"grant":  x.ChangeGrant("grant", "acme-qa", []string{"query"}),
		"apply":  x.Apply(nil),
		"clones": x.CloneRepos([]string{"acme-org/api"}),
	} {
		if !errors.Is(err, ErrNoProject) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
