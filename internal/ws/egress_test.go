package ws

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartSharedFailsWhenTheProxyStops(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect": "exited"}, fail: map[string]bool{"exec claude-ws-egress": true}}
	x, out := newTestExecutor(rt)
	x.Cfg.Executor = ExecutorNone
	err := x.StartShared()
	if err == nil || !strings.Contains(err.Error(), "egress proxy stopped") || !strings.Contains(err.Error(), "ws logs egress") {
		t.Fatalf("%v", err)
	}
	if !hasCall(rt.calls, "TTY logs --tail 5 claude-ws-egress") || !strings.Contains(out.String(), "exited") {
		t.Errorf("the log lines were not shown: %s\n%v", out, rt.calls)
	}
	if err := x.EnsureInfra(); err == nil || !strings.Contains(err.Error(), "egress proxy stopped") {
		t.Errorf("EnsureInfra: %v", err)
	}
	if err := x.EnsureExecutor(); err != nil {
		t.Errorf("removing a project must not need the proxy: %v", err)
	}
}

func TestWaitEgressTimesOut(t *testing.T) {
	x, _ := newTestExecutor(&recRuntime{resp: map[string]string{"container inspect": "running"}, fail: map[string]bool{"exec ": true}})
	var waited time.Duration
	sleepFn = func(d time.Duration) { waited += d }
	defer func() { sleepFn = func(time.Duration) {} }()
	if err := x.waitEgress(); err == nil || !strings.Contains(err.Error(), "did not open its port") || waited != 10*time.Second {
		t.Errorf("%v after %v", err, waited)
	}
}

func TestTinyproxyProfile(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		p = filepath.Join(root, p)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(s), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want bool) {
		t.Helper()
		if got := TinyproxyProfile(root); got != want {
			t.Errorf("%s: %v", when, got)
		}
	}
	check("no AppArmor", false)
	write("sys/module/apparmor/parameters/enabled", "Y\n")
	check("no profile", false)
	write("etc/apparmor.d/tinyproxy", "profile")
	check("profile", true)
	write("etc/apparmor.d/disable/tinyproxy", "")
	check("disabled profile", false)
	if err := os.Remove(filepath.Join(root, "etc/apparmor.d/disable/tinyproxy")); err != nil {
		t.Fatal(err)
	}
	write("sys/module/apparmor/parameters/enabled", "N\n")
	check("AppArmor off", false)
}

func TestDoctorEgress(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte("WS_EXECUTOR=container\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		state = "container inspect --format {{.State.Status}} {{.State.ExitCode}} claude-ws-egress"
		execu = "container inspect --format {{.State.Status}} claude-ws-executor"
		label = `container inspect --format {{index .Config.Labels "claude-ws.egress-proxy"}} claude-ws-egress`
		image = "image exists localhost/claude-ws-egress:latest"
	)
	for name, tc := range map[string]struct {
		rt      fakeRuntime
		profile bool
		want    map[string]Level // missing = no such line
	}{
		"not created":          {fakeRuntime{}, true, nil},
		"running":              {fakeRuntime{state: "running 0\n"}, false, map[string]Level{"egress proxy": OK}},
		"died":                 {fakeRuntime{state: "exited 1\n"}, false, map[string]Level{"egress proxy": Warn}},
		"stopped with ws stop": {fakeRuntime{state: "exited 0\n", execu: "exited\n"}, false, nil},
		"stopped alone":        {fakeRuntime{state: "exited 0\n", execu: "running\n"}, false, map[string]Level{"egress proxy": Warn}},
		"affected image":       {fakeRuntime{state: "exited 1\n", label: "\n", image: ""}, true, map[string]Level{"egress proxy": Warn, "apparmor": Warn}},
		"fixed image":          {fakeRuntime{state: "running 0\n", label: egressProxyPath + "\n", image: ""}, true, map[string]Level{"egress proxy": OK}},
	} {
		tc.rt["info --format json"] = goodInfo
		l := levels(Doctor(Host{GOOS: "linux", LookPath: lookAll, RT: tc.rt, ConfigPath: cfg, TinyproxyProfile: tc.profile}))
		for _, c := range []string{"egress proxy", "apparmor"} {
			got, ok := l[c]
			want, wantOK := tc.want[c]
			if ok != wantOK || got != want {
				t.Errorf("%s: %s = %v %v, want %v %v", name, c, got, ok, want, wantOK)
			}
		}
	}
}

func TestClassifyGit(t *testing.T) {
	const pre = "fatal: unable to access 'https://github.com/o/r.git/': "
	for out, want := range map[string]cloneFailure{
		pre + "Could not resolve proxy: claude-ws-egress":                                      cloneNetwork,
		pre + "CONNECT tunnel failed, response 403":                                            cloneNetwork,
		pre + "Failed to connect to claude-ws-egress port 8888 after 0 ms":                     cloneNetwork,
		pre + "The requested URL returned error: 403":                                          cloneAccess,
		"remote: Repository not found.\nfatal: repository 'https://github.com/o/r/' not found": cloneAccess,
		"fatal: could not read Username for 'https://github.com': terminal prompts disabled":   cloneAccess,
		"sh: line 1: git: command not found":                                                   cloneOther,
	} {
		if got := classifyGit(out); got != want {
			t.Errorf("%q = %v, want %v", out, got, want)
		}
	}
}

// gitRuntime fails every clone and answers «git ls-remote» with git's own output.
type gitRuntime struct {
	*recRuntime
	git string
}

func (g gitRuntime) Output(args ...string) (string, error) {
	if strings.Contains(strings.Join(args, " "), "ls-remote") {
		return g.git, errors.New("podman exec: failed without output")
	}
	return g.recRuntime.Output(args...)
}

func TestCloneReposBlamesTheTokenOnlyForAccessErrors(t *testing.T) {
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": "container"})
	clone := func(state, git string) (string, []string) {
		rec := &recRuntime{resp: map[string]string{"container inspect": state}, fail: map[string]bool{"exec --workdir": true}}
		x := &Executor{Cfg: c, RT: gitRuntime{rec, git}, Out: &bytes.Buffer{}, Project: &Project{Name: "acme"}}
		return x.CloneRepos([]string{"acme-org/api"}).Error(), rec.calls
	}
	if msg, _ := clone("running", "fatal: unable to access 'x': Could not resolve proxy: claude-ws-egress"); strings.Contains(msg, "ws secret github") || !strings.Contains(msg, "ws logs egress") {
		t.Errorf("proxy error: %s", msg)
	}
	if msg, _ := clone("running", "remote: Repository not found."); !strings.Contains(msg, "ws secret github acme") {
		t.Errorf("access error: %s", msg)
	}
	msg, calls := clone("exited", "")
	if strings.Contains(msg, "ws secret github") || !strings.Contains(msg, "egress proxy is not running (exited)") {
		t.Errorf("proxy down: %s", msg)
	}
	for _, call := range calls {
		if strings.Contains(call, "git clone") {
			t.Errorf("cloned without a proxy: %s", call)
		}
	}
}
