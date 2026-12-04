package ws

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testCfg(t *testing.T) *Config {
	t.Helper()
	c, err := configFrom(filepath.Join(t.TempDir(), "config"), map[string]string{"WS_EXECUTOR": "container", "WS_SKILLS_DIR": "/skills"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProjectsRegistry(t *testing.T) {
	cfg := testCfg(t)
	ps, err := LoadProjects(cfg)
	if err != nil || len(ps.List) != 0 {
		t.Fatalf("%v %+v", err, ps)
	}
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	// uids taken in the executor are skipped, and so are the service user and the legacy workspace
	a, err := ps.New(cfg, "acme", "acme-org/api", map[int]bool{1001: true}, now)
	if err != nil || a.UID != 1002 || a.Identity != "claude-acme" || a.Container(cfg) != "claude-ws-acme" || a.HomeVolume != "claude-ws-acme-home" {
		t.Fatalf("%v %+v", err, a)
	}
	b, _ := ps.New(cfg, "billing", "", nil, now)
	if b.UID != 1001 {
		t.Errorf("billing uid = %d", b.UID)
	}
	if _, err := ps.New(cfg, "acme", "", nil, now); err == nil {
		t.Error("duplicate project accepted")
	}
	for _, bad := range []string{"Acme", "a", "acme_x", "-acme", strings.Repeat("a", 30)} {
		if _, err := ps.New(cfg, bad, "", nil, now); err == nil {
			t.Errorf("bad name %q accepted", bad)
		}
	}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	ps2, err := LoadProjects(cfg)
	if err != nil || len(ps2.List) != 2 || ps2.Get("acme").UID != 1002 {
		t.Fatalf("reload: %v %+v", err, ps2)
	}
	if p, err := ps2.ProjectByArg(""); err == nil || p != nil {
		t.Error("with two projects a name is required")
	}
	ps2.Remove("billing")
	if p, err := ps2.ProjectByArg(""); err != nil || p.Name != "acme" {
		t.Errorf("single project: %v %+v", err, p)
	}
	// the service user's uid is never handed out
	ps3 := &Projects{}
	taken := map[int]bool{}
	for u := 1001; u < 1100; u++ {
		taken[u] = true
	}
	if p, _ := ps3.New(cfg, "late", "", taken, now); p.UID != 1101 {
		t.Errorf("uid after the taken range = %d (1100 is the service user)", p.UID)
	}
}

func TestWorkspaceArgsKeepTheConfinement(t *testing.T) {
	cfg := testCfg(t)
	cfg.GitName = "Dev"
	p := &Project{Name: "acme", Identity: "claude-acme", UID: 1002, HomeVolume: "claude-ws-acme-home", WorkVolume: "claude-ws-acme-work",
		Repos: []string{"acme-org/acme-backend", "acme-org/acme-front"}}
	a := strings.Join(WorkspaceArgs(cfg, p, []string{"db"}, "claude-ws-github"), " ")
	for _, want := range []string{
		"--name claude-ws-acme", "--user 1002:1002", "--group-add 1000", "--uidmap 0:1:65536",
		"--cap-drop ALL", "--security-opt no-new-privileges", "--read-only", "--network claude-ws-int",
		"HTTPS_PROXY=http://claude-ws-egress:8888", "-v claude-ws-acme-home:/home/claude", "-v claude-ws-acme-work:/workspace",
		"-v claude-ws-agent-sock:/run/secure-executor:ro", "-v claude-ws-secex-bin:/opt/secex-bin:ro",
		"--secret claude-ws-github,type=env,target=GH_TOKEN", "-v /skills/db:/home/claude/.claude/skills/db:ro",
		"--passwd-entry claude-acme:*:1002:1002:", "GIT_AUTHOR_NAME=Dev", "--pids-limit 4096", "--memory 8g",
		"-e WS_PROJECT=acme", "-e WS_REPOS=acme-org/acme-backend acme-org/acme-front",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("missing %q in\n%s", want, a)
		}
	}
	for _, never := range []string{"--privileged", "--cap-add", "podman.sock", "/var/run/docker.sock", "--network host", "--user 0"} {
		if strings.Contains(a, never) {
			t.Errorf("must never contain %q", never)
		}
	}
	if !strings.HasSuffix(a, " "+cfg.Image) {
		t.Errorf("image must be last: %s", a)
	}
}

func TestStatusWithProjects(t *testing.T) {
	cfg := testCfg(t)
	ps, _ := LoadProjects(cfg)
	ps.New(cfg, "acme", "acme-org/api", nil, time.Now())
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	list := `{"format":"secure-executor/connection-list","schema_version":1,
	 "identities":[{"name":"claude-acme","uid":1001,"role":"agent"},{"name":"root","uid":0,"role":"approver"}],
	 "connections":[{"alias":"acme-qa","engine":"postgresql","project":"acme","environment":"qa","enabled":true,"can_write":true,"problems":[],
	  "grants":[{"identity":"claude-acme","operations":["db.column.list","db.schema.list","db.table.list","db.test","pg.change.prepare","pg.query"]},
	            {"identity":"root","operations":["operations.approve"]}]}]}`
	rt := fakeRuntime{
		"container inspect --format {{.State.Status}} claude-ws-executor":              "running\n",
		"container inspect --format {{.State.Status}} claude-ws-egress":                "running\n",
		"container inspect --format {{.State.Status}} claude-ws-acme":                  "running\n",
		"exec claude-ws-executor secex-ctl connection list --json":                     list,
		"exec claude-ws-executor secure-exec-admin db-operations list --state pending": `{"count":0}`,
		"secret inspect claude-ws-acme-github":                                         "[]",
		"exec claude-ws-acme gh api --include /rate_limit":                             "HTTP/2.0 200 OK\nGithub-Authentication-Token-Expiration: 2099-01-01 00:00:00 UTC\n",
	}
	st := GatherStatus(cfg, rt)
	var b strings.Builder
	st.Render(&b)
	out := b.String()
	for _, want := range []string{"claude-acme  claude-ws-acme  running", "claude-acme=write  ok", "pending approvals: none", "expires on 2099-01-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "root=") || strings.Contains(out, "workspace  claude-ws ") {
		t.Errorf("approvers and the old single workspace must not be listed:\n%s", out)
	}
}

func TestProjectTokenSecret(t *testing.T) {
	cfg := testCfg(t)
	p := &Project{Name: "acme", Identity: "claude-acme", UID: 1001}
	x := &Executor{Cfg: cfg, RT: fakeRuntime{"secret exists claude-ws-acme-github": "", "secret exists claude-ws-github": ""}}
	if n := x.TokenSecret(p); n != "claude-ws-acme-github" {
		t.Errorf("the project's own token: %s", n)
	}
	x.RT = fakeRuntime{"secret exists claude-ws-github": ""}
	if n := x.TokenSecret(p); n != "" {
		t.Errorf("the shared token of earlier versions is never used: %s", n)
	}
	if a := strings.Join(WorkspaceArgs(cfg, p, nil, "claude-ws-acme-github"), " "); !strings.Contains(a, "--secret claude-ws-acme-github,type=env,target=GH_TOKEN") {
		t.Errorf("the project's secret must be mounted: %s", a)
	}
}

func TestStatusTokenPerProject(t *testing.T) {
	cfg := testCfg(t)
	ps, _ := LoadProjects(cfg)
	ps.New(cfg, "acme", "", nil, time.Now())
	ps.New(cfg, "billing", "", nil, time.Now())
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	rt := fakeRuntime{
		"container inspect --format {{.State.Status}} claude-ws-acme": "running\n",
		"secret inspect claude-ws-acme-github":                        "[]",
		"secret inspect claude-ws-github":                             "[]",
		"exec claude-ws-acme gh api --include /rate_limit":            "HTTP/2.0 200 OK\nGithub-Authentication-Token-Expiration: 2099-01-01 00:00:00 UTC\n",
	}
	var b strings.Builder
	GatherStatus(cfg, rt).Render(&b)
	out := b.String()
	for _, want := range []string{
		"GitHub token (acme): own; expires on 2099-01-01",
		"GitHub token (billing): none («ws secret github billing»",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestStopWorkspace(t *testing.T) {
	cfg := testCfg(t)
	p := &Project{Name: "acme", UID: 1001}
	rt := &recRuntime{resp: map[string]string{"container inspect --format {{.State.Status}} claude-ws-acme": "running\n"}}
	var out strings.Builder
	x := &Executor{Cfg: cfg, RT: rt, Out: &out}
	if err := x.StopWorkspace(p); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rt.calls, "\n")
	if !strings.Contains(all, "stop -t 5 claude-ws-acme") || strings.Contains(all, "claude-ws-executor") || strings.Contains(all, "claude-ws-egress") {
		t.Errorf("only the project's workspace may be stopped:\n%s", all)
	}
	rt2 := &recRuntime{resp: map[string]string{"container inspect --format {{.State.Status}} claude-ws-acme": "exited\n"}}
	x.RT = rt2
	if err := x.StopWorkspace(p); err != nil || strings.Contains(strings.Join(rt2.calls, "\n"), "stop -t") {
		t.Errorf("an already stopped workspace is left alone: %v %v", err, rt2.calls)
	}
}

func TestPruneImagesOnlyTouchesWsImages(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"image prune": "aaa111\nbbb222\n"}}
	x, out := newTestExecutor(rt)
	x.PruneImages()
	if got := strings.Join(rt.calls, "\n"); got != "image prune -f --filter label=claude-ws.image=claude-ws" {
		t.Errorf("prune must be filtered by the ws label, got:\n%s", got)
	}
	if !strings.Contains(out.String(), "old images removed: 2") {
		t.Errorf("output: %q", out.String())
	}
	// Nothing pruned, or podman failing: silent, never an error for the caller.
	for _, rt := range []*recRuntime{{}, {fail: map[string]bool{"image prune": true}}} {
		x, out := newTestExecutor(rt)
		x.PruneImages()
		if out.Len() != 0 {
			t.Errorf("unexpected output: %q", out.String())
		}
	}
}

// Callers keep the pointer New returns across Save: it must still be the new project even when its name sorts
// before the existing ones.
func TestSaveKeepsPointers(t *testing.T) {
	cfg := testCfg(t)
	ps, _ := LoadProjects(cfg)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if _, err := ps.New(cfg, "secure-agent-workspace", "", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	p, err := ps.New(cfg, "probe-two", "", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	if p.Name != "probe-two" || p.Identity != "claude-probe-two" {
		t.Fatalf("after Save the new project's pointer is %s (%s)", p.Name, p.Identity)
	}
	p.Services = []Service{{Name: "db"}}
	if err := ps.Save(); err != nil {
		t.Fatal(err)
	}
	ps2, _ := LoadProjects(cfg)
	if ps2.List[0].Name != "probe-two" || len(ps2.List[0].Services) != 1 || len(ps2.Get("secure-agent-workspace").Services) != 0 {
		t.Fatalf("saved registry: %+v", ps2.List)
	}
}

// «podman exec --user» drops the workspace's --group-add groups on Podman 4.9 (Ubuntu 24.04), and with them the
// agent's access to the executor's socket: commands run in a workspace take the container's own user (Project.User).
func TestNoExecUserIntoWorkspaces(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	more, _ := filepath.Glob("../../cmd/ws/*.go")
	bad := regexp.MustCompile(`"exec",( "-it",)? "--user"`)
	for _, f := range append(files, more...) {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := bad.FindIndex(b); loc != nil {
			t.Errorf("%s:%d: podman exec with --user", f, 1+strings.Count(string(b[:loc[0]]), "\n"))
		}
	}
}
