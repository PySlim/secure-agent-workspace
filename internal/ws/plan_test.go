package ws

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustConns(t *testing.T, yaml string) []Conn {
	t.Helper()
	_, conns, err := ParseManifest([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return conns
}

const planManifest = `version: 1
project: acme
connections:
  acme-qa:
    env: qa
    url: postgres://ro@acme.abc.us-east-1.rds.amazonaws.com/acme
    write_user: rw
    agent: write-auto
  acme-dev:
    env: dev
    url: postgres://ro@db.example.internal/acme_dev
    agent: read
  acme-stg:
    env: staging
    url: postgres://ro@db.example.internal/acme_stg
    write_user: rw
    agent: write
  acme-new:
    env: qa
    url: postgres://ro@db.example.internal/acme_new
    agent: read
`

func execConn(alias, project, env, host, db, rw string, ca bool, ops ...string) ExecConn {
	e := ExecConn{Alias: alias, Engine: "postgresql", Project: project, Environment: env, Host: host, Port: 5432, Database: db,
		ReadUser: "ro", WriteUser: rw, TLSMode: "verify-full", TLSCA: ca, Enabled: true}
	e.Grants = append(e.Grants, struct {
		Identity   string   `json:"identity"`
		Operations []string `json:"operations"`
	}{"claude", ops})
	return e
}

var readOps = []string{"db.column.list", "db.schema.list", "db.table.list", "db.test", "pg.query"}

func TestPlan(t *testing.T) {
	existing := []ExecConn{
		execConn("acme-qa", "acme", "qa", "ACME.abc.us-east-1.rds.amazonaws.com", "acme", "rw", true, append(readOps, "pg.change.prepare")...),
		execConn("acme-dev", "acme", "dev", "db.example.internal", "acme_dev", "", false, readOps...),
		execConn("acme-stg", "other", "staging", "db.example.internal", "acme_stg", "rw", false, readOps...),
		execConn("legacy-qa", "legacy", "qa", "db.example.internal", "legacy", "", false, readOps...),
		execConn("other-qa", "other", "qa", "db.example.internal", "other", "", false), // another project, no access
	}
	acts := Plan("acme", mustConns(t, planManifest), existing, "claude")
	got := map[string]Action{}
	for _, a := range acts {
		got[a.Alias] = a
	}
	if a := got["acme-new"]; a.Kind != ActAdd || a.Escalation != "" {
		t.Errorf("acme-new: %+v", a)
	}
	if a := got["acme-qa"]; a.Kind != ActGrants || !reflect.DeepEqual(a.Grant, []string{"auto"}) || len(a.Revoke) != 0 || a.Escalation == "" {
		t.Errorf("acme-qa (host case differs only): %+v", a)
	}
	if a := got["acme-dev"]; a.Kind != ActOK {
		t.Errorf("acme-dev: %+v", a)
	}
	if a := got["acme-stg"]; a.Kind != ActConflict || !strings.Contains(a.Why, "project") {
		t.Errorf("acme-stg: %+v", a)
	}
	if a := got["legacy-qa"]; a.Kind != ActForeign {
		t.Errorf("legacy-qa (the agent still has access): %+v", a)
	}
	if a, ok := got["other-qa"]; ok {
		t.Errorf("other-qa belongs to another project and the agent has no access: listed as %+v", a)
	}
	var b bytes.Buffer
	if n := RenderPlan(&b, acts); n != 2 {
		t.Errorf("changes = %d\n%s", n, b.String())
	}
}

func TestPlanRevokesWhatTheManifestNoLongerGrants(t *testing.T) {
	conns := mustConns(t, "version: 1\nproject: acme\nconnections:\n  acme-qa:\n    env: qa\n    url: postgres://ro@h.example/acme\n    agent: read\n")
	existing := []ExecConn{execConn("acme-qa", "acme", "qa", "h.example", "acme", "", false, append(readOps, "pg.change.prepare", "pg.change.auto")...)}
	existing[0].WriteUser = ""
	a := Plan("acme", conns, existing, "claude")[0]
	if a.Kind != ActGrants || len(a.Grant) != 0 || !reflect.DeepEqual(a.Revoke, []string{"change", "auto"}) || a.Escalation != "" {
		t.Errorf("%+v", a)
	}
}

func TestPlanCAConflict(t *testing.T) {
	conns := mustConns(t, "version: 1\nproject: acme\nconnections:\n  acme-qa:\n    env: qa\n    url: postgres://ro@x.abc.us-east-1.rds.amazonaws.com/acme\n    agent: read\n")
	a := Plan("acme", conns, []ExecConn{execConn("acme-qa", "acme", "qa", "x.abc.us-east-1.rds.amazonaws.com", "acme", "", false, readOps...)}, "claude")[0]
	if a.Kind != ActConflict || !strings.Contains(a.Why, "ca") {
		t.Errorf("a CA mismatch must be a conflict: %+v", a)
	}
}

// recRuntime records calls; responses are matched by prefix of the joined args.
type recRuntime struct {
	calls []string
	resp  map[string]string // prefix → output
	fail  map[string]bool   // prefix → error
}

func (r *recRuntime) match(args []string) (string, bool, bool) {
	j := strings.Join(args, " ")
	for p := range r.fail {
		if strings.HasPrefix(j, p) {
			return "", true, true
		}
	}
	for p, o := range r.resp {
		if strings.HasPrefix(j, p) {
			return o, true, false
		}
	}
	return "", false, false
}

func (r *recRuntime) Output(args ...string) (string, error) {
	r.calls = append(r.calls, strings.Join(args, " "))
	out, _, fail := r.match(args)
	if fail {
		return "", errors.New("failed")
	}
	return out, nil
}

func (r *recRuntime) Interactive(args ...string) error {
	r.calls = append(r.calls, "TTY "+strings.Join(args, " "))
	if _, _, fail := r.match(args); fail {
		return errors.New("cancelled")
	}
	return nil
}

func newTestExecutor(rt *recRuntime) (*Executor, *bytes.Buffer) {
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": "container"})
	var out bytes.Buffer
	sleepFn = func(time.Duration) {}
	return &Executor{Cfg: c, RT: rt, Out: &out, Now: func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) },
		Project: &Project{Name: "acme", Identity: "claude-acme", UID: 1001}}, &out
}

func TestApplyAddsTestsAndDisablesBrokenConnections(t *testing.T) {
	conns := mustConns(t, planManifest)
	var good, bad Conn
	for _, c := range conns {
		switch c.Alias {
		case "acme-qa":
			good = c
		case "acme-new":
			bad = c
		}
	}
	rt := &recRuntime{resp: map[string]string{
		"exec --user 1001:1001 claude-ws-acme secure-exec db test --connection acme-qa": "ok=true servidor=PostgreSQL 17 tls=verify-full",
	}, fail: map[string]bool{
		"exec --user 1001:1001 claude-ws-acme secure-exec db test --connection acme-new": true,
	}}
	x, out := newTestExecutor(rt)
	err := x.Apply([]Action{{Kind: ActAdd, Alias: good.Alias, Conn: good}, {Kind: ActAdd, Alias: bad.Alias, Conn: bad}})
	if err == nil || !strings.Contains(err.Error(), "acme-new") {
		t.Fatalf("a failing test must be reported: %v", err)
	}
	all := strings.Join(rt.calls, "\n")
	for _, want := range []string{
		"secex-ctl connection propose --alias acme-qa --engine postgresql --project acme --env qa --host acme.abc.us-east-1.rds.amazonaws.com --port 5432 --database acme --read-user ro --write-user rw --tls-mode verify-full --with-ca --enable --grant-agent test,schemas,tables,columns,query,change,auto --grant-identity claude-acme --out /srv/secex/proposals/ws-conn-acme-qa-",
		"TTY exec -it claude-ws-executor secex-ctl connection apply --proposal /srv/secex/proposals/ws-conn-acme-qa-",
		"--ca-file /opt/secex/ca/rds/us-east-1.pem",
		"secex-ctl connection propose --alias acme-new",
		"restart -t 5 claude-ws-executor",
		"secex-ctl change propose disable --alias acme-new",
		"TTY exec -it claude-ws-executor secex-ctl change apply",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing call %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "propose disable --alias acme-qa") {
		t.Error("a working connection was disabled")
	}
	if strings.Count(all, "restart -t 5") != 2 {
		t.Errorf("expected one restart after applying and one after disabling:\n%s", all)
	}
	if !strings.Contains(out.String(), "✓ acme-qa") || !strings.Contains(out.String(), "✗ acme-new") {
		t.Errorf("output:\n%s", out.String())
	}
	// no password ever goes through the launcher
	for _, c := range rt.calls {
		if strings.Contains(c, "password") {
			t.Errorf("password in a launcher call: %s", c)
		}
	}
}

func TestApplyCancelledConfirmationStopsThatConnection(t *testing.T) {
	c := mustConns(t, planManifest)[0]
	rt := &recRuntime{fail: map[string]bool{"exec -it claude-ws-executor secex-ctl connection apply": true}}
	x, _ := newTestExecutor(rt)
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: c.Alias, Conn: c}}); err == nil {
		t.Fatal("a cancelled apply must be reported")
	}
	if strings.Contains(strings.Join(rt.calls, "\n"), "restart") {
		t.Error("nothing was applied: no restart")
	}
}

func TestApplyGrantsAndRevokes(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{}}
	x, _ := newTestExecutor(rt)
	if err := x.Apply([]Action{{Kind: ActGrants, Alias: "acme-qa", Grant: []string{"auto"}, Revoke: []string{"migrate"}}}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rt.calls, "\n")
	for _, want := range []string{"change propose grant --alias acme-qa --identity claude-acme --ops auto", "change propose revoke --alias acme-qa --identity claude-acme --ops migrate", "restart -t 5"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q:\n%s", want, all)
		}
	}
}

func TestFetchManifestPinsTheCommit(t *testing.T) {
	sha := strings.Repeat("a", 40)
	gh := &recRuntime{resp: map[string]string{
		"api repos/acme/api --jq .default_branch":                                                           "main\n",
		"api repos/acme/api/commits/main --jq .sha":                                                         sha + "\n",
		"api -H Accept: application/vnd.github.raw+json repos/acme/api/contents/.claude-ws.yaml?ref=" + sha: "version: 1\n",
		"api repos/acme/api/branches/main --jq .protected":                                                  "false\n",
	}}
	f, err := FetchManifest(gh, "acme/api")
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Data) != "version: 1\n" || f.Protected || !strings.Contains(f.Origin, "aaaaaaa") || len(f.Warnings()) != 1 {
		t.Errorf("%+v %v", f, f.Warnings())
	}
	if _, err := FetchManifest(gh, "not a repo"); err == nil {
		t.Error("invalid repo accepted")
	}
}

func TestParseExecConnsRejectsOldExecutor(t *testing.T) {
	old := `{"format":"secure-executor/connection-list","schema_version":1,"connections":[{"alias":"a-qa","engine":"postgresql"}]}`
	if _, err := ParseExecConns(old); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("an executor without read_user must be rejected: %v", err)
	}
}

func TestRestartRejoinsSidecars(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{
		"container inspect --format {{.Id}} claude-ws-executor": "abc123\n",
		"ps -q --no-trunc": "abc123\ndef456\n999\n",
		"container inspect --format {{.Name}} {{.HostConfig.NetworkMode}} abc123 def456 999": "claude-ws-executor pasta\ndev-pg container:abc123\nother container:zzz\n",
	}}
	x, out := newTestExecutor(rt)
	if err := x.Restart(); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rt.calls, "\n")
	ex := strings.Index(all, "restart -t 5 claude-ws-executor")
	pg := strings.Index(all, "restart -t 5 dev-pg")
	if ex < 0 || pg < ex || strings.Contains(all, "restart -t 5 other") {
		t.Errorf("the sidecar must restart after the executor, and only it:\n%s", all)
	}
	if !strings.Contains(out.String(), "dev-pg restarted") {
		t.Errorf("output:\n%s", out.String())
	}
}
