package ws

import (
	"strings"
	"testing"
)

const svcManifest = `version: 1
project: acme
services:
  db:
    image: postgres:16
    env: {POSTGRES_PASSWORD: test, POSTGRES_DB: acme}
  cache:
    image: bitnami/redis:7
    memory: 256m
  mock:
    image: ghcr.io/acme-org/mock-api:1.2@sha256:` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `
    command: [serve, --port, "8080"]
`

func TestManifestServices(t *testing.T) {
	m, _, err := ParseManifest([]byte(svcManifest))
	if err != nil {
		t.Fatal(err)
	}
	ss := m.ServiceList()
	if len(ss) != 3 || ss[0].Name != "cache" || ss[1].Name != "db" || ss[2].Name != "mock" {
		t.Fatalf("services (sorted by name): %+v", ss)
	}
	if ss[0].Image != "docker.io/bitnami/redis:7" || ss[0].Memory != "256m" {
		t.Errorf("cache: %+v", ss[0])
	}
	if ss[1].Image != "docker.io/library/postgres:16" || ss[1].Memory != "1g" || ss[1].Env["POSTGRES_DB"] != "acme" {
		t.Errorf("db: %+v", ss[1])
	}
	if !strings.HasPrefix(ss[2].Image, "ghcr.io/acme-org/mock-api:1.2@sha256:") || strings.Join(ss[2].Command, " ") != "serve --port 8080" {
		t.Errorf("mock: %+v", ss[2])
	}
	if !strings.Contains(ss[1].String(), "env POSTGRES_DB, POSTGRES_PASSWORD") || strings.Contains(ss[1].String(), "test") {
		t.Errorf("a plan shows env names, not values: %s", ss[1])
	}

	for _, img := range []string{"localhost/app:dev", "localhost:5000/app", "registry.example.com/team/app:1"} {
		if NormalizeImage(img) != img {
			t.Errorf("%s must stay as is, got %s", img, NormalizeImage(img))
		}
	}

	base := "version: 1\nproject: acme\nservices:\n"
	for name, body := range map[string]string{
		"bad name":        "  DB: {image: postgres:16}\n",
		"no image":        "  db: {env: {A: b}}\n",
		"bad image":       "  db: {image: \"postgres 16\"}\n",
		"image flag":      "  db: {image: --privileged}\n",
		"bad env key":     "  db: {image: postgres:16, env: {\"A-B\": x}}\n",
		"multiline env":   "  db: {image: postgres:16, env: {A: \"x\\ny\"}}\n",
		"bad memory":      "  db: {image: postgres:16, memory: lots}\n",
		"unknown key":     "  db: {image: postgres:16, privileged: true}\n",
		"volumes refused": "  db: {image: postgres:16, volumes: [/:/host]}\n",
	} {
		if _, _, err := ParseManifest([]byte(base + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many strings.Builder
	many.WriteString(base)
	for i := 0; i <= MaxServices; i++ {
		many.WriteString("  s" + string(rune('a'+i)) + ": {image: redis:7}\n")
	}
	if _, _, err := ParseManifest([]byte(many.String())); err == nil {
		t.Error("more than MaxServices accepted")
	}
}

func svcProject(t *testing.T) (*Config, *Project) {
	m, _, err := ParseManifest([]byte(svcManifest))
	if err != nil {
		t.Fatal(err)
	}
	return testCfg(t), &Project{Name: "acme", Identity: "claude-acme", UID: 1002, HomeVolume: "h", WorkVolume: "w", Services: m.ServiceList()}
}

func TestServiceArgsKeepTheConfinement(t *testing.T) {
	cfg, p := svcProject(t)
	a := ServiceArgs(cfg, p, p.Services[1])
	j := strings.Join(a, " ")
	for _, want := range []string{
		"--name claude-ws-acme_db", "--hostname db", "--uidmap 0:1:65536", "--cap-drop ALL",
		"--cap-add CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID", "--security-opt no-new-privileges", "--pids-limit 1024",
		"--memory 1g", "--network claude-ws-acme_svc", "--network-alias db", "--label claude-ws.project=acme",
		"--label claude-ws.service=db", "-e POSTGRES_DB=acme -e POSTGRES_PASSWORD=test",
	} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q:\n%s", want, j)
		}
	}
	for _, bad := range []string{"-v ", "--volume", "--privileged", "claude-ws-int", "agent-sock", "secex", "--secret", "pasta", "--device"} {
		if strings.Contains(j, bad) {
			t.Errorf("a service must not get %q:\n%s", bad, j)
		}
	}
	if a[len(a)-1] != "docker.io/library/postgres:16" {
		t.Errorf("the image goes last (no command): %v", a)
	}
	mock := ServiceArgs(cfg, p, p.Services[2])
	if strings.Join(mock[len(mock)-4:], " ") != p.Services[2].Image+" serve --port 8080" {
		t.Errorf("the command follows the image: %v", mock)
	}
}

func TestWorkspaceArgsWithServices(t *testing.T) {
	cfg, p := svcProject(t)
	j := strings.Join(WorkspaceArgs(cfg, p, nil, ""), " ")
	for _, want := range []string{"--network claude-ws-int", "--network claude-ws-acme_svc",
		"NO_PROXY=localhost,127.0.0.1,cache,db,mock", "no_proxy=localhost,127.0.0.1,cache,db,mock",
		"WS_SERVICES=cache=docker.io/bitnami/redis:7 db=docker.io/library/postgres:16 mock=ghcr.io/"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q:\n%s", want, j)
		}
	}
	p.Services = nil
	j = strings.Join(WorkspaceArgs(cfg, p, nil, ""), " ")
	if strings.Contains(j, "_svc") || strings.Contains(j, "WS_SERVICES") || !strings.Contains(j, "NO_PROXY=localhost,127.0.0.1 ") {
		t.Errorf("without services the workspace is as before:\n%s", j)
	}
}

func TestDiffServices(t *testing.T) {
	_, p := svcProject(t)
	have := p.Services
	if len(DiffServices(have, have)) != 0 || NamesChanged(have, have) {
		t.Error("same services: no changes")
	}
	want := []Service{have[0], have[1]}
	want[1].Image = "docker.io/library/postgres:17"
	want = append(want, Service{Name: "queue", Image: "docker.io/library/rabbitmq:3", Memory: "1g"})
	cs := DiffServices(have, want)
	var kinds []string
	for _, c := range cs {
		kinds = append(kinds, c.Kind+":"+c.Service.Name)
	}
	if strings.Join(kinds, " ") != "change:db add:queue remove:mock" {
		t.Errorf("diff: %v", kinds)
	}
	if !NamesChanged(have, want) || NamesChanged(have, []Service{have[2], have[0], have[1]}) {
		t.Error("NamesChanged looks at the set of names only")
	}
	var b strings.Builder
	RenderServiceChanges(&b, cs)
	for _, w := range []string{"+ queue (docker.io/library/rabbitmq:3)", "~ db (docker.io/library/postgres:17", "data starts empty", "- mock"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("render lacks %q:\n%s", w, b.String())
		}
	}
}

func TestEnsureServices(t *testing.T) {
	cfg, p := svcProject(t)
	p.Services = p.Services[:2] // cache, db
	db := p.Services[1]
	rt := &recRuntime{
		resp: map[string]string{
			"container inspect --format {{.State.Status}} claude-ws-acme_cache":                                   "running\n",
			"container inspect --format {{index .Config.Labels \"claude-ws.service-spec\"}} claude-ws-acme_cache": p.Services[0].Spec() + "\n",
			"container inspect --format {{.State.Status}} claude-ws-acme_db":                                      "exited\n",
			"container inspect --format {{index .Config.Labels \"claude-ws.service-spec\"}} claude-ws-acme_db":    "oldspec\n",
		},
		fail: map[string]bool{"network exists": true},
	}
	x, out := newTestExecutor(rt)
	x.Cfg = cfg
	if err := x.EnsureServices(p); err != nil {
		t.Fatal(err)
	}
	calls := rt.calls
	if !hasCall(calls, "network create --internal claude-ws-acme_svc") {
		t.Errorf("the service network is created internal:\n%s", strings.Join(calls, "\n"))
	}
	if !hasCall(calls, "rm -f -v -t 2 claude-ws-acme_db") || !hasCall(calls, strings.Join(ServiceArgs(cfg, p, db), " ")) {
		t.Errorf("a service whose spec changed is recreated:\n%s", strings.Join(calls, "\n"))
	}
	for _, c := range calls {
		if strings.Contains(c, "claude-ws-acme_cache") && (strings.HasPrefix(c, "rm") || strings.HasPrefix(c, "run") || strings.HasPrefix(c, "start")) {
			t.Errorf("an unchanged running service is left alone: %s", c)
		}
	}
	if !strings.Contains(out.String(), "data starts empty") {
		t.Errorf("output: %s", out.String())
	}

	// a service that fails to start does not fail the workspace
	rt2 := &recRuntime{fail: map[string]bool{"container inspect": true, "run": true}}
	x.RT = rt2
	out.Reset()
	if err := x.EnsureServices(p); err != nil || !strings.Contains(out.String(), "⚠ service cache") || !strings.Contains(out.String(), "works without them") {
		t.Errorf("%v\n%s", err, out.String())
	}

	// no services: nothing is touched
	rt3 := &recRuntime{}
	x.RT = rt3
	if err := x.EnsureServices(&Project{Name: "acme"}); err != nil || len(rt3.calls) != 0 {
		t.Errorf("%v %v", err, rt3.calls)
	}
}

func TestRemoveStaleServices(t *testing.T) {
	cfg, p := svcProject(t)
	rt := &recRuntime{resp: map[string]string{"ps -a": "claude-ws-acme_db\nclaude-ws-acme_old\n"}}
	x, _ := newTestExecutor(rt)
	x.Cfg = cfg
	x.RemoveStaleServices(p)
	if !hasCall(rt.calls, "rm -f -v -t 2 claude-ws-acme_old") || hasCall(rt.calls, "rm -f -v -t 2 claude-ws-acme_db") {
		t.Errorf("only undeclared services go:\n%s", strings.Join(rt.calls, "\n"))
	}
	if !hasCall(rt.calls, "ps -a --format {{.Names}} --filter label=claude-ws.project=acme --filter label=claude-ws.service") {
		t.Errorf("services are found by label:\n%s", strings.Join(rt.calls, "\n"))
	}
	rt.calls = nil
	p.Services = nil
	x.RemoveStaleServices(p)
	if !hasCall(rt.calls, "rm -f -v -t 2 claude-ws-acme_db") || !hasCall(rt.calls, "network rm claude-ws-acme_svc") {
		t.Errorf("with no services left, all of them and the network go:\n%s", strings.Join(rt.calls, "\n"))
	}
}
