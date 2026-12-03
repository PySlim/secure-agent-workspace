package ws

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The AWS access key id is a per-machine setting: when it is missing, «ws project add» asks for it, checks its
// format and saves it in the ws config, then goes on with the connection.
func TestAWSKeyIDAskedAndSaved(t *testing.T) {
	_, conns, err := ParseManifest([]byte(awsManifest))
	if err != nil {
		t.Fatal(err)
	}
	rt := &recRuntime{resp: map[string]string{
		"exec --user 1001:1001 claude-ws-acme secure-exec aws call --connection acme-aws-qa sts get-caller-identity": `{"Account": "123456789012"}`,
	}}
	x, out := newTestExecutor(rt)
	x.Cfg.Path = filepath.Join(t.TempDir(), "config")
	if err := WriteConfig(x.Cfg.Path, map[string]string{"WS_NAME": "claude-ws", "WS_GIT_NAME": "Ana O'Dev"}); err != nil {
		t.Fatal(err)
	}
	answers := []string{"AKIAshort\n", "AKIAABCDEFGHIJKLMNOP\n"}
	x.AskLine = func(string) (string, error) {
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: conns[0].Alias, Conn: conns[0]}}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "not the project manifest") || !strings.Contains(out.String(), "16 more") {
		t.Errorf("the prompt must say where the id is kept and reject a bad one:\n%s", out.String())
	}
	if !strings.Contains(strings.Join(rt.calls, "\n"), "--read-user AKIAABCDEFGHIJKLMNOP") {
		t.Errorf("the proposal must use the id typed:\n%s", strings.Join(rt.calls, "\n"))
	}
	c, err := LoadConfig(x.Cfg.Path)
	if err != nil || c.AWSAccessKeyID != "AKIAABCDEFGHIJKLMNOP" || c.GitName != "Ana O'Dev" || c.Name != "claude-ws" {
		t.Errorf("the id must be saved and the rest kept: %+v %v", c, err)
	}
}

func TestAWSKeyIDSkipped(t *testing.T) {
	_, conns, err := ParseManifest([]byte(awsManifest))
	if err != nil {
		t.Fatal(err)
	}
	rt := &recRuntime{}
	x, out := newTestExecutor(rt)
	x.AskLine = func(string) (string, error) { return "\n", nil }
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: conns[0].Alias, Conn: conns[0]}}); err == nil || !strings.Contains(out.String(), "skipped") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Contains(strings.Join(rt.calls, "\n"), "propose") {
		t.Fatal("proposed without an access key id")
	}
}

func TestNetworkHint(t *testing.T) {
	err := networkHint(errors.New("podman start: internal:0:0-0: Error: Could not process rule: No such file or directory"))
	if !strings.Contains(err.Error(), "ws stop") || !strings.Contains(err.Error(), "reboot") {
		t.Errorf("no hint: %v", err)
	}
	if err := networkHint(errors.New("podman start: no such container")); strings.Contains(err.Error(), "reboot") {
		t.Errorf("hint on an unrelated error: %v", err)
	}
	if networkHint(nil) != nil {
		t.Error("nil must stay nil")
	}
}

func TestConnectionsWithTheExecutorStopped(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"container inspect --format {{.State.Status}}": "exited\n"}}
	x, _ := newTestExecutor(rt)
	for name, err := range map[string]error{"connections": func() error { _, err := x.Connections(); return err }(),
		"identities": func() error { _, err := x.Identities(); return err }()} {
		if err == nil || !strings.Contains(err.Error(), "ws start") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range rt.calls {
		if strings.HasPrefix(c, "exec ") {
			t.Errorf("must not exec into a stopped executor: %s", c)
		}
	}
}

// ghRuntime answers «gh api» calls with a fixed error for the paths given.
type ghRuntime struct {
	recRuntime
	errs map[string]error
}

func (g *ghRuntime) Output(args ...string) (string, error) {
	j := strings.Join(args, " ")
	for p, err := range g.errs {
		if strings.Contains(j, p) {
			return "", err
		}
	}
	return g.recRuntime.Output(args...)
}

func TestFetchManifestNotFound(t *testing.T) {
	gh := &ghRuntime{errs: map[string]error{"repos/acme/api": errors.New("gh api: gh: Not Found (HTTP 404)")}}
	_, err := FetchManifest(gh, "acme/api")
	if err == nil || !strings.Contains(err.Error(), "not found, or not visible") || strings.Contains(err.Error(), "installed") {
		t.Errorf("a missing repository must not blame the gh install: %v", err)
	}
	sha := strings.Repeat("b", 40)
	gh = &ghRuntime{
		recRuntime: recRuntime{resp: map[string]string{
			"api repos/acme/api --jq .default_branch":   "main\n",
			"api repos/acme/api/commits/main --jq .sha": sha + "\n",
		}},
		errs: map[string]error{"contents/.claude-ws.yaml": errors.New("gh api: gh: Not Found (HTTP 404)")},
	}
	_, err = FetchManifest(gh, "acme/api")
	if err == nil || !strings.Contains(err.Error(), "not on acme/api@main yet") || !strings.Contains(err.Error(), "--file") {
		t.Errorf("a manifest not merged yet must point to --file: %v", err)
	}
}

func TestInitSaysWhereTheGitIdentityComesFrom(t *testing.T) {
	e, out := initEnv(t, "", true)
	if _, err := Init(e); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "default from your git config --global") != 2 {
		t.Errorf("both git questions must name their source:\n%s", out.String())
	}
	// a value saved earlier is not from git config any more
	e2 := e
	e2.In = strings.NewReader("")
	out.Reset()
	if _, err := Init(e2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "git config --global") {
		t.Errorf("saved values must not be labelled as git config:\n%s", out.String())
	}
	if _, err := os.Stat(e.Path); err != nil {
		t.Fatal(err)
	}
}
