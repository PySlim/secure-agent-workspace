package ws

import (
	"strings"
	"testing"
)

func TestEnsureClaude(t *testing.T) {
	cfg, p := svcProject(t)
	ctr := p.Container(cfg)
	ver := "exec --user " + p.User() + " " + ctr + " claude --version"
	install := func(v string) string {
		return "TTY exec --user " + p.User() + " --workdir /home/claude " + ctr + " " + strings.Join(ClaudeInstallArgs(v), " ")
	}
	for _, c := range []struct {
		cfgVer, have string
		want         string // "" = no install
	}{
		{"latest", "2.1.0 (Claude Code)\n", ""},
		{"latest", "", "latest"},
		{"2.1.0", "2.1.0 (Claude Code)\n", ""},
		{"2.1.0", "2.0.9 (Claude Code)\n", "2.1.0"},
		{"", "", "latest"},
	} {
		rt := &recRuntime{resp: map[string]string{}, fail: map[string]bool{}}
		if c.have != "" {
			rt.resp[ver] = c.have
		} else {
			rt.fail[ver] = true
		}
		x, _ := newTestExecutor(rt)
		x.Cfg, x.Project = cfg, p
		x.Cfg.ClaudeVersion = c.cfgVer
		if err := x.EnsureClaude(); err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		got := hasCall(rt.calls, install(c.want))
		if c.want == "" && strings.Contains(strings.Join(rt.calls, "\n"), "npm install") {
			t.Errorf("%+v: installed when it should not:\n%s", c, strings.Join(rt.calls, "\n"))
		}
		if c.want != "" && !got {
			t.Errorf("%+v: expected install of %s:\n%s", c, c.want, strings.Join(rt.calls, "\n"))
		}
	}
	x, _ := newTestExecutor(&recRuntime{})
	x.Cfg, x.Project = cfg, p
	x.Cfg.ClaudeVersion = "1.0; rm -rf /"
	if err := x.EnsureClaude(); err == nil {
		t.Error("a bad WS_CLAUDE_VERSION is refused")
	}
	if a := ClaudeInstallArgs("latest"); a[len(a)-1] != "@anthropic-ai/claude-code@latest" || !strings.Contains(strings.Join(a, " "), "--allow-scripts=@anthropic-ai/claude-code ") {
		t.Errorf("install args: %v", a)
	}
}

func TestWorkspaceArgsClaude(t *testing.T) {
	cfg, p := svcProject(t)
	j := strings.Join(WorkspaceArgs(cfg, p, nil, ""), " ")
	if !strings.Contains(j, ":/usr/bin:/home/claude/.local/bin ") || !strings.Contains(j, "NPM_CONFIG_PREFIX=/home/claude/.local") || strings.Contains(j, "DISABLE_AUTOUPDATER") {
		t.Errorf("latest: user-installed Claude Code on PATH, updating itself:\n%s", j)
	}
	cfg.ClaudeVersion = "2.1.0"
	if j := strings.Join(WorkspaceArgs(cfg, p, nil, ""), " "); !strings.Contains(j, "DISABLE_AUTOUPDATER=1") {
		t.Errorf("a pinned version does not update itself:\n%s", j)
	}
}
