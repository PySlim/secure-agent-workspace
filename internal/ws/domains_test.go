package ws

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"api.example.com":  "api.example.com",
		" API.Example.COM": "api.example.com",
		"example.com.":     "example.com",
		"*.example.com":    "example.com",
		"dl.google.com":    "dl.google.com",
	} {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "localhost", "https://example.com", "example.com:443", "example.com/x", "-a.com", "a..com", "*.*.a.com", "a b.com", ".a.com"} {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want an error", in, got)
		}
	}
	if _, err := NormalizeDomain("https://example.com"); err == nil || !strings.Contains(err.Error(), "without scheme") {
		t.Errorf("a URL should explain what to give: %v", err)
	}
}

func TestMissingDomains(t *testing.T) {
	base := []string{"github.com", "npmjs.org"}
	extra := []string{"google.com"}
	got := MissingDomains([]string{"api.github.com", "dl.google.com", "gradle.org", "*.gradle.org", "Maven.org", "bad domain"}, base, extra)
	if want := []string{"gradle.org", "maven.org"}; !slices.Equal(got, want) {
		t.Errorf("MissingDomains = %v, want %v", got, want)
	}
	if DomainCovered("notgithub.com", base) {
		t.Error("notgithub.com is not a subdomain of github.com")
	}
}

func domainConfig(t *testing.T, extra string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	if err := WriteConfig(path, map[string]string{"WS_NAME": "t", "WS_EXECUTOR": ExecutorContainer, "WS_MEMORY": "8g", "WS_GIT_NAME": "A B", "WS_EXTRA_DOMAINS": extra}); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAddRemoveDomains(t *testing.T) {
	c := domainConfig(t, "a.example")
	added, err := AddDomains(c, []string{"github.com"}, []string{"B.example", "x.a.example", "api.github.com", "b.example"})
	if err != nil || !slices.Equal(added, []string{"b.example"}) {
		t.Fatalf("AddDomains = %v, %v", added, err)
	}
	if _, err := AddDomains(c, nil, []string{"ok.example", "https://bad.example"}); err == nil {
		t.Error("an invalid domain must reject the whole call")
	}
	re, err := LoadConfig(c.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(re.ExtraDomains, []string{"a.example", "b.example"}) || re.GitName != "A B" {
		t.Errorf("saved config: domains %v, git name %q", re.ExtraDomains, re.GitName)
	}

	removed, absent, err := RemoveDomains(c, []string{"a.example", "github.com"})
	if err != nil || !slices.Equal(removed, []string{"a.example"}) || !slices.Equal(absent, []string{"github.com"}) {
		t.Fatalf("RemoveDomains = %v, %v, %v", removed, absent, err)
	}
	re, _ = LoadConfig(c.Path)
	if !slices.Equal(re.ExtraDomains, []string{"b.example"}) || !slices.Equal(c.ExtraDomains, re.ExtraDomains) {
		t.Errorf("after rm: file %v, in memory %v", re.ExtraDomains, c.ExtraDomains)
	}
	if fi, err := os.Stat(c.Path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("config mode: %v %v", fi.Mode(), err)
	}
}

// egressRuntime tracks the egress container's state across calls (recRuntime answers each prefix the same way).
type egressRuntime struct {
	recRuntime
	state string
}

func (r *egressRuntime) Output(args ...string) (string, error) {
	j := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(j, "container inspect"):
		r.calls = append(r.calls, j)
		if r.state == "absent" {
			return "", os.ErrNotExist
		}
		return r.state, nil
	case strings.HasPrefix(j, "rm "):
		r.state = "absent"
	case strings.HasPrefix(j, "run -d"):
		r.state = "running"
	}
	return r.recRuntime.Output(args...)
}

func TestReloadEgress(t *testing.T) {
	for _, tc := range []struct {
		state      string
		live       bool
		rm, create bool
	}{
		{"running", true, true, true},
		{"exited", false, true, false},
		{"absent", false, false, false},
	} {
		rt := &egressRuntime{recRuntime: recRuntime{resp: map[string]string{"network inspect": "10.89.0.0/24 "}}, state: tc.state}
		c := domainConfig(t, "a.example b.example")
		x := &Executor{Cfg: c, RT: rt, Out: &bytes.Buffer{}}
		live, err := x.ReloadEgress()
		if err != nil || live != tc.live {
			t.Errorf("%s: live %v, %v", tc.state, live, err)
		}
		var rm, create bool
		for _, call := range rt.calls {
			rm = rm || strings.HasPrefix(call, "rm -f") && strings.HasSuffix(call, c.EgressContainer())
			create = create || call == strings.Join(EgressArgs(c, "10.89.0.0/24"), " ")
			if strings.Contains(call, c.ExecutorContainer()) || strings.Contains(call, "claude-ws.project") {
				t.Errorf("%s: touched something other than the proxy: %q", tc.state, call)
			}
		}
		if rm != tc.rm || create != tc.create {
			t.Errorf("%s: rm %v create %v\n%s", tc.state, rm, create, strings.Join(rt.calls, "\n"))
		}
	}
}

func TestBaseDomains(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"run --rm": "# comment\ngithub.com\n\n  NPMjs.org \n"}}
	x := &Executor{Cfg: domainConfig(t, ""), RT: rt, Out: &bytes.Buffer{}}
	ds, err := x.BaseDomains()
	if err != nil || !slices.Equal(ds, []string{"github.com", "npmjs.org"}) {
		t.Errorf("BaseDomains = %v, %v", ds, err)
	}
	if want := "run --rm --network none --entrypoint cat " + x.Cfg.EgressImage() + " " + egressDomainsFile; !hasCall(rt.calls, want) {
		t.Errorf("calls %v", rt.calls)
	}
}
