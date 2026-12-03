package ws

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustVersion(t *testing.T, s string) Version {
	t.Helper()
	v, ok := ParseVersion(s)
	if !ok {
		t.Fatalf("ParseVersion(%q) failed", s)
	}
	return v
}

func TestVersionOrder(t *testing.T) {
	order := []string{"0.3.9", "0.4.0-alpha1", "0.4.0-beta2", "0.4.0-rc2", "v0.4.0-rc10", "0.4.0", "0.4.1", "0.10.0", "1.0.0"}
	for i := 1; i < len(order); i++ {
		a, b := mustVersion(t, order[i-1]), mustVersion(t, order[i])
		if !a.Less(b) || b.Less(a) {
			t.Errorf("want %s < %s", order[i-1], order[i])
		}
	}
	for _, bad := range []string{"dev", "7101d62", "0.4", "0.4.0-rc", "0.4.0-preview1"} {
		if _, ok := ParseVersion(bad); ok {
			t.Errorf("ParseVersion(%q) should fail", bad)
		}
	}
	if v := mustVersion(t, "v0.4.0-rc3"); v.Text != "0.4.0-rc3" {
		t.Errorf("Text = %q", v.Text)
	}
}

func TestNewestRelease(t *testing.T) {
	rels := []Release{
		{Tag: "v0.4.0-rc2", Prerelease: true},
		{Tag: "v0.4.0-rc3", Prerelease: true},
		{Tag: "v0.4.0-rc4", Prerelease: true, Draft: true},
		{Tag: "v0.3.0-rc9", Prerelease: true},
		{Tag: "nightly"},
	}
	if v, ok := NewestRelease(rels, mustVersion(t, "0.4.0-rc2")); !ok || v.Text != "0.4.0-rc3" {
		t.Errorf("from rc2: %v %v", v.Text, ok)
	}
	if _, ok := NewestRelease(rels, mustVersion(t, "0.4.0-rc3")); ok {
		t.Error("rc3 is the newest; drafts do not count")
	}
	// a stable install only moves to stable releases
	stable := append(rels, Release{Tag: "v0.4.0"}, Release{Tag: "v0.5.0-rc1", Prerelease: true})
	if v, ok := NewestRelease(stable, mustVersion(t, "0.3.0")); !ok || v.Text != "0.4.0" {
		t.Errorf("from 0.3.0: %v %v", v.Text, ok)
	}
	if v, ok := NewestRelease(stable, mustVersion(t, "0.4.0-rc3")); !ok || v.Text != "0.5.0-rc1" {
		t.Errorf("from rc3: %v %v", v.Text, ok)
	}
}

// fakeSource serves one binary and its SHA256SUMS.
type fakeSource struct {
	rels  []Release
	bin   []byte
	sums  string // "" = the right one
	asked []string
}

func (f *fakeSource) Releases() ([]Release, error) { return f.rels, nil }

func (f *fakeSource) Download(tag string, names []string, dir string) error {
	f.asked = append(f.asked, tag+":"+strings.Join(names, ","))
	sum := sha256.Sum256(f.bin)
	sums := f.sums
	if sums == "" {
		sums = hex.EncodeToString(sum[:]) + "  " + names[0] + "\n" + strings.Repeat("0", 64) + "  install.sh\n"
	}
	if err := os.WriteFile(filepath.Join(dir, names[0]), f.bin, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o600)
}

func upgradeFixture(t *testing.T, src *fakeSource, reports string) (*Upgrade, string) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "ws")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Upgrade{Src: src, Current: mustVersion(t, "0.4.0-rc2"), Exe: exe, GOOS: "linux", GOARCH: "amd64", Out: &bytes.Buffer{},
		RunVersion: func(string) (string, error) { return reports, nil }}, exe
}

func TestUpgradeInstall(t *testing.T) {
	src := &fakeSource{rels: []Release{{Tag: "v0.4.0-rc3", Prerelease: true}}, bin: []byte("new")}
	u, exe := upgradeFixture(t, src, "ws 0.4.0-rc3 (linux/amd64)\n")
	v, found, err := u.Find()
	if err != nil || !found {
		t.Fatal(found, err)
	}
	if _, err := u.Install(v); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Errorf("exe = %q", b)
	}
	if b, _ := os.ReadFile(exe + ".previous"); string(b) != "old" {
		t.Errorf("previous = %q", b)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("not executable: %v", fi.Mode())
	}
	if src.asked[0] != "v0.4.0-rc3:ws-linux-amd64,SHA256SUMS" {
		t.Errorf("downloaded %v", src.asked)
	}
	if ents, _ := os.ReadDir(filepath.Dir(exe)); len(ents) != 2 {
		t.Errorf("leftovers next to the binary: %v", ents)
	}
}

func TestUpgradeInstallRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		sums, reports, want string
	}{
		"bad checksum":  {strings.Repeat("ab", 32) + "  ws-linux-amd64\n", "ws 0.4.0-rc3 (linux/amd64)", "checksum mismatch"},
		"no entry":      {strings.Repeat("ab", 32) + "  ws-darwin-arm64\n", "ws 0.4.0-rc3 (linux/amd64)", "no entry"},
		"wrong version": {"", "ws 0.4.0-rc2 (linux/amd64)", "not ws 0.4.0-rc3"},
	} {
		u, exe := upgradeFixture(t, &fakeSource{bin: []byte("new"), sums: tc.sums}, tc.reports)
		_, err := u.Install(mustVersion(t, "0.4.0-rc3"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if b, _ := os.ReadFile(exe); string(b) != "old" {
			t.Errorf("%s: the installed binary changed: %q", name, b)
		}
		if _, err := os.Stat(exe + ".previous"); err == nil {
			t.Errorf("%s: left a .previous", name)
		}
	}
}

func TestBinaryAsset(t *testing.T) {
	if BinaryAsset("windows", "arm64") != "ws-windows-arm64.exe" || BinaryAsset("darwin", "amd64") != "ws-darwin-amd64" {
		t.Error(BinaryAsset("windows", "arm64"))
	}
}

func TestHTTPSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/repos/o/r/releases":
			fmt.Fprint(w, `[{"tag_name":"v0.4.0-rc3","prerelease":true,"draft":false}]`)
		case "/o/r/releases/download/v0.4.0-rc3/ws-linux-amd64":
			fmt.Fprint(w, "BIN")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := HTTPSource{Repo: "o/r", Client: srv.Client(), API: srv.URL + "/api", Web: srv.URL}
	rels, err := s.Releases()
	if err != nil || len(rels) != 1 || rels[0].Tag != "v0.4.0-rc3" || !rels[0].Prerelease {
		t.Fatalf("%v %v", rels, err)
	}
	dir := t.TempDir()
	if err := s.Download("v0.4.0-rc3", []string{"ws-linux-amd64"}, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ws-linux-amd64")); string(b) != "BIN" {
		t.Errorf("got %q", b)
	}
	err = s.Download("v0.4.0-rc3", []string{"SHA256SUMS"}, dir)
	if err == nil || !strings.Contains(err.Error(), "gh auth login") {
		t.Errorf("404 should point to gh: %v", err)
	}
}

func TestGhSource(t *testing.T) {
	rt := &recRuntime{resp: map[string]string{"api ": `[{"tag_name":"v0.4.0-rc3","prerelease":true}]`}}
	s := GhSource{Repo: "o/r", Gh: rt}
	if rels, err := s.Releases(); err != nil || rels[0].Tag != "v0.4.0-rc3" {
		t.Fatal(rels, err)
	}
	if err := s.Download("v0.4.0-rc3", []string{"ws-linux-amd64", "SHA256SUMS"}, "/d"); err != nil {
		t.Fatal(err)
	}
	if want := "release download v0.4.0-rc3 -R o/r -D /d --clobber -p ws-linux-amd64 -p SHA256SUMS"; !hasCall(rt.calls, want) {
		t.Errorf("calls %v", rt.calls)
	}
}

// stateRuntime keeps each container's state across calls.
type stateRuntime struct {
	recRuntime
	state map[string]string
}

func (r *stateRuntime) Output(args ...string) (string, error) {
	j := strings.Join(args, " ")
	if strings.HasPrefix(j, "container inspect") {
		r.calls = append(r.calls, j)
		if s, ok := r.state[args[len(args)-1]]; ok {
			return s, nil
		}
		return "", os.ErrNotExist
	}
	if args[0] == "rm" {
		delete(r.state, args[len(args)-1])
	}
	return r.recRuntime.Output(args...)
}

func TestPlanApply(t *testing.T) {
	c := domainConfig(t, "")
	ps := &Projects{List: []Project{{Name: "alpha"}, {Name: "beta"}, {Name: "gamma"}}}
	rt := &stateRuntime{state: map[string]string{
		c.EgressContainer():     "running",
		ps.List[0].Container(c): "running",
		ps.List[1].Container(c): "exited",
	}}
	x := &Executor{Cfg: c, RT: rt, Out: &bytes.Buffer{}}
	a := x.PlanApply(ps)
	if !a.SharedRunning || len(a.Running) != 1 || a.Running[0].Name != "alpha" || len(a.Stopped) != 1 || a.Stopped[0].Name != "beta" {
		t.Errorf("plan %+v", a)
	}
	if err := x.RecreateShared(false); err != nil {
		t.Fatal(err)
	}
	if !hasCall(rt.calls, "rm -f -t 5 "+c.EgressContainer()) || hasCall(rt.calls, "rm -f -t 5 "+c.ExecutorContainer()) {
		t.Errorf("calls %v", rt.calls)
	}
	if err := x.RemoveWorkspace(&ps.List[1]); err != nil || rt.state[ps.List[1].Container(c)] != "" {
		t.Errorf("remove: %v %v", err, rt.state)
	}
}
