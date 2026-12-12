package ws

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sourceRepo makes a minimal clone of secure-executor: the image contexts, the skills and some committed code, plus
// a file that is not committed.
func sourceRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	files := map[string]string{
		"workspace/images/executor/Containerfile":  "FROM scratch\n",
		"workspace/images/executor/entrypoint.sh":  "#!/bin/sh\n",
		"workspace/images/egress/Containerfile":    "FROM scratch\n",
		"workspace/images/workspace/Containerfile": "FROM scratch\n",
		"workspace/images/runner/Containerfile":    "FROM scratch\n",
		"skill/db/SKILL.md":                        "db\n",
		"cmd/secure-exec/main.go":                  "package main\n",
	}
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(dir, "workspace/images/executor/entrypoint.sh"), 0o755)
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init"},
		{"tag", "v1.2.3"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd/secure-exec/uncommitted.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// ctxRuntime records the calls and, for the executor's build, what its temporary context holds (it is gone after).
type ctxRuntime struct {
	recRuntime
	ctxFiles map[string]os.FileMode
}

func (r *ctxRuntime) Interactive(args ...string) error {
	if len(args) > 0 && args[0] == "build" && strings.Contains(strings.Join(args, " "), "-executor:latest") {
		ctx := args[len(args)-1]
		r.ctxFiles = map[string]os.FileMode{}
		filepath.Walk(ctx, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				rel, _ := filepath.Rel(ctx, p)
				r.ctxFiles[filepath.ToSlash(rel)] = fi.Mode().Perm()
			}
			return nil
		})
	}
	return r.recRuntime.Interactive(args...)
}

func TestBuildAllFromSource(t *testing.T) {
	dir := sourceRepo(t)
	rt := &ctxRuntime{}
	x, out := newTestExecutor(&rt.recRuntime)
	x.RT = rt
	s, err := FindSource(GitCLI, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := NewBuilder(x, s).Build("all"); err != nil {
		t.Fatal(err)
	}
	var builds []string
	for _, c := range rt.calls {
		if strings.HasPrefix(c, "TTY build ") {
			builds = append(builds, c)
		}
	}
	if len(builds) != 4 {
		t.Fatalf("want 4 builds (egress, executor, workspace, runner):\n%s", strings.Join(builds, "\n"))
	}
	n := x.Cfg.Name
	for i, want := range []string{
		"TTY build --label claude-ws.image=" + n + " -t localhost/" + n + "-egress:latest " + filepath.Join(dir, "workspace/images/egress"),
		"-t localhost/" + n + "-executor:latest --build-arg VERSION=v1.2.3 --build-arg WS_IMAGE_LABEL=" + n + " ",
		"-t localhost/" + n + ":latest --build-context skills=" + filepath.Join(dir, "skill"),
		"-t localhost/" + n + "-runner:latest",
	} {
		if !strings.Contains(builds[i], want) {
			t.Errorf("build %d: want %q in\n%s", i, want, builds[i])
		}
	}
	if rt.ctxFiles["src/cmd/secure-exec/main.go"] == 0 || rt.ctxFiles["Containerfile"] == 0 {
		t.Errorf("executor context lacks the committed code or its Containerfile: %v", rt.ctxFiles)
	}
	if _, ok := rt.ctxFiles["src/cmd/secure-exec/uncommitted.go"]; ok {
		t.Error("uncommitted changes must never reach the executor image")
	}
	if rt.ctxFiles["entrypoint.sh"]&0o100 == 0 {
		t.Errorf("entrypoint.sh lost its executable bit: %v", rt.ctxFiles["entrypoint.sh"])
	}
	if !hasCall(rt.calls, "image prune -f --filter label=claude-ws.image="+n) || !strings.Contains(out.String(), "secure-executor: "+dir+" @ HEAD (v1.2.3)") {
		t.Errorf("calls %v\nout %s", rt.calls, out.String())
	}
}

func TestBuildOneRoleAndClaudeVersion(t *testing.T) {
	dir := sourceRepo(t)
	rt := &recRuntime{}
	x, _ := newTestExecutor(rt)
	s, _ := FindSource(GitCLI, dir, "", "")
	if err := NewBuilder(x, s).Build("workspace"); err != nil {
		t.Fatal(err)
	}
	if len(rt.calls) == 0 || !strings.HasPrefix(rt.calls[0], "TTY build --label claude-ws.image="+x.Cfg.Name+" -t localhost/"+x.Cfg.Name+":latest --build-context ") {
		t.Errorf("%v", rt.calls)
	}
	if err := NewBuilder(x, s).Build("nope"); err == nil {
		t.Error("an unknown image must fail")
	}
	x.Cfg.Executor = ExecutorNone
	if rs, _ := rolesFor(x.Cfg, "all"); strings.Join(rs, ",") != "egress,workspace,runner" {
		t.Errorf("without the container executor there is no executor image: %v", rs)
	}
}

func TestFindSource(t *testing.T) {
	dir := sourceRepo(t)
	if s, err := FindSource(GitCLI, "", "", filepath.Join(dir, "skill", "db")); err != nil || s.Dir != dir || s.Ref != "HEAD" {
		t.Errorf("from inside the clone: %+v %v", s, err)
	}
	if s, err := FindSource(GitCLI, dir, "v1.2.3", ""); err != nil || s.Ref != "v1.2.3" {
		t.Errorf("explicit ref: %+v %v", s, err)
	}
	other := t.TempDir()
	if _, err := FindSource(GitCLI, "", "", other); err == nil || !strings.Contains(err.Error(), "ws pull") {
		t.Errorf("outside a clone it must point to ws pull: %v", err)
	}
	if _, err := FindSource(GitCLI, other, "", ""); err == nil {
		t.Error("a directory that is not a clone must fail")
	}
	if _, err := FindSource(GitCLI, "not-a-path-nor-url", "", ""); err == nil {
		t.Error("neither directory nor URL must fail")
	}
}

func TestExtractTarRefusesEscapes(t *testing.T) {
	for _, name := range []string{"../evil", "/abs/evil", "a/../../evil"} {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
		tw.Write([]byte("x"))
		tw.Close()
		dest := t.TempDir()
		if err := extractTar(&b, dest); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil")); err == nil {
			t.Errorf("%s: written outside the destination", name)
		}
	}
}

func TestPullReleaseImages(t *testing.T) {
	d := strings.Repeat("a", 64)
	defer func(v string) { releaseImages = v }(releaseImages)

	releaseImages = ""
	rt := &recRuntime{}
	x, _ := newTestExecutor(rt)
	if err := x.Pull(""); err == nil || !strings.Contains(err.Error(), "development build") {
		t.Errorf("a development build has no images to pull: %v", err)
	}
	releaseImages = "egress=ghcr.io/o/claude-ws-egress@sha256:" + d + ",executor=ghcr.io/o/claude-ws-executor@sha256:" + d +
		",workspace=ghcr.io/o/claude-ws@sha256:" + d + ",runner=ghcr.io/o/claude-ws-runner@sha256:" + d
	if err := x.Pull(""); err != nil {
		t.Fatal(err)
	}
	n := x.Cfg.Name
	for _, want := range []string{
		"TTY pull ghcr.io/o/claude-ws-executor@sha256:" + d,
		"tag ghcr.io/o/claude-ws-executor@sha256:" + d + " localhost/" + n + "-executor:latest",
		"tag ghcr.io/o/claude-ws@sha256:" + d + " localhost/" + n + ":latest",
		"image prune -f --filter label=claude-ws.image=" + ReleaseName,
		"image prune -f --filter label=claude-ws.image=" + n,
	} {
		if !hasCall(rt.calls, want) {
			t.Errorf("missing %q in %v", want, rt.calls)
		}
	}
	releaseImages = "egress=ghcr.io/o/claude-ws-egress:latest"
	if _, err := ReleaseImages(); err == nil {
		t.Error("a release image must be pinned by digest")
	}
}

func TestBuildPlatformsMakesManifestLists(t *testing.T) {
	dir := sourceRepo(t)
	rt := &recRuntime{}
	x, _ := newTestExecutor(rt)
	n := x.Cfg.Name
	// egress: a list from an earlier run (removed first) · workspace: a plain image (only untagged) · the rest: nothing
	rt.fail = map[string]bool{
		"manifest exists localhost/" + n + ":latest":          true,
		"manifest exists localhost/" + n + "-executor:latest": true,
		"manifest exists localhost/" + n + "-runner:latest":   true,
		"image exists localhost/" + n + "-executor:latest":    true,
		"image exists localhost/" + n + "-runner:latest":      true,
	}
	s, _ := FindSource(GitCLI, dir, "", "")
	b := NewBuilder(x, s)
	b.Platforms = "linux/amd64,linux/arm64"
	if err := b.Build("all"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"manifest rm localhost/" + n + "-egress:latest",
		"untag localhost/" + n + ":latest",
	} {
		if !hasCall(rt.calls, want) {
			t.Errorf("want %q in %v", want, rt.calls)
		}
	}
	builds := 0
	for _, c := range rt.calls {
		if strings.HasPrefix(c, "TTY build ") {
			builds++
			if !strings.Contains(c, " --platform linux/amd64,linux/arm64 --manifest localhost/"+n) || strings.Contains(c, " -t ") {
				t.Errorf("a multi-platform build makes a manifest list, not a tag: %s", c)
			}
		}
		if strings.HasPrefix(c, "untag localhost/"+n+"-") || strings.HasPrefix(c, "manifest rm localhost/"+n+":") {
			t.Errorf("only what exists is cleared: %s", c)
		}
		if strings.HasPrefix(c, "image prune") {
			t.Errorf("pruning could remove the lists' images (they have no name): %s", c)
		}
	}
	if builds != 4 {
		t.Errorf("want 4 builds: %v", rt.calls)
	}
	for _, bad := range []string{"", "amd64", "linux/amd64,", "linux/amd64 linux/arm64", "--x"} {
		if ValidPlatforms(bad) == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if ValidPlatforms("linux/arm64/v8,linux/amd64") != nil {
		t.Error("os/arch/variant is valid")
	}
}
