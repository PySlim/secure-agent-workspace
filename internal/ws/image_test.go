package ws

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func mkTar(t *testing.T, es ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		if e.typ == tar.TypeXGlobalHeader { // what git archive writes first (the commit id)
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "abc"}}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: e.mode, Size: int64(len(e.body))}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			io.WriteString(tw, e.body)
		}
	}
	tw.Close()
	return b.Bytes()
}

func TestExtractTar(t *testing.T) {
	dst := t.TempDir()
	good := mkTar(t,
		tarEntry{name: "pax_global_header", typ: tar.TypeXGlobalHeader},
		tarEntry{name: "app/", typ: tar.TypeDir, mode: 0o755},
		tarEntry{name: "app/Dockerfile", body: "FROM alpine\n"},
		tarEntry{name: "app/run.sh", body: "#!/bin/sh\n", mode: 0o4755},
		tarEntry{name: "deep/a/b/c.txt", body: "x"},
		tarEntry{name: "app/link", typ: tar.TypeSymlink, link: "../deep/a/b/c.txt"},
	)
	if err := ExtractTar(bytes.NewReader(good), dst, 1<<20, 100); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "app/Dockerfile")); string(b) != "FROM alpine\n" {
		t.Errorf("content: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "app/run.sh")); fi.Mode().Perm() != 0o755 || fi.Mode()&os.ModeSetuid != 0 {
		t.Errorf("executables keep 0755 and lose setuid: %v", fi.Mode())
	}
	if l, _ := os.Readlink(filepath.Join(dst, "app/link")); l != "../deep/a/b/c.txt" {
		t.Errorf("link: %q", l)
	}

	outside := t.TempDir()
	for name, data := range map[string][]byte{
		"dotdot":          mkTar(t, tarEntry{name: "../evil", body: "x"}),
		"absolute":        mkTar(t, tarEntry{name: "/tmp/evil", body: "x"}),
		"abs symlink":     mkTar(t, tarEntry{name: "l", typ: tar.TypeSymlink, link: "/etc/passwd"}),
		"escaping link":   mkTar(t, tarEntry{name: "a/l", typ: tar.TypeSymlink, link: "../../x"}),
		"write via link":  mkTar(t, tarEntry{name: "d", typ: tar.TypeSymlink, link: "."}, tarEntry{name: "e", typ: tar.TypeSymlink, link: outside}, tarEntry{name: "e/pwn", body: "x"}),
		"device":          mkTar(t, tarEntry{name: "dev", typ: tar.TypeChar}),
		"hard link":       mkTar(t, tarEntry{name: "h", typ: tar.TypeLink, link: "x"}),
		"duplicate":       mkTar(t, tarEntry{name: "f", body: "1"}, tarEntry{name: "f", body: "2"}),
		"too big":         mkTar(t, tarEntry{name: "big", body: strings.Repeat("x", 2048)}),
		"too many":        mkTar(t, tarEntry{name: "1", body: ""}, tarEntry{name: "2", body: ""}, tarEntry{name: "3", body: ""}, tarEntry{name: "4", body: ""}),
		"file over link":  mkTar(t, tarEntry{name: "l", typ: tar.TypeSymlink, link: "x"}, tarEntry{name: "l", body: "y"}),
		"parent via link": mkTar(t, tarEntry{name: "p", typ: tar.TypeSymlink, link: "q"}, tarEntry{name: "q/", typ: tar.TypeDir}, tarEntry{name: "p/../../z", body: "x"}),
	} {
		d := t.TempDir()
		if err := ExtractTar(bytes.NewReader(data), d, 1024, 3); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("something was written outside: %v", ents)
	}
}

func TestBuildFileAndCheck(t *testing.T) {
	ctx := t.TempDir()
	if _, err := BuildFile(ctx, ""); err == nil {
		t.Error("no build file: error")
	}
	os.WriteFile(filepath.Join(ctx, "Dockerfile"), []byte("x"), 0o644)
	if f, err := BuildFile(ctx, ""); err != nil || f != "Dockerfile" {
		t.Errorf("%q %v", f, err)
	}
	os.WriteFile(filepath.Join(ctx, "Containerfile"), []byte("x"), 0o644)
	if f, _ := BuildFile(ctx, ""); f != "Containerfile" {
		t.Errorf("Containerfile first: %q", f)
	}
	os.MkdirAll(filepath.Join(ctx, "deploy"), 0o755)
	os.WriteFile(filepath.Join(ctx, "deploy/api.Dockerfile"), []byte("x"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(ctx, "deploy/linked"))
	if f, err := BuildFile(ctx, "deploy/api.Dockerfile"); err != nil || f != filepath.FromSlash("deploy/api.Dockerfile") {
		t.Errorf("%q %v", f, err)
	}
	for _, bad := range []string{"../x", "/etc/passwd", "deploy/linked", "missing"} {
		if _, err := BuildFile(ctx, bad); err == nil {
			t.Errorf("--file %s accepted", bad)
		}
	}

	froms, err := CheckBuildFile([]byte("# syntax\nFROM --platform=linux/amd64 node:20-alpine AS build\nRUN npm ci\nFROM nginx:1.27\nCOPY --from=build /app /usr/share/nginx/html\nADD local.tar.gz /x\n"))
	if err != nil || strings.Join(froms, ",") != "node:20-alpine,nginx:1.27" {
		t.Errorf("%v %v", froms, err)
	}
	for _, bad := range []string{"ADD https://example.com/x.tgz /x", "add --chmod=644 http://10.0.0.1/x /x", "ADD git@github.com:o/r.git /src", "  ADD --keep-git-dir=true git://h/r /src"} {
		if _, err := CheckBuildFile([]byte("FROM alpine\n" + bad + "\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestImageNamesAndDestinations(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	if got := DefaultImageTag("acme", "group/Acme_Backend", sha); got != "localhost/acme-acme_backend:0123456789ab" {
		t.Errorf("default tag %s", got)
	}
	for in, want := range map[string]string{"acme-api": "localhost/acme-api:latest", "acme-api:1.4": "localhost/acme-api:1.4", "localhost/team/api:v2": "localhost/team/api:v2"} {
		if got, err := LocalImageTag(in); err != nil || got != want {
			t.Errorf("%s → %s %v", in, got, err)
		}
	}
	for _, bad := range []string{"Acme", "ghcr.io/x/y:1", "a b", "-x", "x:"} {
		if _, err := LocalImageTag(bad); err == nil {
			t.Errorf("tag %q accepted", bad)
		}
	}
	for _, ok := range []string{"123456789012.dkr.ecr.us-east-1.amazonaws.com/acme-api:1.4", "ghcr.io/acme-org/acme-api", "localhost:5000/x:y", "registry.example.com:8443/team/app:2"} {
		if err := ValidPushDest(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"acme-api:1", "library/postgres", "docker://ghcr.io/x/y", "ghcr.io/X/y", "ghcr.io/x/y --tls-verify=false", "-ghcr.io/x"} {
		if err := ValidPushDest(bad); err == nil {
			t.Errorf("dest %q accepted", bad)
		}
	}
	for dest, want := range map[string]string{"ghcr.io/o/a:1.4": "ghcr.io/o/a@sha256:ab", "localhost:5000/a": "localhost:5000/a@sha256:ab"} {
		if got := DigestRef(dest, "sha256:ab"); got != want {
			t.Errorf("DigestRef(%s) = %s", dest, got)
		}
	}
	e := PushHint("123456789012.dkr.ecr.eu-west-1.amazonaws.com/a:1", errors.New("podman push: unauthorized: authentication required"))
	if !strings.Contains(e.Error(), "aws ecr get-login-password --region eu-west-1 | podman login --username AWS") {
		t.Errorf("ecr hint: %v", e)
	}
	if e := PushHint("ghcr.io/o/a:1", errors.New("denied: permission_denied")); !strings.Contains(e.Error(), "write:packages") {
		t.Errorf("ghcr hint: %v", e)
	}
	if e := PushHint("ghcr.io/o/a:1", errors.New("network down")); e.Error() != "network down" {
		t.Errorf("other errors unchanged: %v", e)
	}
}

func TestPrintable(t *testing.T) {
	in := "FROM alpine\n\tRUN x\x1b[2K\x1b[1A\rhidden\u202eevil\x9b\xff"
	got := Printable(in)
	if strings.ContainsAny(got, "\x1b\r\u202e\u009b") || !strings.Contains(got, "\\x1b[2K") || !strings.Contains(got, "\\x202e") || !strings.HasPrefix(got, "FROM alpine\n\tRUN x") {
		t.Errorf("Printable = %q", got)
	}
}

func TestBuildArgs(t *testing.T) {
	a := strings.Join(BuildArgs("acme", "api@abc", "abc", "Dockerfile", "localhost/acme-api:abc", "/tmp/ctx", false), " ")
	for _, want := range []string{"build --userns-uid-map 0:1:65536 --userns-gid-map 0:1:65536", "--label claude-ws.image-of=acme",
		"--label claude-ws.source=api@abc", "--file /tmp/ctx/Dockerfile", "--tag localhost/acme-api:abc", " /tmp/ctx"} {
		if !strings.Contains(a, want) {
			t.Errorf("missing %q: %s", want, a)
		}
	}
	for _, bad := range []string{"--network", "-v ", "--volume", "--secret", "--build-arg", "--cap-add", "--privileged"} {
		if strings.Contains(a, bad) {
			t.Errorf("a build must not get %q: %s", bad, a)
		}
	}
	if off := strings.Join(BuildArgs("acme", "s", "abc", "Dockerfile", "t", "/c", true), " "); !strings.Contains(off, "--network none") {
		t.Errorf("offline: %s", off)
	}
}

type streamRuntime struct {
	*recRuntime
	data []byte
	err  error
}

func (s streamRuntime) Stream(w io.Writer, args ...string) error {
	s.calls = append(s.calls, "STREAM "+strings.Join(args, " "))
	if s.err != nil {
		return s.err
	}
	_, err := w.Write(s.data)
	return err
}

func TestResolveAndExportCommit(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	rt := &recRuntime{resp: map[string]string{
		"exec --user 1001:1001 claude-ws-acme git -C /workspace/api rev-parse --verify --end-of-options HEAD^{commit}": sha + "\n",
		"exec --user 1001:1001 claude-ws-acme git -C /workspace/api log":                                               "0123456 2026-12-03 Dev: add Dockerfile\n",
		"exec --user 1001:1001 claude-ws-acme git -C /workspace/api status --porcelain":                                " M src/x.go\n",
	}}
	x, _ := newTestExecutor(rt)
	c, err := x.ResolveCommit("api", "HEAD")
	if err != nil || c.SHA != sha || !c.Dirty || !strings.Contains(c.Summary, "add Dockerfile") {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][2]string{{"../etc", "HEAD"}, {"/abs", "HEAD"}, {"api", "--upload-pack=x"}, {"api", "a b"}, {"a/./b", "HEAD"}} {
		if _, err := x.ResolveCommit(bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := x.ResolveCommit("api", "nope"); err == nil {
		t.Error("unknown ref accepted")
	}

	sr := streamRuntime{recRuntime: rt, data: mkTar(t, tarEntry{name: "Dockerfile", body: "FROM alpine\n"})}
	x.RT = sr
	dst := t.TempDir()
	if err := x.ExportCommit("api", sha, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "Dockerfile")); string(b) != "FROM alpine\n" {
		t.Errorf("exported: %q", b)
	}
	x.RT = streamRuntime{recRuntime: rt, data: mkTar(t, tarEntry{name: "../x", body: "x"})}
	if err := x.ExportCommit("api", sha, t.TempDir()); err == nil || !strings.Contains(err.Error(), "outside the context") {
		t.Errorf("unsafe archive: %v", err)
	}
	x.RT = streamRuntime{recRuntime: rt, err: errors.New("podman exec: boom")}
	if err := x.ExportCommit("api", sha, t.TempDir()); err == nil {
		t.Error("a failed git archive must fail the export")
	}
}
