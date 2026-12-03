package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/ws"
)

func gitRepo(t *testing.T, dir, remote string) {
	t.Helper()
	cmds := [][]string{{"init", "-q", dir}}
	if remote != "" {
		cmds = append(cmds, []string{"-C", dir, "remote", "add", "origin", remote})
	}
	for _, args := range cmds {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func TestManifestInit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	back, front, bare := filepath.Join(tmp, "acme-backend"), filepath.Join(tmp, "acme-front"), filepath.Join(tmp, "bare")
	gitRepo(t, back, "git@github.com:acme-org/acme-backend.git")
	gitRepo(t, front, "https://x-access-token:s3cr3t@github.com/acme-org/acme-front.git")
	gitRepo(t, bare, "")
	if err := os.MkdirAll(filepath.Join(back, "src"), 0o755); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	// A subdirectory of the main repository: the file goes to its root; a repeated repo is listed once.
	if err := runManifestInit([]string{filepath.Join(back, "src"), front, back}, &out); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(back, ws.ManifestFile)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := ws.ParseManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.Project != "acme" || strings.Join(m.Repos, ",") != "acme-org/acme-backend,acme-org/acme-front" {
		t.Errorf("project %q repos %v", m.Project, m.Repos)
	}
	if bytes.Contains(data, []byte("s3cr3t")) || strings.Contains(out.String(), "s3cr3t") {
		t.Error("credentials from the remote leaked")
	}

	// It never replaces an existing manifest without --force.
	if err := runManifestInit([]string{back}, &out); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("existing file: err = %v", err)
	}
	if err := runManifestInit([]string{"--force", "--project", "shop", back}, &out); err != nil {
		t.Fatal(err)
	}
	if data, _ = os.ReadFile(file); !bytes.Contains(data, []byte("project: shop\n")) {
		t.Error("--force --project did not rewrite the file")
	}

	for name, args := range map[string][]string{
		"no origin":   {bare},
		"not git":     {tmp},
		"bad project": {"--force", "--project", "Bad_Name", back},
		"bad flag":    {"--nope"},
	} {
		if err := runManifestInit(args, &out); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
