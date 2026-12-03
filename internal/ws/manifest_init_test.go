package ws

import (
	"strings"
	"testing"
)

func TestRepoFromRemote(t *testing.T) {
	ok := map[string]string{
		"git@github.com:acme-org/acme-backend.git":                   "acme-org/acme-backend",
		"git@github.com:acme-org/acme-backend":                       "acme-org/acme-backend",
		"https://github.com/acme-org/acme-backend.git":               "acme-org/acme-backend",
		"https://github.com/acme-org/acme-backend/":                  "acme-org/acme-backend",
		"https://x-access-token:secret@github.com/acme-org/acme.git": "acme-org/acme",
		"ssh://git@github.com/acme-org/acme-backend.git":             "acme-org/acme-backend",
		"ssh://git@GitHub.com:22/acme-org/acme-backend.git":          "acme-org/acme-backend",
		"git@gitlab.com:acme-org/acme-backend.git":                   "https://gitlab.com/acme-org/acme-backend",
		"https://oauth2:tok@gitlab.example.com/group/sub/acme.git":   "https://gitlab.example.com/group/sub/acme",
		"  https://github.com/acme-org/acme-front.git\n":             "acme-org/acme-front",
	}
	for in, want := range ok {
		got, err := RepoFromRemote(in)
		if err != nil || got != want {
			t.Errorf("RepoFromRemote(%q) = %q, %v; want %q", in, got, err, want)
		}
		if strings.Contains(got, "secret") || strings.Contains(got, "tok") {
			t.Errorf("RepoFromRemote(%q) leaked credentials: %q", in, got)
		}
	}
	for _, in := range []string{"", "/home/me/acme.git", "file:///srv/acme.git", "https://github.com/", "git@github.com:"} {
		if got, err := RepoFromRemote(in); err == nil {
			t.Errorf("RepoFromRemote(%q) = %q, want an error", in, got)
		}
	}
}

func TestProjectFromRepo(t *testing.T) {
	cases := map[string]string{
		"acme-org/acme-backend":             "acme",
		"acme-org/acme_front":               "acme",
		"acme-org/Acme_Project_Docs":        "acme-project",
		"acme-org/Billing":                  "billing",
		"https://gitlab.com/group/acme-api": "acme",
		"acme-org/backend":                  "backend",
		"acme-org/x":                        "",
		"acme-org/9lives":                   "",
	}
	for in, want := range cases {
		if got := ProjectFromRepo(in); got != want {
			t.Errorf("ProjectFromRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderManifest(t *testing.T) {
	out, err := RenderManifest("acme-shop", []string{"acme-org/acme-shop-backend", "https://gitlab.com/acme/web"})
	if err != nil {
		t.Fatal(err)
	}
	m, conns, err := ParseManifest(out)
	if err != nil {
		t.Fatalf("rendered manifest does not parse: %v\n%s", err, out)
	}
	if m.Project != "acme-shop" || len(m.Repos) != 2 || len(conns) != 0 {
		t.Errorf("got project %q repos %v conns %d", m.Project, m.Repos, len(conns))
	}
	// The commented examples become a valid manifest when uncommented, also with the longest project name.
	for _, project := range []string{"acme-shop", "a-very-long-project-name-of-32ch"} {
		out, err := RenderManifest(project, []string{"acme-org/acme"})
		if err != nil {
			t.Fatal(err)
		}
		if _, conns, err := ParseManifest(uncommentExamples(out)); err != nil || len(conns) != 2 {
			t.Errorf("%s: uncommented examples: %d connections, %v", project, len(conns), err)
		}
	}
	if _, err := RenderManifest("Bad_Name", []string{"a/b"}); err == nil {
		t.Error("invalid project accepted")
	}
	if _, err := RenderManifest("acme", nil); err == nil {
		t.Error("no repositories accepted")
	}
}

// uncommentExamples replaces «connections: {}» with the commented example block that follows it.
func uncommentExamples(manifest []byte) []byte {
	var b strings.Builder
	inExample := false
	for _, l := range strings.Split(string(manifest), "\n") {
		switch {
		case l == "connections: {}":
			continue
		case l == "# connections:":
			inExample = true
			l = l[2:]
		case inExample && strings.HasPrefix(l, "#   "):
			l = l[2:]
		default:
			inExample = false
		}
		b.WriteString(l + "\n")
	}
	return []byte(b.String())
}
