package ws

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initEnv(t *testing.T, answers string, ask bool) (InitEnv, *strings.Builder) {
	t.Helper()
	home := t.TempDir()
	for _, s := range []string{"mine", "db", ".trash"} { // db ships in the image; hidden directories are skipped
		os.MkdirAll(filepath.Join(home, ".claude", "skills", s), 0o755)
		os.WriteFile(filepath.Join(home, ".claude", "skills", s, "SKILL.md"), []byte("x"), 0o644)
	}
	os.MkdirAll(filepath.Join(home, ".claude", "skills", "nofile"), 0o755)
	var out strings.Builder
	return InitEnv{
		Path: filepath.Join(home, ".config", "claude-ws", "config"), In: strings.NewReader(answers), Out: &out, Ask: ask, Home: home,
		GitConfig: func(k string) string {
			return map[string]string{"user.name": "Ana O'Dev", "user.email": "ana@example.com"}[k]
		},
	}, &out
}

func TestInitDefaults(t *testing.T) {
	e, _ := initEnv(t, "", false)
	c, err := Init(e)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "claude-ws" || c.Executor != ExecutorContainer || c.GitName != "Ana O'Dev" || c.Memory != "8g" ||
		c.Pids != "4096" || strings.Join(c.Skills, " ") != "mine" || c.Image != "localhost/claude-ws:latest" {
		t.Errorf("defaults: %+v", c)
	}
	fi, err := os.Stat(e.Path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the configuration must be private: %v %v", fi.Mode(), err)
	}
}

func TestInitKeepsValuesAndDropsRetiredKeys(t *testing.T) {
	e, _ := initEnv(t, "", false)
	os.MkdirAll(filepath.Dir(e.Path), 0o700)
	os.WriteFile(e.Path, []byte(`WS_NAME=dev
WS_IMAGE=localhost/dev:latest
WS_EXECUTOR=host
WS_SECURE_EXEC=/usr/local/bin/secure-exec
WS_IDENTITY=cws-ana
WS_HOST_UID=101000
WS_REPOS='acme/api acme/web'
WS_SECEX_SRC=/src/secure-executor
WS_SKILLS=''
WS_MEMORY=16g
WS_EXTRA_DOMAINS='a.example.com b.example.com'
WS_AWS_ACCESS_KEY_ID=AKIAEXAMPLE
WS_CUSTOM=kept
`), 0o600)
	c, err := Init(e)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "dev" || c.Executor != ExecutorContainer || c.SecexSrc != "/src/secure-executor" || c.Memory != "16g" ||
		strings.Join(c.ExtraDomains, " ") != "a.example.com b.example.com" || c.AWSAccessKeyID != "AKIAEXAMPLE" {
		t.Errorf("previous values must be the defaults (host mode → container): %+v", c)
	}
	data, _ := os.ReadFile(e.Path)
	s := string(data)
	for _, gone := range []string{"WS_SECURE_EXEC", "WS_IDENTITY", "WS_HOST_UID", "WS_REPOS", "WS_SECEX_REF"} {
		if strings.Contains(s, gone) {
			t.Errorf("%s must be dropped:\n%s", gone, s)
		}
	}
	if !strings.Contains(s, "WS_CUSTOM=kept\n") || !strings.Contains(s, "WS_SKILLS=''\n") {
		t.Errorf("keys added by hand are kept, an empty answer stays empty:\n%s", s)
	}
}

func TestInitAnswers(t *testing.T) {
	// name, mode, skills, git name, git email, memory, pids, domains
	e, out := initEnv(t, "team2\nnone\n-\nBob\nbob@example.com\n12\n\napi.example.com\n", true)
	c, err := Init(e)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "team2" || c.Executor != ExecutorNone || c.GitName != "Bob" || c.Memory != "12g" || c.Pids != "4096" ||
		c.Image != "localhost/team2:latest" || strings.Join(c.ExtraDomains, ",") != "api.example.com" || len(c.Skills) != 0 {
		t.Errorf("answers: %+v", c)
	}
	if !strings.Contains(out.String(), "Executor mode [container]: ") {
		t.Errorf("questions show their default:\n%s", out.String())
	}
	for _, bad := range []string{"Bad Name\n", "x\nhost\n", "x\n\n\n\n\n8 GB\n"} {
		e, _ := initEnv(t, bad, true)
		if _, err := Init(e); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestQuoteBashWordRoundTrip(t *testing.T) {
	for _, v := range []string{"", "plain", "two words", "it's", `a"b`, "$(touch x)", "a\\b"} {
		got, err := unquoteBashWord(quoteBashWord(v))
		if err != nil || got != v {
			t.Errorf("%q → %q → %q %v", v, quoteBashWord(v), got, err)
		}
	}
}

func TestDefaultMemory(t *testing.T) {
	const gib = 1 << 30
	for total, want := range map[int64]string{0: "8g", 3 * gib: "2g", 8 * gib: "4g", 7984263168: "3g", 16 * gib: "8g", 64 * gib: "8g"} {
		if got := DefaultMemory(total); got != want {
			t.Errorf("DefaultMemory(%d) = %s, want %s", total, got, want)
		}
	}
}

func TestInitExplainsSkillsOnlyWhenAsking(t *testing.T) {
	e, out := initEnv(t, strings.Repeat("\n", 20), true)
	if _, err := Init(e); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	hint, q := strings.Index(s, "A skill is a folder with a SKILL.md"), strings.Index(s, "Extra skills from")
	if hint < 0 || q < 0 || hint > q {
		t.Errorf("the skill hint must come right before the question:\n%s", s)
	}
	e, out = initEnv(t, "", false)
	if _, err := Init(e); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "A skill is") {
		t.Errorf("nothing is asked with --yes, so nothing is explained:\n%s", out.String())
	}
}
