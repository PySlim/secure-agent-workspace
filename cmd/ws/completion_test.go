package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func completionScript(t *testing.T, shell string) string {
	t.Helper()
	var out bytes.Buffer
	if err := runCompletion([]string{shell}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestCompletionHasEveryCommand(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		_, l, _ := strings.Cut(completionScript(t, shell), `"1 "*) ws_words="`)
		l, _, _ = strings.Cut(l, `"`)
		offered := strings.Fields(l)
		for name := range commands {
			if !slices.Contains(offered, name) {
				t.Errorf("%s: command %q is not completed", shell, name)
			}
		}
		for _, name := range offered {
			if _, ok := commands[name]; !ok && name != "help" {
				t.Errorf("%s: %q is not a command", shell, name)
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range completions {
		cmd, sub, _ := strings.Cut(c.on, " ")
		if seen[c.on] {
			t.Errorf("%q is twice", c.on)
		}
		seen[c.on] = true
		if c.rest != "" && c.first == "" {
			t.Errorf("%q: rest without first would also complete the first argument", c.on)
		}
		if sub != "" && !seen[cmd] {
			t.Errorf("%q has no entry for %q", c.on, cmd)
		}
	}
}

func TestCompletionUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"fish"}, {"bash", "x"}} {
		if err := runCompletion(args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "usage: ws completion") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestCompletionProjects(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WS_CONFIG", filepath.Join(dir, "config"))
	names := func() string {
		var out bytes.Buffer
		if err := runCompletion([]string{"projects"}, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := names(); got != "" {
		t.Errorf("without a configuration: %q", got)
	}
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("config", "WS_EXECUTOR=container\n")
	write("projects.json", `{"projects":[{"name":"acme"},{"name":"$(id)"},{"name":"beta-2"}]}`)
	if got := names(); got != "acme\nbeta-2\n" {
		t.Errorf("projects: %q", got)
	}
}

// The scripts run in the real shells, with a fake «ws» that knows two projects.
func TestCompletionInShells(t *testing.T) {
	drivers := map[string]string{
		"bash": `. "$1"; shift; compopt() { echo FILES; }; COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1)); _ws; printf '%s\n' "${COMPREPLY[@]}"`,
		"zsh": `compdef() { }; . "$1"; shift; _files() { echo FILES; }
			compadd() { shift; local w; for w in "$@"; do [[ "$w" == "${words[CURRENT]}"* ]] && echo "$w"; done; }
			words=("$@"); CURRENT=$#; _ws`,
	}
	for shell, driver := range drivers {
		t.Run(shell, func(t *testing.T) {
			bin, err := exec.LookPath(shell)
			if err != nil {
				t.Skip(shell + " is not installed")
			}
			dir := t.TempDir()
			script := filepath.Join(dir, "script")
			fake := "#!/bin/sh\n[ \"$*\" = 'completion projects' ] && printf 'acme\\nbeta\\n'\n"
			if err := os.WriteFile(filepath.Join(dir, "ws"), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(script, []byte(completionScript(t, shell)), 0o600); err != nil {
				t.Fatal(err)
			}
			for line, want := range map[string]string{ // the last word is the one being completed
				"ws re":                            "reconcile recreate reject restart revoke",
				"ws project ":                      "add list plan recreate rm stop",
				"ws project r":                     "recreate rm",
				"ws project rm ":                   "acme beta",
				"ws project rm acme ":              "--volumes",
				"ws project add --file ":           "FILES",
				"ws claude ":                       "acme beta",
				"ws claude b":                      "beta",
				"ws claude acme ":                  "",
				"ws logs e":                        "egress executor",
				"ws cp ":                           "--from FILES acme beta",
				"ws cp acme ":                      "--from FILES",
				"ws secret github a":               "acme",
				"ws upgrade --check --y":           "--yes",
				"ws image build acme r --o":        "--offline",
				"ws image build a b c d e f g --t": "--tag",
				"ws status ":                       "",
				"ws nope ":                         "",
			} {
				args := []string{"-c", driver, shell, script}
				if shell == "zsh" {
					args = append([]string{"-f"}, args...)
				}
				cmd := exec.Command(bin, append(args, strings.Split(line, " ")...)...)
				cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%q: %v\n%s", line, err, out)
				}
				got := strings.Fields(string(out))
				slices.Sort(got)
				if strings.Join(got, " ") != want {
					t.Errorf("%q: %q, want %q", line, got, want)
				}
			}
		})
	}
}
