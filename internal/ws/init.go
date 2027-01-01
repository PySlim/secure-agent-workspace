package ws

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// InitEnv is what «ws init» needs from the machine; tests use a fake.
type InitEnv struct {
	Path      string    // configuration file to write
	In        io.Reader // answers, one per line
	Out       io.Writer
	Ask       bool // false (--yes, or no terminal): every question takes its default
	Home      string
	GitConfig func(key string) string // «git config --global KEY», "" when unset
	MemTotal  int64                   // memory Podman sees, in bytes (its podman machine on macOS and Windows); 0 if unknown
}

// DefaultMemory is the per-workspace memory limit «ws init» proposes: 8g, or half the memory Podman sees when that
// is less (a limit above it means nothing), and never below 2g, which Claude Code and a build need.
func DefaultMemory(total int64) string {
	const gib = 1 << 30
	if total <= 0 {
		return "8g"
	}
	return fmt.Sprintf("%dg", min(8, max(2, total/2/gib)))
}

// configKeys is the order «ws init» writes the configuration in. Keys of retired features are dropped; any other key
// a person added by hand is kept after these.
var configKeys = []string{
	"WS_NAME", "WS_IMAGE", "WS_CLAUDE_VERSION", "WS_EXECUTOR", "WS_SECEX_SRC", "WS_SECEX_REF", "WS_SKILLS_DIR",
	"WS_SKILLS", "WS_GIT_NAME", "WS_GIT_EMAIL", "WS_MEMORY", "WS_PIDS", "WS_EXTRA_DOMAINS", "WS_AWS_ACCESS_KEY_ID",
}

var retiredKeys = map[string]bool{"WS_IDENTITY": true, "WS_HOST_UID": true, "WS_HOST_GID": true, "WS_SECURE_EXEC": true, "WS_REPOS": true}

var pidsRe = regexp.MustCompile(`^[0-9]+$`)

// Init asks for the configuration (the current values, or detected ones, are the defaults) and writes it.
func Init(e InitEnv) (*Config, error) {
	prev, err := readConfigValues(e.Path)
	if errors.Is(err, ErrNoConfig) {
		prev, err = map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Path, err)
	}
	in := bufio.NewReader(e.In)
	ask := func(q, def string) string {
		if !e.Ask {
			return def
		}
		fmt.Fprintf(e.Out, "%s [%s]: ", q, def)
		line, err := in.ReadString('\n')
		switch line = strings.TrimSpace(line); {
		case line == "" || err != nil && line == "":
			return def
		case line == "-":
			return ""
		}
		return line
	}
	if e.Ask {
		fmt.Fprintln(e.Out, "Enter keeps the value in brackets; «-» leaves it empty.")
	}
	or := func(v, def string) string {
		if v != "" {
			return v
		}
		return def
	}
	v := map[string]string{}
	for k, val := range prev {
		if !retiredKeys[k] {
			v[k] = val
		}
	}

	name := ask("Environment name (prefix of containers, volumes and networks)", or(prev["WS_NAME"], "claude-ws"))
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid name %q (lowercase letters, digits, «_.-»)", name)
	}
	if img := prev["WS_IMAGE"]; img == "" || img == "localhost/"+or(prev["WS_NAME"], "claude-ws")+":latest" {
		v["WS_IMAGE"] = "localhost/" + name + ":latest"
	}
	v["WS_NAME"] = name

	fmt.Fprintln(e.Out, "\nCredential executor (secure-executor):\n"+
		"  container  in a container of its own, without root (recommended)\n"+
		"  none       no access to databases or cloud services")
	mode := prev["WS_EXECUTOR"]
	if mode != ExecutorNone {
		mode = ExecutorContainer // also for the retired host mode
	}
	mode = ask("Executor mode", mode)
	if mode != ExecutorContainer && mode != ExecutorNone {
		return nil, fmt.Errorf("invalid executor mode %q (container or none)", mode)
	}
	v["WS_EXECUTOR"] = mode

	skillsDir := or(prev["WS_SKILLS_DIR"], filepath.Join(e.Home, ".claude", "skills"))
	v["WS_SKILLS_DIR"] = skillsDir
	fmt.Fprintln(e.Out)
	skills, ok := prev["WS_SKILLS"] // an empty value is a choice: no extra skills
	if !ok {
		skills = strings.Join(detectSkills(skillsDir), " ")
	}
	if e.Ask { // people new to Claude Code do not know what a skill is, nor whether to answer anything
		fmt.Fprintln(e.Out, "A skill is a folder with a SKILL.md that teaches Claude Code a task. Press Enter to keep the suggestion (fine for most people).")
	}
	v["WS_SKILLS"] = ask("Extra skills from "+skillsDir+" to mount (db, logbook, aws and mail ship in the image)", skills)
	// The defaults come from this machine's «git config --global»: say so, or they read like fixed personal data.
	gitAsk := func(key, gitKey, q string) string {
		if prev[key] != "" {
			return ask(q, prev[key])
		}
		def := e.GitConfig(gitKey)
		if def != "" {
			q += " (default from your git config --global)"
		}
		return ask(q, def)
	}
	v["WS_GIT_NAME"] = gitAsk("WS_GIT_NAME", "user.name", "git user.name the agent commits with")
	v["WS_GIT_EMAIL"] = gitAsk("WS_GIT_EMAIL", "user.email", "git user.email the agent commits with")
	mem := ask("Memory limit per workspace (e.g. 8g, 4096m)", or(prev["WS_MEMORY"], DefaultMemory(e.MemTotal)))
	if pidsRe.MatchString(mem) {
		mem += "g" // without a unit podman would read bytes
	}
	if !memoryRe.MatchString(mem) {
		return nil, fmt.Errorf("invalid memory %q (e.g. 8g or 4096m)", mem)
	}
	v["WS_MEMORY"] = mem
	pids := ask("Process limit per workspace", or(prev["WS_PIDS"], "4096"))
	if !pidsRe.MatchString(pids) {
		return nil, fmt.Errorf("invalid process limit %q", pids)
	}
	v["WS_PIDS"] = pids
	v["WS_EXTRA_DOMAINS"] = ask("Extra domains the workspaces may reach (space separated)", prev["WS_EXTRA_DOMAINS"])
	v["WS_CLAUDE_VERSION"] = or(prev["WS_CLAUDE_VERSION"], "latest")

	if err := WriteConfig(e.Path, v); err != nil {
		return nil, err
	}
	return LoadConfig(e.Path)
}

// SetConfigValue sets one key of the configuration file and keeps the rest (used for settings asked on first use).
func SetConfigValue(path, key, val string) error {
	v, err := readConfigValues(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	v[key] = val
	return WriteConfig(path, v)
}

// detectSkills lists the visible directories of dir holding a SKILL.md, except those shipped in the image.
func detectSkills(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range ents {
		n := d.Name()
		if strings.HasPrefix(n, ".") || BuiltinSkills[n] {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, n, "SKILL.md")); err == nil && fi.Mode().IsRegular() {
			out = append(out, n)
		}
	}
	return out
}

var plainWordRe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// quoteBashWord writes a value LoadConfig (and bash) read back unchanged.
func quoteBashWord(s string) string {
	if plainWordRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteConfig writes the configuration (only the owner can read it: it names the developer's AWS key id and paths),
// replacing the file atomically. Empty values of optional keys are left out.
func WriteConfig(path string, v map[string]string) error {
	var b strings.Builder
	b.WriteString("# secure-agent-workspace configuration (written by «ws init»; it may be edited by hand).\n" +
		"# After changing it: «ws recreate» (volumes are kept). Domains: «ws domain add|rm» (no recreate needed).\n")
	seen := map[string]bool{}
	for _, k := range configKeys {
		seen[k] = true
		val, ok := v[k]
		if !ok || (val == "" && (k == "WS_SECEX_SRC" || k == "WS_SECEX_REF" || k == "WS_AWS_ACCESS_KEY_ID")) {
			continue
		}
		fmt.Fprintf(&b, "%s=%s\n", k, quoteBashWord(val))
	}
	var extra []string
	for k := range v {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		fmt.Fprintf(&b, "%s=%s\n", k, quoteBashWord(v[k]))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
