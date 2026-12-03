// Package ws implements the secure-agent-workspace launcher: configuration, container runtime access and the commands
// built on them. The command-line front end lives in cmd/ws.
package ws

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Executor modes.
const (
	ExecutorContainer = "container"
	ExecutorHost      = "host"
	ExecutorNone      = "none"
)

// Config is the developer's launcher configuration (~/.config/claude-ws/config), written by «ws init» as KEY=VALUE
// lines quoted as bash words (the format of the earlier bash launcher, so existing files keep working).
type Config struct {
	Path string

	Name           string // WS_NAME: prefix of containers, volumes and networks
	Image          string // WS_IMAGE
	ClaudeVersion  string // WS_CLAUDE_VERSION
	Executor       string // WS_EXECUTOR: container | host | none
	SecexSrc       string // WS_SECEX_SRC: monorepo path or URL (container mode)
	SecexRef       string // WS_SECEX_REF
	SkillsDir      string // WS_SKILLS_DIR
	Skills         []string
	GitName        string
	GitEmail       string
	Memory         string
	Pids           string
	ExtraDomains   []string
	SecureExecPath string // WS_SECURE_EXEC: only to recognise old host-mode configurations
	// AWSAccessKeyID: id of the access key of this developer's executor IAM user (WS_AWS_ACCESS_KEY_ID; not a secret).
	AWSAccessKeyID string
}

// Derived resource names (each project's are in projects.go).
func (c *Config) ExecutorContainer() string { return c.Name + "-executor" }
func (c *Config) EgressContainer() string   { return c.Name + "-egress" }

// DefaultConfigPath is $WS_CONFIG, else $XDG_CONFIG_HOME/claude-ws/config, else ~/.config/….
func DefaultConfigPath() (string, error) {
	if p := os.Getenv("WS_CONFIG"); p != "" {
		return p, nil
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "claude-ws", "config"), nil
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	memoryRe = regexp.MustCompile(`^[0-9]+[bkmgBKMG]$`)
	keyRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

// ErrNoConfig is returned when the configuration file does not exist.
var ErrNoConfig = errors.New("no configuration")

// LoadConfig reads and validates the configuration file. It never executes it: values are parsed as bash words and
// anything that would need the shell (expansions, substitutions, unknown syntax) is rejected.
func LoadConfig(path string) (*Config, error) {
	vals, err := readConfigValues(path)
	if err != nil {
		return nil, err
	}
	return configFrom(path, vals)
}

// readConfigValues parses the KEY=VALUE lines of the configuration file without validating them.
func readConfigValues(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s (run «ws init»)", ErrNoConfig, path)
		}
		return nil, err
	}
	defer f.Close()
	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !keyRe.MatchString(k) {
			return nil, fmt.Errorf("%s:%d: expected KEY=VALUE", path, n)
		}
		w, err := unquoteBashWord(v)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %s: %w", path, n, k, err)
		}
		vals[k] = w
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return vals, nil
}

func configFrom(path string, v map[string]string) (*Config, error) {
	get := func(k, def string) string {
		if s, ok := v[k]; ok && s != "" {
			return s
		}
		return def
	}
	home, _ := os.UserHomeDir()
	c := &Config{
		Path:           path,
		Name:           get("WS_NAME", "claude-ws"),
		ClaudeVersion:  get("WS_CLAUDE_VERSION", "latest"),
		SecexSrc:       v["WS_SECEX_SRC"],
		SecexRef:       get("WS_SECEX_REF", "HEAD"),
		SkillsDir:      get("WS_SKILLS_DIR", filepath.Join(home, ".claude", "skills")),
		Skills:         strings.Fields(v["WS_SKILLS"]),
		GitName:        v["WS_GIT_NAME"],
		GitEmail:       v["WS_GIT_EMAIL"],
		Memory:         get("WS_MEMORY", "8g"),
		Pids:           get("WS_PIDS", "4096"),
		ExtraDomains:   strings.Fields(v["WS_EXTRA_DOMAINS"]),
		SecureExecPath: v["WS_SECURE_EXEC"],
		AWSAccessKeyID: get("WS_AWS_ACCESS_KEY_ID", os.Getenv("WS_AWS_ACCESS_KEY_ID")),
	}
	c.Image = get("WS_IMAGE", "localhost/"+c.Name+":latest")
	c.Executor = v["WS_EXECUTOR"]
	if c.Executor == "" { // configurations older than WS_EXECUTOR
		c.Executor = ExecutorNone
		if c.SecureExecPath != "" {
			c.Executor = ExecutorHost
		}
	}
	switch c.Executor {
	case ExecutorContainer, ExecutorHost, ExecutorNone:
	default:
		return nil, fmt.Errorf("WS_EXECUTOR %q: expected container, host or none", c.Executor)
	}
	if !nameRe.MatchString(c.Name) {
		return nil, fmt.Errorf("WS_NAME %q is not valid", c.Name)
	}
	if !memoryRe.MatchString(c.Memory) {
		return nil, fmt.Errorf("WS_MEMORY %q: use a unit, e.g. 8g (without one Podman reads bytes)", c.Memory)
	}
	return c, nil
}

// unquoteBashWord decodes one bash word as written by printf %q or by hand: plain text, backslash escapes,
// '…' and "…" without expansions. $, backticks and $'…' are rejected rather than guessed.
func unquoteBashWord(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '\\':
			if i+1 >= len(s) {
				return "", errors.New("trailing backslash")
			}
			i++
			b.WriteByte(s[i])
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", errors.New("unterminated single quote")
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 1
		case '"':
			i++
			for ; i < len(s) && s[i] != '"'; i++ {
				switch s[i] {
				case '$', '`':
					return "", errors.New("shell expansion inside double quotes is not supported")
				case '\\':
					if i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
						i++
					}
				}
				b.WriteByte(s[i])
			}
			if i >= len(s) {
				return "", errors.New("unterminated double quote")
			}
		case '$', '`', ';', '&', '|', '<', '>', '(', ')':
			return "", fmt.Errorf("shell syntax %q is not supported in the configuration", ch)
		case ' ', '\t':
			return "", errors.New("unquoted space: quote the value")
		default:
			b.WriteByte(ch)
		}
	}
	return b.String(), nil
}
