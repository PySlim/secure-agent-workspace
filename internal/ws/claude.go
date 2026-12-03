package ws

import (
	"fmt"
	"regexp"
	"strings"
)

// Claude Code is Anthropic's software, published for each user to install: it is not baked into the workspace image.
// EnsureClaude installs it in the project's home volume (~/.local, NPM_CONFIG_PREFIX) the first time «ws claude»
// opens the workspace, as the agent and through the egress proxy (registry.npmjs.org). With WS_CLAUDE_VERSION=latest
// (the default) or stable it then updates itself; a fixed version is reinstalled when it differs and does not update.

const claudePackage = "@anthropic-ai/claude-code"

var claudeVersionRe = regexp.MustCompile(`^(latest|stable|[0-9]+\.[0-9]+\.[0-9]+)$`)

// ClaudePinned says whether WS_CLAUDE_VERSION names a fixed version.
func ClaudePinned(v string) bool { return v != "latest" && v != "stable" && v != "" }

// ClaudeInstallArgs is the npm command run in the workspace. npm blocks install scripts by default; only Claude
// Code's is allowed (it links the platform's native binary).
func ClaudeInstallArgs(version string) []string {
	return []string{"npm", "install", "-g", "--no-fund", "--no-audit", "--allow-scripts=" + claudePackage, claudePackage + "@" + version}
}

// EnsureClaude installs Claude Code in the workspace of x.Project when it is missing (or another version is pinned).
func (x *Executor) EnsureClaude() error {
	v := x.Cfg.ClaudeVersion
	if v == "" {
		v = "latest"
	}
	if !claudeVersionRe.MatchString(v) {
		return fmt.Errorf("WS_CLAUDE_VERSION=%q: use latest, stable or a version such as 2.1.0", v)
	}
	out, err := x.RT.Output("exec", "--user", x.wsUser(), x.wsContainer(), "claude", "--version")
	have := ""
	if f := strings.Fields(out); err == nil && len(f) > 0 {
		have = f[0]
	}
	if have != "" && (!ClaudePinned(v) || have == v) {
		return nil
	}
	if have == "" {
		fmt.Fprintf(x.Out, "· installing Claude Code (%s@%s, from npm) in this project's workspace: once, then it updates itself\n", claudePackage, v)
	} else {
		fmt.Fprintf(x.Out, "· Claude Code %s → %s (WS_CLAUDE_VERSION)\n", have, v)
	}
	if err := x.RT.Interactive(append([]string{"exec", "--user", x.wsUser(), "--workdir", "/home/claude", x.wsContainer()}, ClaudeInstallArgs(v)...)...); err != nil {
		return fmt.Errorf("installing Claude Code: %v (is registry.npmjs.org reachable? «ws doctor»)", err)
	}
	return nil
}
