package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The command an operator runs to review and approve operations. In a native install that is
// «sudo secure-exec-admin»; a launcher that runs the executor in a container (secure-agent-workspace) installs a
// secure-exec.conf next to this binary, in a directory the agent can only read, naming its own command
// (e.g. «ws admin»). The value is only shown as a hint: it is never executed.

const (
	defaultAdminCmd = "sudo secure-exec-admin"
	confName        = "secure-exec.conf"
)

var adminCmdRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$`)

// confDir is where secure-exec.conf is looked for ("" = next to the executable); tests override it.
var confDir = ""

func adminCmd() string {
	dir := confDir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return defaultAdminCmd
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return defaultAdminCmd
		}
		dir = filepath.Dir(exe)
	}
	f, err := os.Open(filepath.Join(dir, confName))
	if err != nil {
		return defaultAdminCmd
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok && strings.TrimSpace(k) == "admin_command" {
			if v = strings.TrimSpace(v); adminCmdRe.MatchString(v) {
				return v
			}
			return defaultAdminCmd
		}
	}
	return defaultAdminCmd
}
