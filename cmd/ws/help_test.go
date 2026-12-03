package main

import (
	"bytes"
	"strings"
	"testing"
)

// helpedCommands returns the first word of every command line in «ws help».
func helpedCommands() map[string]bool {
	seen := map[string]bool{}
	for _, l := range strings.Split(helpText(), "\n") {
		if !strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "   ") {
			continue
		}
		for _, alt := range strings.Split(strings.TrimSpace(l), " | ") { // "start | stop | restart"
			seen[strings.Fields(alt)[0]] = true
		}
	}
	return seen
}

func TestHelpListsEveryCommand(t *testing.T) {
	seen := helpedCommands()
	for name := range commands {
		if !seen[name] {
			t.Errorf("Go command %q is missing from «ws help»", name)
		}
	}
}

// Retired commands (host-setup, clone) are unknown, like any typo.
func TestRetiredCommandsAreUnknown(t *testing.T) {
	for _, name := range []string{"host-setup", "clone", "nope"} {
		var out, errb bytes.Buffer
		if code := run([]string{name}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "unknown command") {
			t.Errorf("%s: %d %q", name, code, errb.String())
		}
	}
}

func TestHelpEntryPoints(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"-h"}, {"--help"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "usage: ws COMMAND") || errb.Len() > 0 {
			t.Errorf("run(%v) = %d, stdout %q, stderr %q", args, code, out.String()[:min(40, out.Len())], errb.String())
		}
	}
}
