package main

import (
	"fmt"
	"regexp"
	"strings"

	"example.com/secure-executor/internal/ws"
)

// helpSection is one group of «ws help». A line naming a command of «commands» uses that command's own usage text, so
// the help never drifts from what the command accepts.
type helpSection struct {
	title string
	lines []string // "@name" = usage of commands[name]; otherwise literal text
}

var helpSections = []helpSection{
	{"Projects (one workspace per project, from the manifest in its repository)", []string{
		"@manifest",
		"@project",
		"@secret",
	}},
	{"Daily use", []string{
		"@claude",
		"@shell",
		"@cp",
		"@status",
		"@start",
		"@recreate",
		"@domain",
		"@check",
		"@logs",
	}},
	{"Approvals and connections (executor)", []string{
		"@pending",
		"@approve",
		"@reconcile",
		"@tf",
		"@image",
		"@conn",
		"@grant",
		"@admin",
		"@ctl",
	}},
	{"Installation", []string{
		"@doctor",
		"@init",
		"@upgrade",
		"@pull",
		"@build",
		"@completion",
		"@version",
	}},
}

// helpFooter says how a project starts (ws.StartSteps, the same text that
// «ws manifest init» prints).
func helpFooter() string {
	var b strings.Builder
	b.WriteString("Start a project (from its local clone):\n")
	b.WriteString("  0. ws manifest init [DIR…]\n     writes " + ws.ManifestFile + " from the clones' «origin»\n")
	for _, l := range strings.Split(strings.TrimRight(ws.StartSteps("PROJECT", ws.ManifestFile, "OWNER/REPO"), "\n"), "\n") {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

func helpText() string {
	var b strings.Builder
	b.WriteString("usage: ws COMMAND [ARGS…]\n")
	for _, s := range helpSections {
		fmt.Fprintf(&b, "\n%s\n", s.title)
		for _, l := range s.lines {
			if name, ok := strings.CutPrefix(l, "@"); ok {
				l = commands[name].usage
			}
			for _, part := range strings.Split(l, "\n") { // a usage may hold several commands, one per line
				writeHelpLine(&b, strings.TrimSpace(part))
			}
		}
	}
	b.WriteString("\n" + helpFooter())
	return b.String()
}

const helpColumn = 32 // descriptions start here

var helpGapRe = regexp.MustCompile(`\s{2,}`)

// writeHelpLine prints "synopsis  description" with the description in a fixed column (on the next line when the
// synopsis is too long).
func writeHelpLine(b *strings.Builder, line string) {
	syn, desc := line, ""
	if loc := helpGapRe.FindStringIndex(line); loc != nil {
		syn, desc = line[:loc[0]], line[loc[1]:]
	}
	switch {
	case desc == "":
		fmt.Fprintf(b, "  %s\n", syn)
	case len([]rune(syn)) <= helpColumn-4:
		fmt.Fprintf(b, "  %-*s%s\n", helpColumn-2, syn, desc) // the width counts runes
	default:
		fmt.Fprintf(b, "  %s\n  %*s%s\n", syn, helpColumn-2, "", desc)
	}
}
