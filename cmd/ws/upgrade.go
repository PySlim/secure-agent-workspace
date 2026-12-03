package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"example.com/secure-executor/internal/ws"
)

const upgradeUsage = "upgrade [--check] [--yes] [--version V]   install the newest release of ws and its images (asks before cutting open sessions)"

// runUpgrade replaces this binary with a newer release's and hands over to it («upgrade --apply»), so that the
// images and containers are set up by the version that defines them.
func runUpgrade(args []string, stdout, stderr io.Writer) error {
	usage := fmt.Errorf("usage: ws %s", upgradeUsage)
	var check, yes, apply bool
	var target string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--check":
			check = true
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--apply": // second half, run by the new binary
			apply = true
		case a == "--version" && i+1 < len(args):
			target = args[i+1]
			i++
		default:
			return usage
		}
	}
	if apply {
		return applyUpgrade(yes, stdout)
	}
	u, err := newUpgrade(target, stdout)
	if err != nil {
		return err
	}
	v, found, err := u.Find()
	if err != nil {
		return err
	}
	if !found {
		fmt.Fprintf(stdout, "ws %s is the newest release\n", u.Current.Text)
		return nil
	}
	if v.Text == u.Current.Text {
		fmt.Fprintf(stdout, "ws %s is already installed; to set up its images and containers again: ws upgrade --apply\n", v.Text)
		return nil
	}
	if check {
		fmt.Fprintf(stdout, "ws %s is available (you have %s): ws upgrade\n", v.Text, u.Current.Text)
		return nil
	}
	fmt.Fprintf(stdout, "Upgrading ws %s → %s\n", u.Current.Text, v.Text)
	bin, err := u.Install(v)
	if err != nil {
		return err
	}
	next := []string{"upgrade", "--apply"}
	if yes {
		next = append(next, "--yes")
	}
	cmd := exec.Command(bin, next...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the binary is upgraded, but setting up its images failed (%v): fix the cause and run «ws upgrade --apply»", err)
	}
	return nil
}

func newUpgrade(target string, stdout io.Writer) (*ws.Upgrade, error) {
	cur, ok := ws.ParseVersion(version)
	if !ok || ws.ReleaseRepo() == "" {
		return nil, ws.ErrDevBuild
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	goos, goarch := ws.CurrentPlatform()
	return &ws.Upgrade{
		Src:     ws.DefaultReleaseSource(ws.ReleaseRepo(), exec.LookPath),
		Current: cur, Target: target, Exe: exe, GOOS: goos, GOARCH: goarch, Out: stdout,
		RunVersion: func(bin string) (string, error) {
			out, err := exec.Command(bin, "version").Output()
			return string(out), err
		},
	}, nil
}

// applyUpgrade fetches this release's images and recreates the containers with them. The executor and the proxy are
// recreated right away (their state lives in volumes); a workspace in use is recreated only if the person agrees,
// because that cuts its Claude session.
func applyUpgrade(yes bool, stdout io.Writer) error {
	x, ps, err := lifecycle(stdout)
	if errors.Is(err, ws.ErrNoConfig) {
		fmt.Fprintln(stdout, "ws is upgraded; this machine is not set up yet: ws init")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\n== images of ws %s\n", version)
	if err := x.Pull(""); err != nil {
		return err
	}
	plan := x.PlanApply(ps)
	if err := x.RecreateShared(plan.SharedRunning); err != nil {
		return fmt.Errorf("executor and proxy: %v (ws start; ws logs executor)", err)
	}
	if plan.SharedRunning {
		fmt.Fprintln(stdout, "✓ executor and proxy recreated")
	}
	for i := range plan.Stopped {
		p := &plan.Stopped[i]
		if err := x.RemoveWorkspace(p); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "✓ %s: stopped workspace removed; «ws claude %s» creates it with the new image\n", p.Name, p.Name)
	}
	if len(plan.Running) > 0 {
		var names []string
		for _, p := range plan.Running {
			names = append(names, p.Name)
		}
		recreate := yes
		if !yes && isTerminal(os.Stdin) {
			fmt.Fprintf(stdout, "\nWorkspaces in use: %s. Recreating them now cuts their open Claude sessions\n"+
				"(files in /workspace and the home are kept). Recreate them now? [y/N] ", strings.Join(names, " "))
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "y", "yes", "s", "si", "sí":
				recreate = true
			}
		}
		for i := range plan.Running {
			p := &plan.Running[i]
			if !recreate {
				fmt.Fprintf(stdout, "· %s keeps the old image until «ws project recreate %s»\n", p.Name, p.Name)
				continue
			}
			x.Project = p
			if err := x.RecreateWorkspace(p); err != nil {
				return fmt.Errorf("%s: %v", p.Name, err)
			}
			fmt.Fprintf(stdout, "✓ %s recreated\n", p.Name)
		}
	}
	x.PruneImages()
	fmt.Fprintf(stdout, "\nws %s is ready (ws doctor; ws status)\n", version)
	return nil
}

// upgradeNotice is a line for «ws doctor» when a newer release exists; "" otherwise or when it cannot tell within a
// few seconds (no network, no gh login: the doctor must not fail or hang on it).
func upgradeNotice() string {
	u, err := newUpgrade("", io.Discard)
	if err != nil {
		return ""
	}
	type res struct {
		v     ws.Version
		found bool
	}
	ch := make(chan res, 1)
	go func() {
		v, found, err := u.Find()
		ch <- res{v, found && err == nil}
	}()
	select {
	case r := <-ch:
		if r.found {
			return fmt.Sprintf("ws %s is available (you have %s): ws upgrade", r.v.Text, u.Current.Text)
		}
	case <-time.After(8 * time.Second):
	}
	return ""
}
