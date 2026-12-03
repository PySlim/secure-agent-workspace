package ws

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
)

// Runtime runs container-runtime commands. The real one shells out to podman; tests use a fake.
type Runtime interface {
	// Output runs the runtime with args and returns its standard output.
	Output(args ...string) (string, error)
	// Interactive runs the runtime attached to the terminal (reviews, confirmations, passwords).
	Interactive(args ...string) error
}

// Podman runs the podman CLI found in PATH (on Windows and macOS it talks to the podman machine).
type Podman struct{ Bin string }

func (p Podman) bin() string {
	if p.Bin == "" {
		return "podman"
	}
	return p.Bin
}

func (p Podman) Interactive(args ...string) error {
	cmd := exec.Command(p.bin(), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("cancelled or failed (exit %d)", ee.ExitCode())
		}
		return err
	}
	return nil
}

func (p Podman) Output(args ...string) (string, error) {
	bin := p.bin()
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			msg := firstLine(errb.String())
			if msg == "failed without output" {
				msg = firstLine(out.String()) // some tools (secure-exec) report errors on stdout
			}
			return out.String(), fmt.Errorf("%s %s: %s", path.Base(bin), args[0], msg)
		}
		return out.String(), fmt.Errorf("%s not available: %w", path.Base(bin), err)
	}
	return out.String(), nil
}

// networkHint adds what to do when Podman could not set up a container's network: netavark reports a failed firewall
// rule ("Could not process rule: No such file or directory") with no hint, typically after a kernel update without a
// reboot or when a rootless network namespace was left half torn down.
func networkHint(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, s := range []string{"Could not process rule", "netavark", "nftables", "iptables"} {
		if strings.Contains(msg, s) {
			return fmt.Errorf("%w\n  Podman could not set up the container network (firewall rules). Run «ws stop» and «ws start»;\n"+
				"  if it fails again, reboot (after a kernel update the running kernel may be missing its nftables modules)", err)
		}
	}
	return err
}

// ContainerState returns the container's state ("running", "exited", …) or "absent".
func ContainerState(rt Runtime, name string) string {
	out, err := rt.Output("container", "inspect", "--format", "{{.State.Status}}", name)
	if err != nil {
		return "absent"
	}
	return strings.TrimSpace(out)
}

// firstLine returns the first non-empty line of a command's error output (usage text that follows is noise here).
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return "failed without output"
}

// Stream runs podman with its standard output written to w (errors as in Output).
func (p Podman) Stream(w io.Writer, args ...string) error {
	var errb bytes.Buffer
	cmd := exec.Command(p.bin(), args...)
	cmd.Stdout, cmd.Stderr = w, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("%s %s: %s", path.Base(p.bin()), args[0], firstLine(errb.String()))
		}
		return err
	}
	return nil
}
