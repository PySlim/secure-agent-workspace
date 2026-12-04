package ws

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Each project's workspace gets its own GitHub token (a Podman secret), so one project's agent cannot use another
// project's repository access. A fine-grained token limited to the project's repositories is expected.

// GitHubSecret is the project's own token secret.
func (p *Project) GitHubSecret(cfg *Config) string { return cfg.Name + "-" + p.Name + "-github" }

// TokenSecret returns the secret of the project's GitHub token, "" when it has none.
func (x *Executor) TokenSecret(p *Project) string {
	if _, err := x.RT.Output("secret", "exists", p.GitHubSecret(x.Cfg)); err == nil {
		return p.GitHubSecret(x.Cfg)
	}
	return ""
}

// StoreSecret saves a value as a Podman secret, replacing an existing one; the value goes through stdin only.
func (x *Executor) StoreSecret(name, value string) error {
	_, err := x.RT.Output("secret", "exists", name)
	cmd := exec.Command("podman", secretCreateArgs(name, err == nil)...)
	cmd.Stdin = strings.NewReader(value)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("podman secret create: %s", firstLine(string(out)))
	}
	return nil
}

// secretCreateArgs passes --replace only when the secret exists: Podman 4.9 (Ubuntu 24.04) fails with
// «deleting secret : : no secret data with ID» when --replace is given for a secret that does not exist yet.
func secretCreateArgs(name string, exists bool) []string {
	if exists {
		return []string{"secret", "create", "--replace", name, "-"}
	}
	return []string{"secret", "create", name, "-"}
}

// ReadSecretLine reads a line from the terminal without echoing it. Turning the echo off depends on the OS
// (echoOff, in token_unix.go and token_windows.go).
func ReadSecretLine(prompt string, out io.Writer) (string, error) {
	fmt.Fprint(out, prompt)
	restore, err := echoOff(os.Stdin)
	if err != nil {
		fmt.Fprintln(out)
		return "", errors.New("no terminal to read the token from (run ws from a terminal)")
	}
	defer func() { restore(); fmt.Fprintln(out) }()
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// RecreateWorkspace removes a project's container (its volumes stay) and creates it again, so it picks up a new
// secret or image.
func (x *Executor) RecreateWorkspace(p *Project) error {
	if ContainerState(x.RT, p.Container(x.Cfg)) != "absent" {
		if _, err := x.RT.Output("rm", "-f", "-t", "2", p.Container(x.Cfg)); err != nil {
			return err
		}
	}
	if err := x.EnsureWorkspace(p); err != nil {
		return err
	}
	x.PruneImages()
	return nil
}

// PruneImages removes the untagged images ws built (label claude-ws.image=WS_NAME, set by «ws build»): each
// rebuild leaves the previous one behind, and they filled the disk. Images of other projects of the dev are never
// touched, nor one a container still uses. Best effort: a failure here must not fail the command that called it.
func (x *Executor) PruneImages() {
	out, err := x.RT.Output("image", "prune", "-f", "--filter", "label=claude-ws.image="+x.Cfg.Name)
	if err != nil {
		return
	}
	if n := len(strings.Fields(out)); n > 0 {
		fmt.Fprintf(x.Out, "old images removed: %d\n", n)
	}
}

// StopWorkspace stops a project's workspace (volumes and container kept); the shared containers are not touched.
func (x *Executor) StopWorkspace(p *Project) error {
	name := p.Container(x.Cfg)
	if len(p.Services) > 0 {
		x.StopServices(p)
	}
	switch ContainerState(x.RT, name) {
	case "absent":
		fmt.Fprintf(x.Out, "%s has no workspace container (it is created by «ws claude %s»)\n", p.Name, p.Name)
		return nil
	case "running":
		if _, err := x.RT.Output("stop", "-t", "5", name); err != nil {
			return err
		}
		fmt.Fprintf(x.Out, "✓ %s stopped (start it again with «ws claude %s»)\n", name, p.Name)
	default:
		fmt.Fprintf(x.Out, "%s is already stopped\n", name)
	}
	return nil
}
