package ws

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Network and image names shared by every workspace.
func (c *Config) InternalNetwork() string { return c.Name + "-int" }
func (c *Config) ExternalNetwork() string { return c.Name + "-ext" }
func (c *Config) ExecutorImage() string   { return "localhost/" + c.Name + "-executor:latest" }
func (c *Config) EgressImage() string     { return "localhost/" + c.Name + "-egress:latest" }

// ErrHostMode: the host executor mode (systemd install) was retired.
var ErrHostMode = errors.New("WS_EXECUTOR=host was retired: run «ws init» and choose the container executor")

// ExecutorArgs is «podman run» for the executor: credentials live in its volumes, the agent only sees its socket.
func ExecutorArgs(c *Config) []string {
	n := c.ExecutorContainer()
	return []string{"run", "-d", "--name", n, "--hostname", n,
		"--uidmap", "0:1:65536", "--gidmap", "0:1:65536",
		"--cap-drop", "ALL", "--cap-add", "CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID,SETPCAP,KILL",
		"--security-opt", "no-new-privileges", "--read-only", "--read-only-tmpfs", "--init",
		"--network", "pasta", "--stop-timeout", "5",
		"-v", c.Name + "-secex-root:/srv/secex", "-v", c.Name + "-secex-state:/var/lib/secure-executor",
		"-v", c.Name + "-agent-sock:/run/secure-executor", "-v", c.Name + "-secex-bin:/opt/secex-bin",
		c.ExecutorImage()}
}

// EgressArgs is «podman run» for the egress proxy, the only way out of the internal network. allow lists the
// internal network's subnets (the clients the proxy accepts).
func EgressArgs(c *Config, allow string) []string {
	n := c.EgressContainer()
	return []string{"run", "-d", "--name", n, "--hostname", n,
		"--uidmap", "0:1:65536", "--gidmap", "0:1:65536",
		"--cap-drop", "ALL", "--cap-add", "SETUID,SETGID,KILL",
		"--security-opt", "no-new-privileges", "--read-only", "--read-only-tmpfs", "--init",
		"--network", c.InternalNetwork(), "--network", c.ExternalNetwork(), "--stop-timeout", "2",
		"-e", "WS_EXTRA_DOMAINS=" + strings.Join(c.ExtraDomains, " "), "-e", "WS_PROXY_ALLOW=" + allow,
		c.EgressImage()}
}

func (x *Executor) ensureNetworks() error {
	for _, n := range []struct {
		name     string
		internal bool
	}{{x.Cfg.InternalNetwork(), true}, {x.Cfg.ExternalNetwork(), false}} {
		n := n
		if err := x.retryAPI(func() error {
			if _, err := x.RT.Output("network", "exists", n.name); err == nil {
				return nil
			}
			args := []string{"network", "create"}
			if n.internal {
				args = append(args, "--internal")
			}
			if _, err := x.RT.Output(append(args, n.name)...); err != nil {
				if _, again := x.RT.Output("network", "exists", n.name); again == nil {
					return nil // created by the attempt the API dropped
				}
				return err
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// apiRetries is how many times ws start tries a Podman call while the Podman API is not answering yet.
const apiRetries = 5

// apiNotReady tells whether err is Podman's API dropping or refusing the connection, as happens for a few seconds
// right after «podman machine start» on macOS and Windows («podman run: … containers/create: EOF»).
func apiNotReady(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	for _, s := range []string{": EOF", "unexpected EOF", "connection refused", "connection reset", "broken pipe"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// retryAPI runs f, and runs it again (waiting 1 s, 2 s, 3 s, …) while it fails because the Podman API is not ready.
// f must be safe to run again: it re-reads the state it acts on.
func (x *Executor) retryAPI(f func() error) error {
	var err error
	for i := 1; i <= apiRetries; i++ {
		if err = f(); !apiNotReady(err) {
			return err
		}
		if i < apiRetries {
			fmt.Fprintf(x.Out, "… Podman is not answering yet (%v); trying again (%d/%d)\n", err, i, apiRetries-1)
			x.sleep(time.Duration(i) * time.Second)
		}
	}
	return fmt.Errorf("%w\n  The Podman API did not answer after %d tries. If the podman machine has just started, wait a few "+
		"seconds and run «ws start» again; if it keeps failing, run «podman machine stop» and «podman machine start»", err, apiRetries)
}

// startOrCreate starts the container if it exists, or creates it with args (after checking its image). It tries
// again while the Podman API is not ready (each try reads the container's state again).
func (x *Executor) startOrCreate(name, image string, args func() ([]string, error)) (bool, error) {
	var created bool
	err := x.retryAPI(func() error {
		var err error
		created, err = x.startOrCreateOnce(name, image, args)
		return err
	})
	return created, err
}

func (x *Executor) startOrCreateOnce(name, image string, args func() ([]string, error)) (bool, error) {
	switch ContainerState(x.RT, name) {
	case "running":
		return false, nil
	case "absent":
	default:
		_, err := x.RT.Output("start", name)
		return false, networkHint(err)
	}
	if _, err := x.RT.Output("image", "exists", image); err != nil {
		if apiNotReady(err) {
			return false, err
		}
		return false, fmt.Errorf("image %s is missing: run «ws build»", image)
	}
	a, err := args()
	if err != nil {
		return false, err
	}
	if _, err := x.RT.Output(a...); err != nil {
		return false, networkHint(err)
	}
	fmt.Fprintf(x.Out, "✓ %s created\n", name)
	return true, nil
}

// StartShared starts (creating them if needed) the networks, the executor and the egress proxy.
func (x *Executor) StartShared() error {
	switch x.Cfg.Executor {
	case ExecutorHost:
		return ErrHostMode
	case ExecutorContainer:
	case ExecutorNone:
	default:
		return fmt.Errorf("invalid WS_EXECUTOR %q", x.Cfg.Executor)
	}
	if err := x.ensureNetworks(); err != nil {
		return err
	}
	if x.Cfg.Executor == ExecutorContainer {
		if _, err := x.startOrCreate(x.Cfg.ExecutorContainer(), x.Cfg.ExecutorImage(), func() ([]string, error) { return ExecutorArgs(x.Cfg), nil }); err != nil {
			return err
		}
		if err := x.waitExecutor(); err != nil {
			return err
		}
	}
	return x.startEgress()
}

// startEgress starts the egress proxy, creating it (with the current domain list) if needed, and checks that it stays up.
func (x *Executor) startEgress() error {
	_, err := x.startOrCreate(x.Cfg.EgressContainer(), x.Cfg.EgressImage(), func() ([]string, error) {
		out, err := x.RT.Output("network", "inspect", x.Cfg.InternalNetwork(), "--format", "{{range .Subnets}}{{.Subnet}} {{end}}")
		if err != nil {
			return nil, err
		}
		return EgressArgs(x.Cfg, strings.TrimSpace(out)), nil
	})
	if err != nil {
		return err
	}
	return x.waitEgress()
}

// waitExecutor waits up to 30 s for the executor's agent socket.
func (x *Executor) waitExecutor() error {
	for i := 0; i < 60; i++ {
		if _, err := x.RT.Output("exec", x.Cfg.ExecutorContainer(), "test", "-S", execSocket); err == nil {
			return nil
		}
		if ContainerState(x.RT, x.Cfg.ExecutorContainer()) != "running" {
			return errors.New("the executor stopped: see «ws logs executor»")
		}
		x.sleep(500 * time.Millisecond)
	}
	return errors.New("the executor did not open its socket in 30 s: see «ws logs executor»")
}

// allContainers lists every container of this environment: project workspaces, the egress proxy and the executor
// (in the order they are stopped).
func (x *Executor) allContainers() []string {
	var cs []string
	if out, err := x.RT.Output("ps", "-a", "--format", "{{.Names}}", "--filter", "label=claude-ws.project"); err == nil {
		cs = append(cs, strings.Fields(out)...)
	}
	return append(cs, x.Cfg.EgressContainer(), x.Cfg.ExecutorContainer())
}

// StopAll stops every container of the environment that exists.
func (x *Executor) StopAll() {
	for _, c := range x.allContainers() {
		if ContainerState(x.RT, c) == "running" {
			if _, err := x.RT.Output("stop", "-t", "5", c); err != nil {
				fmt.Fprintf(x.Out, "⚠ %v\n", err)
			}
		}
	}
}

// RemoveAll removes every container of the environment; volumes and networks are kept.
func (x *Executor) RemoveAll() {
	for _, c := range x.allContainers() {
		if ContainerState(x.RT, c) != "absent" {
			if _, err := x.RT.Output("rm", "-f", "-t", "5", c); err != nil {
				fmt.Fprintf(x.Out, "⚠ %v\n", err)
			}
		}
	}
}

// LogTarget resolves «ws logs [workspace|egress|executor|PROJECT]» to a container name.
func LogTarget(c *Config, ps *Projects, what string) (string, error) {
	switch what {
	case "egress":
		return c.EgressContainer(), nil
	case "executor":
		return c.ExecutorContainer(), nil
	case "", "workspace":
		if ps != nil && len(ps.List) == 1 {
			return ps.List[0].Container(c), nil
		}
		if ps != nil && len(ps.List) > 1 {
			return "", errors.New("name the project: ws logs PROJECT (ws project list)")
		}
		return "", errors.New("no projects yet: ws logs egress|executor")
	}
	if ps != nil {
		if p := ps.Get(what); p != nil {
			return p.Container(c), nil
		}
	}
	return "", fmt.Errorf("unknown %q: ws logs [egress|executor|PROJECT]", what)
}
