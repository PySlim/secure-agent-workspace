package ws

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The egress image runs tinyproxy from a path of its own: distributions ship an AppArmor profile that attaches to
// /usr/bin/tinyproxy, also inside a rootless container, and does not let it read its configuration in /run/egress.
// The label tells such an image from the earlier ones (images/egress/Containerfile).
const (
	egressProxyLabel = "claude-ws.egress-proxy"
	egressProxyPath  = "/usr/local/libexec/ws-egress-proxy"
)

// egressListening finds the proxy's port (8888 = 22B8) in state LISTEN (0A) in the container's /proc/net/tcp.
var egressListening = []string{"grep", "-q", ":22B8 00000000:0000 0A", "/proc/net/tcp"}

// waitEgress waits up to 10 s for the proxy to accept connections. If it stopped, it shows its last log lines.
func (x *Executor) waitEgress() error {
	n := x.Cfg.EgressContainer()
	for i := 0; i < 40; i++ {
		if _, err := x.RT.Output(append([]string{"exec", n}, egressListening...)...); err == nil {
			return nil
		}
		if s := ContainerState(x.RT, n); s != "running" {
			fmt.Fprintf(x.Out, "✗ the egress proxy stopped (%s); its last log lines:\n", s)
			_ = x.RT.Interactive("logs", "--tail", "5", n) // best effort: the error below says where to look
			msg := "the egress proxy stopped, so the workspaces cannot reach the internet: see «ws logs egress»"
			if TinyproxyProfile("/") && !egressOwnPath(x.RT, x.Cfg) {
				msg += "\n  Likely cause: " + tinyproxyProfileDetail + "\n  " + tinyproxyProfileFix
			}
			return errors.New(msg)
		}
		x.sleep(250 * time.Millisecond)
	}
	return errors.New("the egress proxy did not open its port in 10 s: see «ws logs egress»")
}

const (
	tinyproxyProfileDetail = "this host's AppArmor profile for tinyproxy (/etc/apparmor.d/tinyproxy) also applies to the egress " +
		"proxy of this image and does not let it read its configuration"
	tinyproxyProfileFix = "update with «ws upgrade» (or, with images you built, «ws build egress» and «ws recreate»); " +
		"to keep this image, see «The egress proxy does not stay up» in workspace/TROUBLESHOOTING.md"
)

// TinyproxyProfile tells whether AppArmor is on and the host has a profile for tinyproxy that is not disabled. The
// list of loaded profiles is readable only by root, so it looks at the files. root is "/" except in tests.
func TinyproxyProfile(root string) bool {
	on, err := os.ReadFile(filepath.Join(root, "sys/module/apparmor/parameters/enabled"))
	if err != nil || strings.TrimSpace(string(on)) != "Y" {
		return false
	}
	if _, err := os.Stat(filepath.Join(root, "etc/apparmor.d/tinyproxy")); err != nil {
		return false
	}
	_, err = os.Lstat(filepath.Join(root, "etc/apparmor.d/disable/tinyproxy"))
	return err != nil
}

// egressOwnPath tells whether the proxy runs from a path that no host profile matches: in the container, or in the
// installed image when there is no container.
func egressOwnPath(rt Runtime, c *Config) bool {
	format := `{{index .Config.Labels "` + egressProxyLabel + `"}}`
	out, err := rt.Output("container", "inspect", "--format", format, c.EgressContainer())
	if err != nil {
		out, err = rt.Output("image", "inspect", "--format", format, c.EgressImage())
	}
	return err == nil && strings.TrimSpace(out) == egressProxyPath
}

// egressChecks reports a proxy that died and, while the image is affected, a host profile that would stop it. It says
// nothing about a proxy that does not exist or that «ws stop» stopped.
func egressChecks(h Host) []Check {
	const name = "egress proxy"
	if h.ConfigPath == "" {
		return nil
	}
	cfg, err := LoadConfig(h.ConfigPath)
	if err != nil {
		return nil // configCheck reports it
	}
	var cs []Check
	out, err := h.RT.Output("container", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", cfg.EgressContainer())
	if err == nil {
		state, code, _ := strings.Cut(strings.TrimSpace(out), " ")
		switch {
		case state == "running":
			cs = append(cs, Check{Name: name, Level: OK, Detail: "running"})
		case state == "exited" && (diedAlone(code) || ContainerState(h.RT, cfg.ExecutorContainer()) == "running"):
			cs = append(cs, Check{Name: name, Level: Warn, Detail: "stopped by itself (exit " + code + "): the workspaces cannot reach the internet",
				Fix: "see why with «ws logs egress», then «ws start»"})
		}
	}
	if h.GOOS == "linux" && h.TinyproxyProfile && !egressOwnPath(h.RT, cfg) {
		if _, err := h.RT.Output("image", "exists", cfg.EgressImage()); err == nil {
			cs = append(cs, Check{Name: "apparmor", Level: Warn, Detail: tinyproxyProfileDetail, Fix: tinyproxyProfileFix})
		}
	}
	return cs
}

// diedAlone tells an exit code of the proxy's own from those of a normal stop (0, SIGTERM, SIGKILL).
func diedAlone(code string) bool { return code != "0" && code != "143" && code != "137" }

// cloneFailure is why a repository could not be read, as far as git's output tells.
type cloneFailure int

const (
	cloneOther   cloneFailure = iota
	cloneAccess               // GitHub refused: no token, expired, or without that repository
	cloneNetwork              // it never reached the server: proxy, DNS, connection
)

// classifyGit reads git's error output (LC_ALL=C). A 403 from the egress proxy («CONNECT tunnel failed, response
// 403») is a domain that is not allowed, not a token problem.
func classifyGit(out string) cloneFailure {
	has := func(ss ...string) bool {
		for _, s := range ss {
			if strings.Contains(out, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("Could not resolve", "Failed to connect", "Couldn't connect", "CONNECT tunnel failed", "from proxy after CONNECT",
		"Connection refused", "Connection reset", "timed out"):
		return cloneNetwork
	case has("returned error: 401", "returned error: 403", "returned error: 404", "Repository not found", "' not found",
		"Authentication failed", "could not read Username", "could not read Password", "Invalid username"):
		return cloneAccess
	}
	return cloneOther
}

// whyNotCloned asks the server for the repository again, without writing anything, to learn why the clone failed (its
// own output went to the terminal).
func (x *Executor) whyNotCloned(url string) cloneFailure {
	out, err := x.RT.Output("exec", "-e", "GIT_TERMINAL_PROMPT=0", "-e", "LC_ALL=C", x.wsContainer(),
		"sh", "-c", `git ls-remote "$1" HEAD 2>&1`, "sh", url)
	if err == nil {
		return cloneOther
	}
	return classifyGit(out + "\n" + err.Error())
}
