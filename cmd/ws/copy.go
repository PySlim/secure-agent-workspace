package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"example.com/secure-executor/internal/ws"
)

const copyUsage = "cp [PROJECT] HOST_PATH [WS_PATH]   copy a file or folder into the workspace (default /workspace)\n" +
	"     cp [PROJECT] --from WS_PATH [HOST_DIR]   copy one out of the workspace (default: current folder)"

// runCopy moves files between the host and a project's workspace. Its /workspace is a Podman volume, not a folder of
// the host, so this (podman cp underneath) is the way to hand the agent a file it cannot download itself, such as a
// CI artifact, or to take one it wrote. WS_PATH is relative to /workspace and must stay under it.
func runCopy(args []string, stdout, _ io.Writer) error {
	usage := fmt.Errorf("usage:\n  ws %s", copyUsage)
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	sel, rest := "", args
	if len(args) > 0 && ps.Get(args[0]) != nil {
		sel, rest = args[0], args[1:]
	}
	out := len(rest) > 0 && rest[0] == "--from"
	if out {
		rest = rest[1:]
	}
	if len(rest) < 1 || len(rest) > 2 {
		return usage
	}
	for _, a := range rest {
		if len(a) > 1 && a[0] == '-' {
			return usage
		}
	}
	p, err := ps.ProjectByArg(sel)
	if err != nil {
		return err
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}

	if !out {
		host := rest[0]
		if _, err := os.Stat(host); err != nil {
			return err
		}
		dst := ""
		if len(rest) == 2 {
			dst = rest[1]
		}
		wsPath, err := ws.WorkspacePath(dst)
		if err != nil {
			return err
		}
		if err := x.CopyIn(host, wsPath); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "✓ %s → %s:%s\n", host, p.Name, wsPath)
		return nil
	}

	wsPath, err := ws.WorkspacePath(rest[0])
	if err != nil {
		return err
	}
	if wsPath == ws.WorkDir {
		return errors.New("name a file or folder inside /workspace, not the whole volume")
	}
	hostDir := "."
	if len(rest) == 2 {
		hostDir = rest[1]
	}
	if st, err := os.Stat(hostDir); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder on this machine", hostDir)
	}
	target := filepath.Join(hostDir, path.Base(wsPath))
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("%s already exists: move it away or pick another folder (ws cp never overwrites host files)", target)
	}
	if err := x.CopyOut(wsPath, hostDir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✓ %s:%s → %s\n", p.Name, wsPath, target)
	return nil
}
