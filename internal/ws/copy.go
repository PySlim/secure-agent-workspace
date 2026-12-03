package ws

import (
	"fmt"
	"path"
	"strings"
)

// WorkDir is where a project's work volume is mounted in its workspace. It is a Podman volume, not a folder of the
// host: files reach it with «ws cp», never by copying to the same path on the host.
const WorkDir = "/workspace"

// WorkspacePath resolves a path inside the workspace for «ws cp»: a relative path is taken from /workspace, and the
// result must stay under it (the agent's home and the read-only image are not a place to exchange files).
func WorkspacePath(p string) (string, error) {
	if p == "" {
		return WorkDir, nil
	}
	if !strings.HasPrefix(p, "/") {
		p = WorkDir + "/" + p
	}
	clean := path.Clean(p)
	if clean != WorkDir && !strings.HasPrefix(clean, WorkDir+"/") {
		return "", fmt.Errorf("%s is outside %s: ws cp only copies to and from the workspace's work volume", p, WorkDir)
	}
	return clean, nil
}

// CopyIn copies a host file or directory into the project's workspace. Podman gives the copy to the workspace's
// user (the container's primary user), so the agent can read and change it.
func (x *Executor) CopyIn(hostPath, wsPath string) error {
	if err := x.workspaceExists(); err != nil {
		return err
	}
	_, err := x.RT.Output("cp", hostPath, x.wsContainer()+":"+wsPath)
	return err
}

// CopyOut copies a file or directory from the project's workspace to the host.
func (x *Executor) CopyOut(wsPath, hostPath string) error {
	if err := x.workspaceExists(); err != nil {
		return err
	}
	_, err := x.RT.Output("cp", x.wsContainer()+":"+wsPath, hostPath)
	return err
}

func (x *Executor) workspaceExists() error {
	if ContainerState(x.RT, x.wsContainer()) == "absent" {
		return fmt.Errorf("the workspace of %s does not exist yet: open it once with «ws claude %s»", x.Project.Name, x.Project.Name)
	}
	return nil
}
