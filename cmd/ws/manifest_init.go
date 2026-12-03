package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"example.com/secure-executor/internal/ws"
)

const manifestInitUsage = "manifest init [--project NAME] [--force] [DIR…]  write a starter " + ws.ManifestFile +
	" from the local clones (default: current directory; the first DIR is the main repo)"

// gitOutput runs git in dir and returns its trimmed output; tests replace it.
var gitOutput = func(dir string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", errors.New(strings.TrimSpace(errb.String()))
		}
		return "", err // git is missing
	}
	return strings.TrimSpace(out.String()), nil
}

// runManifestInit writes a starter manifest at the root of the first repository. It reads only the local clones
// (no network, no GitHub token) and never runs git add, commit or push.
func runManifestInit(args []string, stdout io.Writer) error {
	var project string
	var dirs []string
	force := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--project" && i+1 < len(args):
			project = args[i+1]
			i++
		case args[i] == "--force":
			force = true
		case !strings.HasPrefix(args[i], "-"):
			dirs = append(dirs, args[i])
		default:
			return fmt.Errorf("usage: ws %s", manifestInitUsage)
		}
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	var root string
	var repos []string
	seen := map[string]bool{}
	for i, d := range dirs {
		top, err := gitOutput(d, "rev-parse", "--show-toplevel")
		if err != nil {
			return fmt.Errorf("%s is not inside a git repository: %v", d, err)
		}
		remote, err := gitOutput(d, "remote", "get-url", "origin")
		if err != nil || remote == "" {
			return fmt.Errorf("%s has no «origin» remote (add it with: git -C %s remote add origin URL)", top, top)
		}
		repo, err := ws.RepoFromRemote(remote)
		if err != nil {
			return fmt.Errorf("%s: %w", top, err)
		}
		if i == 0 {
			root = top
		}
		if !seen[repo] {
			seen[repo] = true
			repos = append(repos, repo)
		}
	}
	if project == "" {
		if project = ws.ProjectFromRepo(repos[0]); project == "" {
			return fmt.Errorf("could not derive a project name from %s: pass --project NAME (lowercase letters, digits and dashes)", repos[0])
		}
	}
	data, err := ws.RenderManifest(project, repos)
	if err != nil {
		return err
	}
	file := filepath.Join(root, ws.ManifestFile)
	if _, err := os.Stat(file); err == nil && !force {
		return fmt.Errorf("%[1]s already exists: review it with «ws manifest check %[1]s», or pass --force to replace it", relToCwd(file))
	}
	if err := os.WriteFile(file, data, 0o644); err != nil {
		return err
	}
	shown := relToCwd(file)
	fmt.Fprintf(stdout, "wrote %s for project %q\n", shown, project)
	for _, r := range repos {
		fmt.Fprintf(stdout, "  repo  %s\n", r)
	}
	fmt.Fprintln(stdout, "next:")
	for _, l := range strings.Split(strings.TrimRight(ws.StartSteps(project, shown, repos[0]), "\n"), "\n") {
		fmt.Fprintln(stdout, "  "+l)
	}
	return nil
}

// relToCwd shortens path for display when it is under the current directory.
func relToCwd(path string) string {
	wd, err := os.Getwd()
	if err != nil {
		return path
	}
	if rel, err := filepath.Rel(wd, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return rel
	}
	return path
}
