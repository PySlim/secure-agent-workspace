package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"example.com/secure-executor/internal/ws"
)

const imageUsage = "image build [PROJECT] REPO_DIR [--ref REF] [--file F] [--tag NAME[:TAG]] [--offline]   build an image from a commit in the workspace, after you review it\n" +
	"     image push IMAGE REGISTRY/REPOSITORY[:TAG]   push an image built by ws, with your registry login\n" +
	"     image ls                  images built by ws"

func runImage(args []string, stdout, _ io.Writer) error {
	usage := fmt.Errorf("usage:\n  ws %s", imageUsage)
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "build":
		return imageBuild(args[1:], stdout, usage)
	case "push":
		if len(args) != 3 {
			return usage
		}
		return imagePush(args[1], args[2], stdout)
	case "ls":
		if len(args) != 1 {
			return usage
		}
		return imageList(stdout)
	}
	return usage
}

func imageBuild(args []string, stdout io.Writer, usage error) error {
	var ref, file, tag string
	offline := false
	var pos []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--ref" || a == "--file" || a == "--tag") && i+1 < len(args):
			switch a {
			case "--ref":
				ref = args[i+1]
			case "--file":
				file = args[i+1]
			case "--tag":
				tag = args[i+1]
			}
			i++
		case a == "--offline":
			offline = true
		case strings.HasPrefix(a, "-"):
			return usage
		default:
			pos = append(pos, a)
		}
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	sel := ""
	if len(pos) == 2 {
		sel, pos = pos[0], pos[1:]
	}
	if len(pos) != 1 {
		return usage
	}
	dir := strings.Trim(strings.TrimPrefix(pos[0], "/workspace/"), "/")
	if err := ws.ValidRepoDir(dir); err != nil {
		return err
	}
	if ref == "" {
		ref = "HEAD"
	}
	p, err := ps.ProjectByArg(sel)
	if err != nil {
		return err
	}
	if !isTerminal(os.Stdin) {
		return errors.New("ws image build asks you to review the build at a terminal: run it from one")
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	if err := x.EnsureWorkspace(p); err != nil {
		return err
	}
	c, err := x.ResolveCommit(dir, ref)
	if err != nil {
		return err
	}
	if tag == "" {
		tag = ws.DefaultImageTag(p.Name, dir, c.SHA)
	} else if tag, err = ws.LocalImageTag(tag); err != nil {
		return err
	}
	ctx, err := os.MkdirTemp("", "ws-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(ctx)
	fmt.Fprintf(stdout, "· exporting %s of /workspace/%s\n", c.SHA[:12], dir)
	if err := x.ExportCommit(dir, c.SHA, ctx); err != nil {
		return err
	}
	bf, err := ws.BuildFile(ctx, file)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(ctx, bf))
	if err != nil {
		return err
	}
	froms, err := ws.CheckBuildFile(data)
	if err != nil {
		return fmt.Errorf("%s: %v", bf, err)
	}

	fmt.Fprintf(stdout, "\n== Image build for project %s (review it: nothing runs until you answer)\n", p.Name)
	fmt.Fprintf(stdout, "   repository   /workspace/%s\n   commit       %s\n", dir, ws.Printable(strings.ReplaceAll(c.Summary, "\n", " ")))
	if c.Dirty {
		fmt.Fprintln(stdout, "   ⚠ the working tree has uncommitted changes: they are NOT built (only the commit is)")
	}
	fmt.Fprintf(stdout, "   build file   %s (%d lines); base images: %s\n", filepath.ToSlash(bf), strings.Count(string(data), "\n")+1, ws.Printable(strings.Join(froms, ", ")))
	fmt.Fprintf(stdout, "   image        %s\n", tag)
	if offline {
		fmt.Fprintln(stdout, "   network      none (--offline)")
	} else {
		fmt.Fprintln(stdout, "   network      internet during RUN steps (not the workspace's egress allowlist; not this machine's services)")
	}
	fmt.Fprintln(stdout, "   runs as      a subordinate uid, not your user; no secrets, no host folders")
	fmt.Fprintf(stdout, "------ %s ------\n%s", filepath.ToSlash(bf), ws.Printable(string(data)))
	if !strings.HasSuffix(string(data), "\n") {
		fmt.Fprintln(stdout)
	}
	fmt.Fprintln(stdout, strings.Repeat("-", 14+len(bf)))
	if !askNo("Build it? [y/N] ", stdout) {
		return errors.New("not built")
	}
	source := dir + "@" + c.SHA
	if err := x.RT.Interactive(ws.BuildArgs(p.Name, source, c.SHA, bf, tag, ctx, offline)...); err != nil {
		return fmt.Errorf("build failed: %v", err)
	}
	fmt.Fprintf(stdout, "\n✓ built %s (from %s)\n  to push it: ws image push %s REGISTRY/REPOSITORY:TAG\n", tag, source, tag)
	return nil
}

func imagePush(image, dest string, stdout io.Writer) error {
	if err := ws.ValidPushDest(dest); err != nil {
		return err
	}
	if !isTerminal(os.Stdin) {
		return errors.New("ws image push asks for confirmation at a terminal: run it from one")
	}
	rt := ws.Podman{}
	out, err := rt.Output("image", "inspect", "--format",
		`{{index .Labels "`+ws.LabelImageOf+`"}}|{{index .Labels "`+ws.LabelImageSource+`"}}|{{.Id}}|{{.Created}}`, image)
	if err != nil {
		return fmt.Errorf("no image %s (ws image ls)", image)
	}
	f := strings.SplitN(strings.TrimSpace(out), "|", 4)
	if len(f) != 4 || f[0] == "" {
		return fmt.Errorf("%s was not built by «ws image build»: only those are pushed here", image)
	}
	fmt.Fprintf(stdout, "== Push\n   image        %s (project %s, from %s)\n   id           %.19s, built %s\n   destination  %s\n",
		image, f[0], f[1], f[2], f[3], dest)
	if !askNo("Push it? [y/N] ", stdout) {
		return errors.New("not pushed")
	}
	tmp, err := os.CreateTemp("", "ws-digest-")
	if err != nil {
		return err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	fmt.Fprintln(stdout, "· pushing…")
	if _, err := rt.Output("push", "--digestfile", tmp.Name(), image, dest); err != nil {
		return ws.PushHint(dest, err)
	}
	d, _ := os.ReadFile(tmp.Name())
	ref := ws.DigestRef(dest, strings.TrimSpace(string(d)))
	fmt.Fprintf(stdout, "✓ pushed %s\n  %s\n  (give this reference to the agent; a deploy through «secure-exec aws» still needs its approvals)\n", dest, ref)
	return nil
}

func imageList(stdout io.Writer) error {
	out, err := ws.Podman{}.Output("images", "--filter", "label="+ws.LabelImageOf, "--format",
		`{{.Repository}}:{{.Tag}}|{{.ID}}|{{.CreatedSince}}|{{index .Labels "`+ws.LabelImageOf+`"}}|{{index .Labels "`+ws.LabelImageSource+`"}}`)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "" {
		fmt.Fprintln(stdout, "No images built by ws yet: ws image build PROJECT REPO_DIR")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IMAGE\tID\tCREATED\tPROJECT\tSOURCE")
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		fmt.Fprintln(tw, strings.ReplaceAll(l, "|", "\t"))
	}
	return tw.Flush()
}

// askNo asks a yes/no question that defaults to no.
func askNo(prompt string, stdout io.Writer) bool {
	fmt.Fprint(stdout, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "s", "si", "sí":
		return true
	}
	return false
}
