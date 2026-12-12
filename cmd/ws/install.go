package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"example.com/secure-executor/internal/ws"
)

const buildUsage = "build [IMAGE] [--src DIR|URL] [--ref REF] [--platform LIST]  build the images yourself from a clone (for development)\n" +
	"     IMAGE: all, egress, executor, runner, workspace   clone: --src, WS_SECEX_SRC or the current one\n" +
	"     --platform linux/amd64,linux/arm64: one manifest list per image (what a release publishes; other\n" +
	"     architectures run emulated, through qemu-user-static)"

const pullUsage = "pull [all|workspace|egress|executor|runner]   download this release's images (pinned by digest)"

const initUsage = "init [--yes]              guided configuration (executor mode, git identity, skills, limits), then the images"

func runBuild(args []string, stdout, _ io.Writer) error {
	var what, src, ref, platforms string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--src" || a == "--ref" || a == "--platform") && i+1 < len(args):
			switch a {
			case "--src":
				src = args[i+1]
			case "--ref":
				ref = args[i+1]
			default:
				if err := ws.ValidPlatforms(args[i+1]); err != nil {
					return err
				}
				platforms = args[i+1]
			}
			i++
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("usage: ws %s", buildUsage)
		case what == "":
			what = a
		default:
			return fmt.Errorf("usage: ws %s", buildUsage)
		}
	}
	x, _, err := lifecycle(stdout)
	if err != nil {
		return err
	}
	if src == "" {
		src = x.Cfg.SecexSrc
	}
	if ref == "" {
		ref = x.Cfg.SecexRef
	}
	cwd, _ := os.Getwd()
	s, err := ws.FindSource(ws.GitCLI, src, ref, cwd)
	if err != nil {
		return err
	}
	defer s.Close()
	b := ws.NewBuilder(x, s)
	b.Platforms = platforms
	return b.Build(what)
}

func runPull(args []string, stdout, _ io.Writer) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: ws %s", pullUsage)
	}
	x, _, err := lifecycle(stdout)
	if err != nil {
		return err
	}
	what := ""
	if len(args) == 1 {
		what = args[0]
	}
	return x.Pull(what)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// runInit checks the machine, writes the configuration and fetches the images (a release downloads them; a
// development build says how to build them).
func runInit(args []string, stdout, _ io.Writer) error {
	yes := false
	switch {
	case len(args) == 1 && (args[0] == "--yes" || args[0] == "-y"):
		yes = true
	case len(args) > 0:
		return fmt.Errorf("usage: ws %s", initUsage)
	}
	path, err := ws.DefaultConfigPath()
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "== this machine")
	var checks []ws.Check
	for _, c := range ws.Doctor(ws.Host{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, LookPath: exec.LookPath, RT: ws.Podman{}, WSL: ws.DetectWSL()}) {
		if c.Name != "config" { // what init is about to write
			checks = append(checks, c)
		}
	}
	if ws.RenderDoctor(stdout, checks) {
		return errDoctor
	}
	home, _ := os.UserHomeDir()
	ask := !yes && isTerminal(os.Stdin)
	in := bufio.NewReader(os.Stdin)
	fmt.Fprintln(stdout, "\n== configuration ("+path+")")
	cfg, err := ws.Init(ws.InitEnv{Path: path, In: in, Out: stdout, Ask: ask, Home: home, GitConfig: gitGlobal, MemTotal: podmanMemTotal()})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\n✓ configuration written to %s\n", path)

	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now}
	if _, err := ws.ReleaseImages(); err != nil {
		fmt.Fprintln(stdout, "\nThis is a development build of ws: build the images inside a clone of secure-executor with\n"+
			"  ws build\nthen start the shared containers with «ws start».")
		initNext(stdout)
		return nil
	}
	if ask {
		fmt.Fprint(stdout, "\nDownload the images now (several GB)? [Y/n]: ")
		if line, _ := in.ReadString('\n'); strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "n") {
			fmt.Fprintln(stdout, "Later: ws pull, then ws start")
			initNext(stdout)
			return nil
		}
	}
	if err := x.Pull(""); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "\nNext: ws start")
	initNext(stdout)
	return nil
}

// initNext separates what «ws init» did (this machine) from what each project needs (its manifest, made in its clone).
func initNext(stdout io.Writer) {
	fmt.Fprintln(stdout, "\n✓ This machine is set up. «ws init» does not create any project: each project has its own\n"+
		"  "+ws.ManifestFile+" (its connections and permissions), made once in the project's local clone:\n"+
		"0. ws manifest init [DIR…]\n   writes "+ws.ManifestFile+" from the clones' «origin»\n"+ws.StartSteps("PROJECT", ws.ManifestFile, "OWNER/REPO"))
}

// podmanMemTotal is the memory Podman sees (on macOS and Windows, its machine's); 0 if it cannot tell.
func podmanMemTotal() int64 {
	out, err := ws.Podman{}.Output("info", "--format", "{{.Host.MemTotal}}")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return n
}

func gitGlobal(key string) string {
	out, err := exec.Command("git", "config", "--global", key).Output()
	if err != nil {
		return "" // unset, or no git
	}
	return strings.TrimSpace(string(out))
}
