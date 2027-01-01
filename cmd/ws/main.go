// Command ws is the secure-agent-workspace launcher: it runs Claude Code in an isolated container per developer, with
// database access only through secure-executor.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"example.com/secure-executor/internal/ws"
)

var version = "dev" // set at build time with -ldflags "-X main.version=…"

type command struct {
	run   func(args []string, stdout, stderr io.Writer) error
	usage string
}

var commands = map[string]command{
	"status":     {runStatus, "status                    containers, connections and agent profiles, pending approvals"},
	"manifest":   {runManifest, manifestUsage},
	"project":    {runProject, projectUsage},
	"claude":     {runClaude, "claude [PROJECT] [ARGS…]   open Claude Code in the project's workspace"},
	"shell":      {runShell, "shell [PROJECT]            open a shell in the project's workspace"},
	"cp":         {runCopy, copyUsage},
	"secret":     {runSecret, secretUsage},
	"tf":         {runTF, tfUsage},
	"image":      {runImage, imageUsage},
	"start":      {runStart, "start | stop | restart      shared containers (executor, egress proxy); projects open with «ws claude»"},
	"stop":       {runStop, ""},
	"restart":    {runRestart, ""},
	"recreate":   {runRecreate, "recreate | rm               recreate / remove every container (volumes and networks are kept)"},
	"rm":         {runRm, ""},
	"domain":     {runDomain, domainUsage},
	"logs":       {runLogs, "logs [egress|executor|PROJECT]"},
	"check":      {runCheck, "check [PROJECT]               identity, privileges, executor, GitHub and network, inside the workspace"},
	"pending":    {runPending, "pending                       operations waiting for approval"},
	"approve":    {runApprove, "approve ID | reject ID"},
	"reject":     {runReject, ""},
	"reconcile":  {runReconcile, "reconcile [ID]                operations with an unknown result: the executor checks them, you confirm"},
	"conn":       {runConn, connUsage},
	"grant":      {runGrant, grantUsage},
	"revoke":     {runRevoke, ""},
	"admin":      {runAdmin, "admin ARGS                    secure-exec-admin with ARGS"},
	"ctl":        {runCtl, "ctl ARGS                      secure-executor-ctl (executor root) with ARGS"},
	"init":       {runInit, initUsage},
	"build":      {runBuild, buildUsage},
	"pull":       {runPull, pullUsage},
	"upgrade":    {runUpgrade, upgradeUsage},
	"doctor":     {runDoctor, "doctor                    check this machine: podman, rootless, subuid/subgid, disk, tools"},
	"completion": {runCompletion, completionUsage},
	"version":    {runVersion, "version                   print the launcher version"},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, helpText())
		return 0
	}
	if c, ok := commands[args[0]]; ok {
		if err := c.run(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "ws: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "ws: unknown command %q (see «ws help»)\n", args[0])
	return 2
}

func runVersion(_ []string, stdout, _ io.Writer) error {
	fmt.Fprintf(stdout, "ws %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	return nil
}

// errDoctor: the report is already printed; only the exit code is left.
var errDoctor = errors.New("some checks failed")

func runDoctor(args []string, stdout, _ io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("doctor takes no arguments")
	}
	cfg, _ := ws.DefaultConfigPath()
	fmt.Fprintf(stdout, "ws %s (%s/%s)\n\n", version, runtime.GOOS, runtime.GOARCH)
	failed := ws.RenderDoctor(stdout, ws.Doctor(ws.Host{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, LookPath: exec.LookPath, RT: ws.Podman{}, WSL: ws.DetectWSL(),
		TinyproxyProfile: ws.TinyproxyProfile("/"), ConfigPath: cfg}))
	if n := upgradeNotice(); n != "" {
		fmt.Fprintf(stdout, "\n%s\n", n)
	}
	if failed {
		return errDoctor
	}
	return nil
}

func runStatus(args []string, stdout, _ io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("status takes no arguments")
	}
	path, err := ws.DefaultConfigPath()
	if err != nil {
		return err
	}
	cfg, err := ws.LoadConfig(path)
	if err != nil {
		return err
	}
	ws.GatherStatus(cfg, ws.Podman{}).Render(stdout)
	return nil
}

const manifestUsage = "manifest check [FILE]     validate a project manifest (default ./" + ws.ManifestFile + ")\n" +
	"     " + manifestInitUsage

func runManifest(args []string, stdout, _ io.Writer) error {
	if len(args) > 0 && args[0] == "init" {
		return runManifestInit(args[1:], stdout)
	}
	if len(args) == 0 || args[0] != "check" || len(args) > 2 {
		return fmt.Errorf("usage: ws %s", manifestUsage)
	}
	file := ws.ManifestFile
	if len(args) == 2 {
		file = args[1]
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	m, conns, err := ws.ParseManifest(data)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: valid manifest for project %q\n", file, m.Project)
	for _, r := range m.Repos {
		fmt.Fprintf(stdout, "  repo        %s\n", r)
	}
	for _, c := range conns {
		if c.Engine == "aws" {
			fmt.Fprintf(stdout, "  connection  %s  %s aws %s/%s  read %s\n", c.Alias, c.Env, c.AccountID, c.Region, c.ReadRoleARN)
			if c.WriteRoleARN != "" {
				fmt.Fprintf(stdout, "              write %s: %s\n", c.WriteRoleARN, strings.Join(c.AllowedWrites, ", "))
			}
			if c.DeployRoleARN != "" {
				fmt.Fprintf(stdout, "              terraform %s, deploy %s\n", c.Terraform, c.DeployRoleARN)
			}
			fmt.Fprintf(stdout, "              agent %s → %s\n", c.Agent, strings.Join(c.GrantOps(), ","))
			continue
		}
		if c.Engine == "mail" {
			fmt.Fprintf(stdout, "  connection  %s  %s mailbox %s on %s:%d\n              agent %s, folders: %s\n", c.Alias, c.Env, c.ReadUser, c.Host, c.Port, c.Agent, strings.Join(c.Folders, ", "))
			continue
		}
		tls := c.TLS
		if c.CA != "" {
			tls += ", CA " + c.CA
		}
		fmt.Fprintf(stdout, "  connection  %s  %s %s@%s:%d/%s  (%s; %s)\n", c.Alias, c.Env, c.ReadUser, c.Host, c.Port, c.Database, c.Engine, tls)
		fmt.Fprintf(stdout, "              agent %s, migrations %s → %s\n", c.Agent, c.Migrations, strings.Join(c.GrantOps(), ","))
	}
	for _, sv := range m.ServiceList() {
		fmt.Fprintf(stdout, "  service     %s\n", sv)
	}
	for _, d := range m.AllowedDomains {
		fmt.Fprintf(stdout, "  egress      %s\n", d)
	}
	return nil
}
