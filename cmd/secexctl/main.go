package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

const usage = `secure-executor-ctl %s — installation and maintenance of Secure Executor

Usage: secure-executor-ctl [global options] COMMAND [options]

Commands:
  install   --src DIR          installs (binaries, hardened unit, configuration, identities)
  upgrade   --src DIR          upgrades (backup first, v0.1 migration, validation, automatic rollback)
  doctor    [--quiet]          read-only diagnosis (permissions, isolation, configuration)
  rollback  [--backup ID|--list] [--revoke-agents]
                               restores a backup (the most recent by default). If the target is v0.1
                               (writes without authentication) it requires a recoverable state, no agent processes
                               with effective access and the verified REVOCATION of the agent's access (--revoke-agents)
  agent-access status|revoke|grant [--group G]
                               status/revocation/grant of the agents' access to the socket (effective
                               credentials of processes and groups, not only /etc/group)
  worker check                 read-only checks of the claude-worker environment (isolation)
  uninstall [--purge-secrets --confirm-purge DELETE-SECRETS]
                               removes binaries and units; keeps credentials and state unless a purge is confirmed
  account add --alias A (--key-file F | --key-stdin) [--id ID] [--name N] [--agent-ops list,get,…] [--approver USER]… [--no-approve] [--replace-key] [--apply]
  account list | account disable --alias A [--apply] | account enable --alias A [--apply]
  connection add --alias A --engine postgresql|oracle --project P --env dev|qa|staging|prod --host H --port N
                 (--database D | --service-name S | --sid S) --read-user U (--read-password-file F | --read-password-stdin)
                 [--write-user U --write-password-file F] [--tls-mode M] [--ca-file F] [--client-cert-file F --client-key-file F]
                 [--wallet-dir D [--wallet-password-file F]] [--schemas a,b] [--pdb X --instance Y] [--system-identifier N]
                 [--max-rows N --max-bytes N --statement-timeout-ms N --lock-timeout-ms N --max-rows-changed N]
                 [--enable] [--grant-agent test,schemas,tables,columns,query,change] [--apply]
                               registers a connection (created DISABLED unless --enable; production always disabled).
                               Passwords only from a file or stdin, never as arguments. Does not migrate the policy.
  connection propose --alias A --engine aws --project P --env dev|qa|staging --read-user AKIA… --region R --account-id N
        --read-role-arn ARN [--write-role-arn ARN --allowed-writes "ecs update-service,…"] [--deploy-role-arn ARN]
        [--enable] [--grant-agent call[,change[,auto]][,terraform]] --out F
  connection propose --alias A --engine mail --project P --env dev|qa|staging --host IMAP_HOST --port 993 --read-user ADDRESS
        --folder NAME [--folder NAME]… [--enable] [--grant-agent folders,search,get] --out F      (read only)
  connection propose --alias A --engine E --project P --env dev|qa|staging --host H --port N (--database D | --service-name S | --sid S)
                 --read-user U [--write-user U] [--tls-mode M] [--with-ca] [--with-client-cert] [--with-wallet] [--with-wallet-password]
                 [--schemas a,b] [--pdb X --instance Y --system-identifier N] [limits…]
                 [--enable] [--grant-agent OPS [--grant-identity NAME]] --out FILE
                               --enable and --grant-agent enable and grant in the SAME reviewed write (auto and
                               migrate-auto require the full phrase also with --confirm yes-no)
                               WITHOUT root and WITHOUT secrets: writes a canonical proposal with its SHA-256 (never overwrites files)
  connection apply --proposal FILE [--restart] [--ca-file PATH]
                               root + real terminal: shows the proposal, asks for «APPLY <alias> <hash8>», reads passwords without echo
                               from /dev/tty and registers the connection DISABLED (no agent operations, no production)
  change propose migrate-v2|grant|revoke|enable|disable|remove [--alias A] [--identity I] [--ops OPS] --out FILE
                               WITHOUT root and WITHOUT secrets: canonical proposal (SHA-256) of an administrative change. OPS: on a
                               connection test,schemas,tables,columns,query,change,auto,migrate,migrate-auto (auto/migrate-auto = that
                               agent's writes/migrations run WITHOUT human approval; they require change/migrate; never in
                               production); on a Brevo account list,get,create,update
  change propose register-direct --identity USER --uid N --accept-no-isolation --out FILE
                               DIRECT MODE: registers an EXISTING user as an agent WITHOUT operations (no isolation: the risk is
                               accepted explicitly; the confirmation phrase ends in «NO-ISOLATION»). Gives it access to the socket
  change propose revoke-direct --identity USER --out FILE
                               removes a direct-mode identity, all its operations and its access to the socket
  change propose register-container --identity NAME --uid N --out FILE
  change propose revoke-container --identity NAME --out FILE
                               (--context container) agent of a project's workspace: the executor recognises it by its
                               uid in the containers (without capabilities it cannot change it). Registered without operations;
                               removing it removes all its operations. Refused while it has live operations
  change apply --proposal FILE [--restart]
                               root + real terminal: review, «APPLY <kind> <alias|-> <hash8>», atomic write with backup and audit
  policy show                  shows the current policy (version, identities, operations and connection_grants)
  connection credentials propose-write --alias A --write-user U --out FILE
                               ADM-005: prepares (without root, without secrets) adding the write credential to a PostgreSQL
                               dev|qa|staging connection that has none; grants no operations and enables nothing
  connection credentials apply-write --proposal FILE [--restart]
                               applies it (root, real terminal: review, phrase with hash and password without echo ×2)
  connection credentials propose-read --alias A --read-user U --out FILE
                               ADM-006: prepares (without root, without secrets) the REPLACEMENT of the read user/credential of a PostgreSQL dev|qa|staging connection
  connection credentials apply-read --proposal FILE [--restart]
                               applies it (root, real terminal); the new credential is a new file and the old material is removed only after validation
  connection list [--json] | show --alias A | enable --alias A [--prod-acknowledged] [--apply] | disable --alias A [--apply]
  policy migrate-v2 [--apply]  EXPLICITLY migrates policy.json v1 → v2 without granting operations (requires the v0.3 executable installed)
  migrate   [--apply]          creates accounts.json/policy.json from the single v0.1 credential
  platform                     shows the detected platform
  print-unit                   prints the generated systemd unit
  print-worker-command [--claude PATH] [--project DIR]
                               prints the command to run Claude Code as %s in an isolated session

Global options:
  --root DIR                   system root (default /); with another root the real systemctl is NEVER used
  --dry-run                    shows what it would do without changing anything
  --backup-dir DIR             backup directory (default %s; never inside a Go module)
  --allow-unsupported-platform continue on an unsupported platform (at your own risk)
  --context host|container     where the executor runs (default host): sets the origin shown in reviews and
                               how a change is applied (systemctl on the host; the launcher restarts the container)
  --confirm phrase|yes-no      how a reviewed change is confirmed (default phrase). yes-no accepts [y/N] except for
                               escalations (execution without approval, removing a connection, agent without isolation)
  --service-user U --worker-user U --agent-group G --admin-group G   identity names
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin, nil))
}

// run permite inyectar el entorno en las pruebas (mod != nil).
func run(args []string, out, errw io.Writer, stdin io.Reader, mod func(*Env)) int {
	e := newEnv(out)
	n := e.Names
	g := flag.NewFlagSet("secexctl", flag.ContinueOnError)
	g.SetOutput(errw)
	g.StringVar(&e.Root, "root", "/", "")
	g.BoolVar(&e.DryRun, "dry-run", false, "")
	g.StringVar(&e.BackupDir, "backup-dir", defaultBackup, "")
	g.BoolVar(&e.AllowPlat, "allow-unsupported-platform", false, "")
	g.Func("context", "", func(v string) error {
		switch v {
		case "host", "container":
			e.Context = v
			return nil
		}
		return errors.New("--context: host | container")
	})
	g.Func("confirm", "", func(v string) error {
		switch v {
		case "phrase":
			e.ConfirmYesNo = false
		case "yes-no":
			e.ConfirmYesNo = true
		default:
			return errors.New("--confirm: phrase | yes-no")
		}
		return nil
	})
	g.StringVar(&n.Svc, "service-user", n.Svc, "")
	g.StringVar(&n.Worker, "worker-user", n.Worker, "")
	g.StringVar(&n.AgentGrp, "agent-group", n.AgentGrp, "")
	g.StringVar(&n.AdminGrp, "admin-group", n.AdminGrp, "")
	g.Usage = func() { fmt.Fprintf(errw, usage, toolVersion, n.Worker, defaultBackup) }
	if err := g.Parse(args); err != nil {
		return 2
	}
	e.Names = n
	e.Root = filepath.Clean(e.Root)
	if !e.real() { // un entorno de ensayo jamás toca el sistema real (ni systemd, ni useradd, ni groupadd)
		e.NoSystemd = true
		e.NoChown = true
		root := e.Root
		e.Run = func(name string, args ...string) (string, error) {
			return "", fmt.Errorf("with --root %s «%s» is not run on the real system (dry-run root); use --no-identities or a simulated runner", root, name)
		}
	}
	if mod != nil {
		mod(e)
	}
	rest := g.Args()
	if len(rest) == 0 {
		g.Usage()
		return 2
	}
	cmd, rest := rest[0], rest[1:]
	if err := dispatch(e, cmd, rest, errw, stdin); err != nil {
		fmt.Fprintln(errw, "ERROR:", err)
		var ee exitErr
		if errors.As(err, &ee) {
			return ee.code
		}
		return 1
	}
	return 0
}

type exitErr struct {
	code int
	msg  string
}

func (x exitErr) Error() string { return x.msg }

func dispatch(e *Env, cmd string, args []string, errw io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(errw)
	var (
		src, backupID, confirm, alias, id, name, keyFile, agentOps, claude, project, group    string
		list, quiet, purge, noIdent, noAct, apply, keyStdin, replace, noApprove, revokeAgents bool
		approvers                                                                             stringList
	)
	switch cmd {
	case "install", "upgrade":
		fs.StringVar(&src, "src", "", "")
		fs.Var(&approvers, "approver", "")
		fs.StringVar(&agentOps, "agent-ops", "", "")
		fs.BoolVar(&noIdent, "no-identities", false, "")
		fs.BoolVar(&noAct, "no-activate", false, "")
	case "doctor":
		fs.BoolVar(&quiet, "quiet", false, "")
	case "rollback":
		fs.StringVar(&backupID, "backup", "", "")
		fs.BoolVar(&list, "list", false, "")
		fs.BoolVar(&revokeAgents, "revoke-agents", false, "")
	case "agent-access", "worker":
		if len(args) == 0 {
			return fmt.Errorf("%s: missing subcommand", cmd)
		}
		sub := args[0]
		args = args[1:]
		fs.StringVar(&group, "group", "", "")
		if err := fs.Parse(args); err != nil {
			return exitErr{2, ""}
		}
		return accessCmd(e, cmd, sub, group)
	case "uninstall":
		fs.BoolVar(&purge, "purge-secrets", false, "")
		fs.StringVar(&confirm, "confirm-purge", "", "")
	case "migrate":
		fs.BoolVar(&apply, "apply", false, "")
		fs.Var(&approvers, "approver", "")
	case "print-worker-command":
		fs.StringVar(&claude, "claude", "claude", "")
		fs.StringVar(&project, "project", "", "")
	case "change":
		return changeCmd(e, args, errw)
	case "policy":
		if len(args) > 0 && args[0] == "show" {
			if len(args) > 1 {
				return fmt.Errorf("unexpected arguments: %v", args[1:])
			}
			return e.policyShow()
		}
		if len(args) == 0 || args[0] != "migrate-v2" {
			return errors.New("policy: unknown subcommand (migrate-v2|show)")
		}
		fs.BoolVar(&apply, "apply", false, "")
		if err := fs.Parse(args[1:]); err != nil {
			return exitErr{2, ""}
		}
		return e.policyMigrateV2(apply)
	case "connection":
		if len(args) == 0 {
			return errors.New("connection: missing subcommand (propose|apply|add|list|show|enable|disable)")
		}
		return connectionCmd(e, args[0], args[1:], errw, stdin)
	case "account":
		if len(args) == 0 {
			return errors.New("account: missing subcommand (add|list|disable|enable)")
		}
		sub := args[0]
		args = args[1:]
		fs.StringVar(&alias, "alias", "", "")
		fs.StringVar(&id, "id", "", "")
		fs.StringVar(&name, "name", "", "")
		fs.StringVar(&keyFile, "key-file", "", "")
		fs.BoolVar(&keyStdin, "key-stdin", false, "")
		fs.StringVar(&agentOps, "agent-ops", "", "")
		fs.BoolVar(&noApprove, "no-approve", false, "")
		fs.Var(&approvers, "approver", "")
		fs.BoolVar(&replace, "replace-key", false, "")
		fs.BoolVar(&apply, "apply", false, "")
		if err := fs.Parse(args); err != nil {
			return exitErr{2, ""}
		}
		return accountCmd(e, sub, alias, id, name, keyFile, keyStdin, agentOps, noApprove, replace, apply, stdin, approvers)
	}
	if err := fs.Parse(args); err != nil {
		return exitErr{2, ""}
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	ops, err := parseOps(agentOps)
	if err != nil {
		return err
	}
	co := cfgOpts{AgentOps: ops, Approvers: approvers}
	switch cmd {
	case "install", "upgrade":
		return e.deploy(cmd, deployOpts{Src: src, Identities: !noIdent, NoActivate: noAct, cfgOpts: co})
	case "doctor":
		r := e.doctor()
		r.print(e, quiet)
		if r.count("FAIL") > 0 {
			return exitErr{1, "doctor: some checks failed"}
		}
		return nil
	case "rollback":
		if list {
			for _, b := range e.listBackups() {
				e.logf("%s", b)
			}
			return nil
		}
		return e.rollbackTo(backupID, revokeAgents)
	case "uninstall":
		return e.uninstall(uninstallOpts{PurgeSecrets: purge, Confirm: confirm})
	case "migrate":
		return e.mutateConfig("migrate", apply, func() error { _, err := e.migrateConfig(co); return err })
	case "platform":
		p, err := e.detectPlatform()
		if err != nil {
			return err
		}
		e.logf("%s — supported: %v — %s", p, p.Supported, p.Note)
		return nil
	case "print-unit":
		fmt.Fprint(e.Out, unitText(e.Names))
		return nil
	case "print-worker-command":
		fmt.Fprintln(e.Out, workerCommand(e.Names, claude, project))
		return nil
	case "version":
		e.logf("%s", toolVersion)
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func accountCmd(e *Env, sub, alias, id, name, keyFile string, keyStdin bool, agentOps string, noApprove, replace, apply bool, stdin io.Reader, approvers []string) error {
	switch sub {
	case "list":
		return e.accountList()
	case "add":
		if alias == "" || (keyFile == "") == !keyStdin {
			return errors.New("account add: give --alias and exactly one of --key-file or --key-stdin")
		}
		ops, err := parseOps(agentOps)
		if err != nil {
			return err
		}
		return e.accountAdd(accountAddOpts{Alias: alias, ID: id, Name: name, KeyFile: keyFile, KeyStdin: stdin, ReplaceKey: replace, Apply: apply,
			cfgOpts: cfgOpts{AgentOps: ops, NoApprove: noApprove, Approvers: approvers}})
	case "disable", "enable":
		if alias == "" {
			return errors.New("give --alias")
		}
		return e.accountSet(alias, sub == "enable", apply)
	}
	return fmt.Errorf("account: unknown subcommand %q", sub)
}

// workerCommand: Claude Code como identidad dedicada, en una sesión (pty) y un contexto de
// ejecución independientes de la sesión del operador. ProtectHome=tmpfs oculta los homes de
// las personas (credenciales personales); solo se enlaza el home del propio worker.
func workerCommand(n Names, claude, project string) string {
	home := "/home/" + n.Worker
	wd := home
	if project != "" {
		wd = project
	}
	parts := []string{
		"sudo systemd-run --pty --collect --quiet --wait",
		"--uid=" + n.Worker, "--gid=" + n.Worker,
		"--working-directory=" + shq(wd),
		"--setenv=HOME=" + home, "--setenv=USER=" + n.Worker, "--setenv=LOGNAME=" + n.Worker, "--setenv=TERM=${TERM:-xterm-256color}",
		"-p NoNewPrivileges=yes", "-p PrivateTmp=yes", "-p ProtectSystem=strict", "-p ProtectHome=tmpfs",
		"-p BindPaths=" + home, "-p CapabilityBoundingSet=", "-p RestrictSUIDSGID=yes", "-p ProtectKernelTunables=yes",
		"-p ProtectControlGroups=yes", "-p RestrictNamespaces=yes", "-p LockPersonality=yes",
		"-- " + shq(claude),
	}
	return strings.Join(parts, " \\\n  ")
}

func shq(s string) string {
	if !strings.ContainsAny(s, " '\"$`\\") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func accessCmd(e *Env, cmd, sub, group string) error {
	switch {
	case cmd == "agent-access" && sub == "status":
		return e.agentAccessStatus(group)
	case cmd == "agent-access" && sub == "revoke":
		return e.agentAccessSet(false, group)
	case cmd == "agent-access" && sub == "grant":
		return e.agentAccessSet(true, group)
	case cmd == "worker" && sub == "check":
		r := e.workerCheck()
		r.print(e, false)
		if r.count("FAIL") > 0 {
			return exitErr{1, "worker check: some checks failed"}
		}
		return nil
	}
	return fmt.Errorf("%s: unknown subcommand %q", cmd, sub)
}

// credentialsCmd: «connection credentials propose-write|apply-write» (ADM-005).
func credentialsCmd(e *Env, args []string, errw io.Writer) error {
	if len(args) == 0 {
		return errors.New("connection credentials: missing subcommand (propose-write|apply-write|propose-read|apply-read)")
	}
	fs := flag.NewFlagSet("connection credentials "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	var p writeCredProposal
	var rp readCredProposal
	var out, file string
	var restart bool
	switch args[0] {
	case "propose-write":
		fs.StringVar(&p.Alias, "alias", "", "")
		fs.StringVar(&p.WriteUser, "write-user", "", "")
		fs.StringVar(&out, "out", "", "")
	case "apply-write":
		fs.StringVar(&file, "proposal", "", "")
		fs.BoolVar(&restart, "restart", false, "")
	case "propose-read":
		fs.StringVar(&rp.Alias, "alias", "", "")
		fs.StringVar(&rp.ReadUser, "read-user", "", "")
		fs.StringVar(&out, "out", "", "")
	case "apply-read":
		fs.StringVar(&file, "proposal", "", "")
		fs.BoolVar(&restart, "restart", false, "")
	default:
		return fmt.Errorf("connection credentials: unknown subcommand %q (propose-write|apply-write|propose-read|apply-read)", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return exitErr{2, ""}
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	switch args[0] {
	case "propose-write":
		return e.writeCredPropose(&p, out)
	case "propose-read":
		return e.readCredPropose(&rp, out)
	case "apply-read":
		return e.readCredApply(file, restart)
	}
	return e.writeCredApply(file, restart)
}

func connectionCmd(e *Env, sub string, args []string, errw io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("connection "+sub, flag.ContinueOnError)
	fs.SetOutput(errw)
	var (
		o                     connAddOpts
		alias                 string
		apply, prodAck, enabl bool
		schemas, grant        string
		lim                   [5]int
	)
	var prop connProposal
	var propOut, propFile string
	var withCA, withCert, withWallet, withWalletPw, restart, asJSON bool
	if sub == "credentials" {
		return credentialsCmd(e, args, errw)
	}
	switch sub {
	case "propose":
		fs.StringVar(&prop.Alias, "alias", "", "")
		fs.StringVar(&prop.Engine, "engine", "", "")
		fs.StringVar(&prop.Project, "project", "", "")
		fs.StringVar(&prop.Environment, "env", "", "")
		fs.StringVar(&prop.Host, "host", "", "")
		fs.IntVar(&prop.Port, "port", 0, "")
		fs.StringVar(&prop.Database, "database", "", "")
		fs.StringVar(&prop.ServiceName, "service-name", "", "")
		fs.StringVar(&prop.SID, "sid", "", "")
		fs.StringVar(&prop.ReadUser, "read-user", "", "")
		fs.StringVar(&prop.WriteUser, "write-user", "", "")
		fs.StringVar(&schemas, "schemas", "", "")
		var tlsMode, pdb, instance, sysid string
		fs.StringVar(&tlsMode, "tls-mode", "", "")
		fs.BoolVar(&withCA, "with-ca", false, "")
		fs.BoolVar(&withCert, "with-client-cert", false, "")
		fs.BoolVar(&withWallet, "with-wallet", false, "")
		fs.BoolVar(&withWalletPw, "with-wallet-password", false, "")
		fs.StringVar(&pdb, "pdb", "", "")
		fs.StringVar(&instance, "instance", "", "")
		fs.StringVar(&sysid, "system-identifier", "", "")
		for i, n := range []string{"max-rows", "max-bytes", "statement-timeout-ms", "lock-timeout-ms", "max-rows-changed"} {
			fs.IntVar(&lim[i], n, 0, "")
		}
		fs.StringVar(&propOut, "out", "", "")
		fs.BoolVar(&prop.Enable, "enable", false, "")
		var grantAgent string
		fs.StringVar(&grantAgent, "grant-agent", "", "")
		fs.StringVar(&prop.GrantIdentity, "grant-identity", "", "")
		var awsRegion, awsAccount, awsReadRole, awsWriteRole, awsWrites, awsDeployRole string
		fs.StringVar(&awsDeployRole, "deploy-role-arn", "", "")
		fs.StringVar(&awsRegion, "region", "", "")
		fs.StringVar(&awsAccount, "account-id", "", "")
		fs.StringVar(&awsReadRole, "read-role-arn", "", "")
		fs.StringVar(&awsWriteRole, "write-role-arn", "", "")
		fs.StringVar(&awsWrites, "allowed-writes", "", "")
		var folders []string
		fs.Func("folder", "", func(v string) error { folders = append(folders, v); return nil })
		if err := fs.Parse(args); err != nil {
			return exitErr{2, ""}
		}
		if len(folders) > 0 || prop.Engine == "mail" {
			prop.Mail = &propMail{Folders: folders}
		}
		if prop.Engine == "aws" || awsRegion != "" || awsAccount != "" || awsReadRole != "" || awsWriteRole != "" || awsWrites != "" || awsDeployRole != "" {
			prop.AWS = &propAWS{Region: awsRegion, AccountID: awsAccount, ReadRoleARN: awsReadRole, WriteRoleARN: awsWriteRole, DeployRoleARN: awsDeployRole}
			for _, w := range strings.Split(awsWrites, ",") {
				if w = strings.TrimSpace(w); w != "" {
					prop.AWS.AllowedWrites = append(prop.AWS.AllowedWrites, w)
				}
			}
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		if grantAgent != "" {
			prop.GrantAgent = strings.Split(grantAgent, ",")
		}
		if tlsMode != "" || withCA || withCert || withWallet || withWalletPw {
			prop.TLS = &propTLS{Mode: tlsMode, CA: withCA, ClientCert: withCert, Wallet: withWallet, WalletPassword: withWalletPw}
		}
		if pdb != "" || instance != "" || sysid != "" {
			prop.Pin = &propPin{SystemIdentifier: sysid, PDB: pdb, Instance: instance}
		}
		if schemas != "" {
			prop.Schemas = strings.Split(schemas, ",")
		}
		for i, n := range []string{"max_rows", "max_bytes", "statement_timeout_ms", "lock_timeout_ms", "max_rows_changed"} {
			if lim[i] != 0 {
				if prop.Limits == nil {
					prop.Limits = map[string]int{}
				}
				prop.Limits[n] = lim[i]
			}
		}
		return e.connPropose(&prop, propOut)
	case "apply":
		var caFile string
		fs.StringVar(&propFile, "proposal", "", "")
		fs.BoolVar(&restart, "restart", false, "")
		fs.StringVar(&caFile, "ca-file", "", "")
		if err := fs.Parse(args); err != nil {
			return exitErr{2, ""}
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		return e.connApply(propFile, restart, caFile)
	case "list":
		fs.BoolVar(&asJSON, "json", false, "")
	case "show", "disable":
		fs.StringVar(&alias, "alias", "", "")
		fs.BoolVar(&apply, "apply", false, "")
	case "enable":
		fs.StringVar(&alias, "alias", "", "")
		fs.BoolVar(&prodAck, "prod-acknowledged", false, "")
		fs.BoolVar(&apply, "apply", false, "")
	case "add":
		fs.StringVar(&o.Alias, "alias", "", "")
		fs.StringVar(&o.ID, "id", "", "")
		fs.StringVar(&o.Engine, "engine", "", "")
		fs.StringVar(&o.Project, "project", "", "")
		fs.StringVar(&o.Env, "env", "", "")
		fs.StringVar(&o.Host, "host", "", "")
		fs.IntVar(&o.Port, "port", 0, "")
		fs.StringVar(&o.Database, "database", "", "")
		fs.StringVar(&o.ServiceName, "service-name", "", "")
		fs.StringVar(&o.SID, "sid", "", "")
		fs.StringVar(&o.ReadUser, "read-user", "", "")
		fs.StringVar(&o.ReadPwFile, "read-password-file", "", "")
		fs.BoolVar(&o.ReadPwStdin, "read-password-stdin", false, "")
		fs.StringVar(&o.WriteUser, "write-user", "", "")
		fs.StringVar(&o.WritePwFile, "write-password-file", "", "")
		fs.StringVar(&o.TLSMode, "tls-mode", "", "")
		fs.StringVar(&o.CAFile, "ca-file", "", "")
		fs.StringVar(&o.CertFile, "client-cert-file", "", "")
		fs.StringVar(&o.KeyFile, "client-key-file", "", "")
		fs.StringVar(&o.WalletDir, "wallet-dir", "", "")
		fs.StringVar(&o.WalletPwFile, "wallet-password-file", "", "")
		fs.StringVar(&schemas, "schemas", "", "")
		fs.StringVar(&o.PDB, "pdb", "", "")
		fs.StringVar(&o.Instance, "instance", "", "")
		fs.StringVar(&o.SysID, "system-identifier", "", "")
		for i, n := range []string{"max-rows", "max-bytes", "statement-timeout-ms", "lock-timeout-ms", "max-rows-changed"} {
			fs.IntVar(&lim[i], n, 0, "")
		}
		fs.BoolVar(&enabl, "enable", false, "")
		fs.StringVar(&grant, "grant-agent", "", "")
		fs.BoolVar(&apply, "apply", false, "")
	default:
		return fmt.Errorf("connection: unknown subcommand %q", sub)
	}
	if err := fs.Parse(args); err != nil {
		return exitErr{2, ""}
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	switch sub {
	case "list":
		if asJSON {
			return e.connListJSON()
		}
		return e.connList()
	case "show":
		if alias == "" {
			return errors.New("give --alias")
		}
		return e.connShow(alias)
	case "enable", "disable":
		if alias == "" {
			return errors.New("give --alias (explicit: never acts on several connections)")
		}
		return e.connSet(alias, sub == "enable", prodAck, apply)
	}
	o.Apply, o.Enable, o.Stdin = apply, enabl, stdin
	if schemas != "" {
		o.Schemas = strings.Split(schemas, ",")
	}
	if grant != "" {
		o.GrantAgent = strings.Split(grant, ",")
	}
	for i, n := range []string{"max_rows", "max_bytes", "statement_timeout_ms", "lock_timeout_ms", "max_rows_changed"} {
		if lim[i] != 0 {
			if o.Limits == nil {
				o.Limits = map[string]int{}
			}
			o.Limits[n] = lim[i]
		}
	}
	return e.connAdd(o)
}

// changeCmd: «change propose KIND …» (sin root) y «change apply» (root + terminal): cambios sin secretos del flujo interactivo.
func changeCmd(e *Env, args []string, errw io.Writer) error {
	if len(args) == 0 {
		return errors.New("change: missing subcommand (propose KIND | apply)")
	}
	fs := flag.NewFlagSet("change "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	switch args[0] {
	case "apply":
		var file string
		var restart bool
		fs.StringVar(&file, "proposal", "", "")
		fs.BoolVar(&restart, "restart", false, "")
		if err := fs.Parse(args[1:]); err != nil {
			return exitErr{2, ""}
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		return e.changeApply(file, restart)
	case "propose":
		if len(args) < 2 {
			return errors.New("change propose: give the kind (migrate-v2|grant|revoke|enable|disable|remove|register-direct|revoke-direct|register-container|revoke-container)")
		}
		var c changeProposal
		var out, ops string
		switch args[1] {
		case "migrate-v2":
			c.Kind = kindMigrate
		case "grant", "revoke":
			c.Kind = kindGrants
			fs.StringVar(&c.Alias, "alias", "", "")
			fs.StringVar(&c.Identity, "identity", "", "")
			fs.StringVar(&ops, "ops", "", "")
		case "enable":
			c.Kind = kindEnable
			fs.StringVar(&c.Alias, "alias", "", "")
		case "disable":
			c.Kind = kindDisable
			fs.StringVar(&c.Alias, "alias", "", "")
		case "remove":
			c.Kind = kindRemove
			fs.StringVar(&c.Alias, "alias", "", "")
		case "register-direct":
			c.Kind = kindRegisterDirect
			fs.StringVar(&c.Identity, "identity", "", "")
			fs.Func("uid", "", func(v string) error {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil {
					return errors.New("numeric uid")
				}
				u := uint32(n)
				c.UID = &u
				return nil
			})
			fs.BoolVar(&c.AcceptNoIsolation, "accept-no-isolation", false, "")
		case "revoke-direct":
			c.Kind = kindRevokeDirect
			fs.StringVar(&c.Identity, "identity", "", "")
		case "register-container", "revoke-container":
			c.Kind = kindRegisterContainer
			if args[1] == "revoke-container" {
				c.Kind = kindRevokeContainer
			} else {
				fs.Func("uid", "", func(v string) error {
					n, err := strconv.ParseUint(v, 10, 32)
					if err != nil {
						return errors.New("numeric uid")
					}
					u := uint32(n)
					c.UID = &u
					return nil
				})
			}
			fs.StringVar(&c.Identity, "identity", "", "")
		default:
			return fmt.Errorf("change propose: unknown kind %q", args[1])
		}
		fs.StringVar(&out, "out", "", "")
		if err := fs.Parse(args[2:]); err != nil {
			return exitErr{2, ""}
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		if c.Kind == kindGrants {
			if ops == "" {
				return errors.New("give --ops (connection: test,schemas,tables,columns,query,change; Brevo account: list,get,create,update)")
			}
			list := strings.Split(ops, ",")
			if args[1] == "grant" {
				c.Grant = list
			} else {
				c.Revoke = list
			}
		}
		return e.changePropose(&c, out)
	}
	return fmt.Errorf("change: unknown subcommand %q", args[0])
}
