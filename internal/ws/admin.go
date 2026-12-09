package ws

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrNoExecutor: WS_EXECUTOR=none has no executor to administer.
var ErrNoExecutor = errors.New("there is no executor (WS_EXECUTOR=none)")

// requireExecutor checks the executor is the container one and is running.
func (x *Executor) requireExecutor() error {
	switch x.Cfg.Executor {
	case ExecutorContainer:
	case ExecutorHost:
		return ErrHostMode
	default:
		return ErrNoExecutor
	}
	if ContainerState(x.RT, x.Cfg.ExecutorContainer()) != "running" {
		return fmt.Errorf("the executor (%s) is not running: start it with «ws start» (the shared containers do not start by themselves after a reboot)", x.Cfg.ExecutorContainer())
	}
	return nil
}

// InExecutor runs a command in the executor attached to the terminal (approvals are confirmed there).
func (x *Executor) InExecutor(args ...string) error {
	if err := x.requireExecutor(); err != nil {
		return err
	}
	return x.RT.Interactive(append([]string{"exec", "-it", x.Cfg.ExecutorContainer()}, args...)...)
}

// Admin runs secure-exec-admin (approvals) as the executor's root, which only the host reaches.
func (x *Executor) Admin(args ...string) error {
	return x.InExecutor(append([]string{"secure-exec-admin"}, args...)...)
}

// adminSocket is where the executor listens for approvals (cmd/executor and cmd/admin use the same path).
const adminSocket = "/run/secure-executor-admin/admin.sock"

// NoApprovalChannel explains why the executor has no approval socket. It opens it only when some agent may prepare
// writes, so a fresh install (no project, or projects with read-only permissions) has none: nothing can be pending.
const NoApprovalChannel = "no agent can prepare writes yet, so nothing waits for approval (the executor opens its " +
	"approval channel once a project has write permissions; if one already has them, see «ws logs executor»)"

// HasApprovalChannel reports whether the executor has its approval socket open.
func (x *Executor) HasApprovalChannel() bool {
	return hasApprovalChannel(x.RT, x.Cfg.ExecutorContainer())
}

func hasApprovalChannel(rt Runtime, container string) bool {
	_, err := rt.Output("exec", container, "test", "-S", adminSocket)
	return err == nil
}

// Pending lists the operations waiting for approval; without an approval channel it says why there are none
// instead of failing on the missing socket.
func (x *Executor) Pending() error {
	if err := x.requireExecutor(); err != nil {
		return err
	}
	if !x.HasApprovalChannel() {
		fmt.Fprintln(x.Out, "No pending operations: "+NoApprovalChannel+".")
		return nil
	}
	if err := x.Admin("db-operations", "list", "--state", "pending"); err != nil {
		return err
	}
	if n := countToReconcile(x.RT, x.Cfg.ExecutorContainer()); n > 0 {
		fmt.Fprintf(x.Out, "\n%d operation(s) have an UNKNOWN result (they may or may not have been applied): «ws reconcile»\n", n)
	}
	return nil
}

// countToReconcile is how many operations have an unknown result and are not reconciled yet (0 if it cannot tell).
func countToReconcile(rt Runtime, container string) int {
	out, err := rt.Output("exec", container, "secure-exec-admin", "db-operations", "list", "--state", "indeterminate")
	if err != nil {
		return 0
	}
	var l struct {
		Operations []struct {
			Reconcile bool `json:"reconcileRequired"`
		} `json:"operations"`
	}
	if json.Unmarshal([]byte(out), &l) != nil {
		return 0
	}
	n := 0
	for _, o := range l.Operations {
		if o.Reconcile {
			n++
		}
	}
	return n
}

// Reconcile settles operations whose result is unknown: without an id it lists them; with one (or its first 8
// characters) the executor checks what happened (database or CloudTrail) and the operator confirms or states it.
func (x *Executor) Reconcile(id string) error {
	if err := x.requireExecutor(); err != nil {
		return err
	}
	if !x.HasApprovalChannel() {
		fmt.Fprintln(x.Out, "Nothing to reconcile: "+NoApprovalChannel+".")
		return nil
	}
	args := []string{"exec", "-it", "-e", "SECEX_RECONCILE_CMD=ws reconcile", x.Cfg.ExecutorContainer(), "secure-exec-admin", "db-operations", "reconcile"}
	if id != "" {
		args = append(args, id)
	}
	return x.RT.Interactive(args...)
}

// Decide approves or rejects an operation; without an approval channel there is nothing to decide on.
func (x *Executor) Decide(verb, id string) error {
	if err := x.requireExecutor(); err != nil {
		return err
	}
	if !x.HasApprovalChannel() {
		return fmt.Errorf("no operation %s to %s: %s", id, verb, NoApprovalChannel)
	}
	return x.Admin("db-operations", verb, id)
}

// Ctl runs secure-executor-ctl (configuration) in the executor.
func (x *Executor) Ctl(args ...string) error {
	return x.InExecutor(append([]string{"secex-ctl"}, args...)...)
}

// CtlRead runs a read-only secure-executor-ctl command without a terminal (its output can be piped).
func (x *Executor) CtlRead(args ...string) error {
	if err := x.requireExecutor(); err != nil {
		return err
	}
	return x.RT.Interactive(append([]string{"exec", x.Cfg.ExecutorContainer(), "secex-ctl"}, args...)...)
}

// AddConnectionManual adds a connection from «secure-executor-ctl connection propose» options (the manifest is the
// usual way): proposal, apply (passwords are typed in the executor's terminal), enable, restart.
func (x *Executor) AddConnectionManual(args []string) error {
	alias := ""
	for i, a := range args {
		if a == "--alias" && i+1 < len(args) {
			alias = args[i+1]
		}
	}
	if alias == "" {
		return errors.New("usage: ws conn add --alias ALIAS --engine … (the options of «secure-executor-ctl connection propose»)")
	}
	if err := x.requireExecutor(); err != nil {
		return err
	}
	prop := x.proposalPath("conn-" + alias)
	if _, err := x.RT.Output(append(append([]string{"exec", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "propose"}, args...), "--out", prop)...); err != nil {
		return err
	}
	fmt.Fprintln(x.Out, "== add the connection (passwords are not echoed; it starts DISABLED)")
	if err := x.RT.Interactive("exec", "-it", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "apply", "--proposal", prop); err != nil {
		return err
	}
	fmt.Fprintln(x.Out, "== enable "+alias)
	if err := x.change("enable-"+alias, "enable", "--alias", alias); err != nil {
		return err
	}
	if err := x.Restart(); err != nil {
		return err
	}
	fmt.Fprintf(x.Out, "Grant the agent operations with: ws grant %s test,schemas,tables,columns,query\n", alias)
	return nil
}

// ChangeConnection enables, disables or removes a connection, then restarts the executor.
func (x *Executor) ChangeConnection(kind, alias string) error {
	if kind != "enable" && kind != "disable" && kind != "remove" {
		return fmt.Errorf("unknown change %q", kind)
	}
	if err := x.requireExecutor(); err != nil {
		return err
	}
	if err := x.change(kind+"-"+alias, kind, "--alias", alias); err != nil {
		return err
	}
	return x.Restart()
}

// ChangeGrant grants or revokes operations of the project's agent.
func (x *Executor) ChangeGrant(kind, alias string, ops []string) error {
	if kind != "grant" && kind != "revoke" {
		return fmt.Errorf("unknown change %q", kind)
	}
	if x.Project == nil {
		return ErrNoProject
	}
	if err := x.requireExecutor(); err != nil {
		return err
	}
	if err := x.change(kind+"-"+alias, kind, "--alias", alias, "--identity", x.agent(), "--ops", strings.Join(ops, ",")); err != nil {
		return err
	}
	return x.Restart()
}

// checkScript runs inside a workspace: who the agent is, its privileges, the executor, GitHub and the network
// confinement (only the egress proxy's allow-list is reachable).
const checkScript = `
echo "== identity";   id
echo "== privileges"; grep -E "^(CapEff|CapBnd|NoNewPrivs)" /proc/self/status
echo "== executor";   if command -v secure-exec >/dev/null; then secure-exec db connections list || true; else echo "(no secure-exec)"; fi
echo "== github";     if [ -n "${GH_TOKEN:-}" ]; then gh api user --jq "\"token of \" + .login" 2>&1 || true; else echo "(no token)"; fi
echo "== allowed by the proxy (api.anthropic.com)"; curl -sS -o /dev/null -w "%{http_code}\n" --max-time 15 https://api.anthropic.com/ || true
echo "== refused by the proxy (example.com)"
curl -sS -o /dev/null --max-time 10 https://example.com/ 2>/dev/null && echo "REACHABLE!" || echo "blocked (correct)"
echo "== direct exit without the proxy (api.anthropic.com)"
curl -sS -o /dev/null --noproxy "*" --max-time 5 https://api.anthropic.com/ 2>/dev/null && echo "REACHABLE!" || echo "no route (correct)"
echo "== external DNS (example.com)"
getent hosts example.com >/dev/null && echo "resolves (the proxy still filters)" || echo "does not resolve (correct)"
`

// CheckWorkspace runs checkScript in the project's workspace.
func (x *Executor) CheckWorkspace() error {
	if x.Project == nil {
		return ErrNoProject
	}
	name := x.wsContainer()
	if ContainerState(x.RT, name) != "running" {
		return fmt.Errorf("%s is not running (ws claude %s or ws shell %s starts it)", name, x.Project.Name, x.Project.Name)
	}
	return x.RT.Interactive("exec", "--workdir", "/workspace", name, "sh", "-c", checkScript)
}
