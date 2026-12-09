package main

// Guided reconciliation of an operation whose result is unknown («indeterminate»): the tool shows what it was, asks
// the executor to check what really happened (the database for PostgreSQL, CloudTrail for AWS) and, when the check
// is conclusive, records that with one confirmation. When it is not, it says how to check by hand and records what
// the operator states, on their own responsibility, with the typed phrase.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"example.com/secure-executor/internal/ops"
)

// reconcileCmd is how the operator runs this command (ws passes «ws reconcile»).
func reconcileCmd() string {
	if c := os.Getenv("SECEX_RECONCILE_CMD"); c != "" {
		return c
	}
	return "secure-exec-admin db-operations reconcile"
}

type listedOp struct {
	OpID       string `json:"opId"`
	Connection string `json:"connection"`
	Kind       string `json:"kind"`
	Resource   string `json:"resource"`
	CreatedAt  string `json:"createdAt"`
	ErrorCode  string `json:"errorCode"`
	Reconcile  bool   `json:"reconcileRequired"`
}

// toReconcile lists the operations waiting for reconciliation.
func toReconcile() []listedOp {
	var l struct {
		Operations []listedOp `json:"operations"`
	}
	getJSON("/admin/v1/db-operations?state=indeterminate", &l)
	var out []listedOp
	for _, o := range l.Operations {
		if o.Reconcile {
			out = append(out, o)
		}
	}
	return out
}

func printToReconcile() {
	l := toReconcile()
	if len(l) == 0 {
		fmt.Fprintln(stdout, "Nothing to reconcile: no operation has an unknown result.")
		return
	}
	fmt.Fprintf(stdout, "%d operation(s) with an unknown result (the agent cannot retry them until you reconcile them):\n", len(l))
	for _, o := range l {
		fmt.Fprintf(stdout, "  %s  %-28s %-24s %s  %s\n", o.OpID[:8], what(o.Kind, o.Resource), o.Connection, shortTime(o.CreatedAt), o.ErrorCode)
	}
	fmt.Fprintf(stdout, "Reconcile one with: %s %s\n", reconcileCmd(), l[0].OpID[:8])
}

// resolveID accepts a full operation id or the start of one (at least 6 characters) among those to reconcile.
func resolveID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if ops.ValidID(s) {
		return s
	}
	if len(s) < 6 || strings.Trim(s, "0123456789abcdef") != "" {
		fatal(2, "invalid operation ID: give the id the agent or «%s» shows (at least its first 8 characters)", strings.TrimSuffix(reconcileCmd(), " reconcile"))
	}
	var match []string
	for _, o := range toReconcile() {
		if strings.HasPrefix(o.OpID, s) {
			match = append(match, o.OpID)
		}
	}
	switch len(match) {
	case 0:
		fatal(1, "no operation to reconcile starts with %s (run it without an id to list them)", s)
	case 1:
		return match[0]
	}
	fatal(1, "%d operations to reconcile start with %s: give more characters", len(match), s)
	return ""
}

func what(kind, resource string) string {
	switch kind {
	case "aws_call":
		return "aws " + resource
	case "tf_apply":
		return "terraform " + resource
	}
	return kind + " " + resource
}

func shortTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// where names what the check looks at.
func where(d dbDetail) string {
	if d.Engine == "aws" {
		return "AWS"
	}
	return "the database"
}

var errorMeaning = map[string]string{
	"aws_timeout":   "the AWS call ran out of time: it may or may not have reached AWS",
	"aws_uncertain": "the AWS call ended without a clear answer",
}

// guidedReconcile is «reconcile ID» without flags.
func guidedReconcile(id string) {
	requireIsolatedTerminal("reconcile")
	var d dbDetail
	getJSON("/admin/v1/db-operations/"+id, &d)
	if d.State != "indeterminate" || !d.Reconcile {
		fatal(1, "operation %s does not need reconciling (state %s)", id[:8], d.State)
	}
	w := func(f string, a ...any) { fmt.Fprintf(stdout, f+"\n", a...) }
	w("Operation %s has an UNKNOWN result: the executor cannot tell whether it was applied.", id[:8])
	w("  What     : %s", what(d.Kind, d.Resource))
	w("  Where    : %s (project %s, %s)", d.Connection, d.Project, d.Environment)
	w("  Asked by : %s, %s", d.Requester.Name, shortTime(d.CreatedAt))
	why := d.ErrorCode
	if m := errorMeaning[d.ErrorCode]; m != "" {
		why += " (" + m + ")"
	}
	if why != "" {
		w("  Why      : %s", why)
	}
	if r := d.Review; r != nil && r.Command != "" {
		w("  Call     : %s", oneLine(visibleSQL(r.Command), 300))
	}
	check := "in the database"
	if d.Engine == "aws" {
		check = "in CloudTrail"
	}
	w("\nChecking %s…", check)
	var pr struct {
		State string `json:"state"`
		Note  string `json:"note"`
	}
	b, code, err := api("POST", "/admin/v1/db-operations/"+id+"/verify", nil)
	if err != nil || code != 200 || json.Unmarshal(b, &pr) != nil {
		pr.State, pr.Note = "inconclusive", "the executor could not check it"
	}
	w("  %s", pr.Note)
	in := bufio.NewReader(stdin)
	if pr.State == ops.ResApplied || pr.State == ops.ResNotApplied {
		verb := map[string]string{ops.ResApplied: "WAS applied", ops.ResNotApplied: "was NOT applied"}[pr.State]
		fmt.Fprintf(stdout, "\nConclusion: it %s.\nRecord it like that? [y/N] ", verb)
		if !yes(in) {
			fatal(1, "not reconciled")
		}
		reconcilePost(id, pr.State, evidence(pr.Note), false)
		return
	}
	w("\nThe executor cannot settle it by itself. Check it yourself:")
	manualSteps(d)
	fmt.Fprint(stdout, "\nWhat did you find? [a] it was applied · [n] it was NOT applied · [Enter] cancel: ")
	res := ""
	switch strings.ToLower(readLine(in)) {
	case "a", "applied":
		res = ops.ResApplied
	case "n", "not applied", "not_applied":
		res = ops.ResNotApplied
	default:
		fatal(1, "not reconciled")
	}
	fmt.Fprint(stdout, "What did you check? One line (10-500 characters, recorded in the audit, no keys):\n> ")
	note := readLine(in)
	if err := ops.ValidEvidence(note); err != nil {
		fatal(2, "not reconciled: %v", err)
	}
	want := "reconcile " + id[:8] + " " + res
	fmt.Fprintf(stdout, "You state, on your own responsibility, that it %s.\nTo confirm, type exactly: %s\n> ",
		map[string]string{ops.ResApplied: "WAS applied", ops.ResNotApplied: "was NOT applied"}[res], want)
	if readLine(in) != want {
		fatal(1, "wrong confirmation: not reconciled")
	}
	reconcilePost(id, res, note, true)
}

// manualSteps says how to check by hand where the operation ran.
func manualSteps(d dbDetail) {
	w := func(f string, a ...any) { fmt.Fprintf(stdout, f+"\n", a...) }
	if d.Engine != "aws" {
		w("  Look in the database of %s whether %s happened (%s).", d.Connection, d.Resource, d.Kind)
		return
	}
	region, account := "REGION", "ACCOUNT"
	if r := d.Review; r != nil {
		region, account = r.Region, r.Account
	}
	from := d.CreatedAt
	if t, err := time.Parse(time.RFC3339Nano, d.CreatedAt); err == nil {
		from = t.UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	}
	w("  With your own AWS credentials for account %s, look for what the session secex-%s did:", account, d.OpID)
	w("    aws cloudtrail lookup-events --region %s \\", region)
	w("      --lookup-attributes AttributeKey=Username,AttributeValue=secex-%s --start-time %s", d.OpID, from)
	w("  A change event without «errorCode» means it was applied. Nothing at all, 20 minutes after the operation, means it was not.")
	if d.Kind == "aws_call" && strings.HasPrefix(d.Resource, "ssm send-command") {
		w("  For ssm send-command you can also list the commands the instance received: aws ssm list-commands --region %s", region)
	}
}

func reconcilePost(id, res, note string, attest bool) {
	b, code, err := api("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": res, "evidence": note, "attest": attest})
	if err != nil {
		fatal(1, "%v", err)
	}
	if code != 200 {
		fatal(1, "not reconciled: %s", serverMessage(b))
	}
	how := "checked by the executor"
	if attest {
		how = "stated by you"
	}
	fmt.Fprintf(stdout, "✓ Reconciled %s: %s (%s).\n", id[:8], map[string]string{ops.ResApplied: "applied", ops.ResNotApplied: "not applied"}[res], how)
	if res == ops.ResNotApplied {
		fmt.Fprintln(stdout, "  The agent may prepare it again if it is still needed; that is a new operation, approved again.")
	} else {
		fmt.Fprintln(stdout, "  Tell the agent it was applied, so it does not prepare it again.")
	}
}

// serverMessage turns a server error body into one readable line.
func serverMessage(b []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return e.Error
	}
	return oneLine(string(b), 300)
}

// evidence makes the check's note a valid evidence note (10-500 characters).
func evidence(note string) string {
	note = oneLine(note, 480)
	if len(note) < 10 {
		note = "checked by the executor: " + note
	}
	return note
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func readLine(in *bufio.Reader) string {
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

func yes(in *bufio.Reader) bool {
	switch strings.ToLower(readLine(in)) {
	case "y", "yes", "s", "sí", "si":
		return true
	}
	return false
}
