package main

// Subárbol «db-operations» del canal administrativo (F4): revisar, aprobar, rechazar y conciliar escrituras de bases de datos.
// Misma disciplina que Brevo: terminal interactivo aislado, el hash se RECALCULA localmente a partir de lo mostrado y la
// confirmación exige escribir «aprobar <hash12>». El servidor decide por SO_PEERCRED; esto solo ayuda a revisar.

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
)

type dbDetail struct {
	OpID          string          `json:"opId"`
	State         string          `json:"state"`
	Connection    string          `json:"connection"`
	ConnectionID  string          `json:"connectionId"`
	Connector     string          `json:"connector"`
	Operation     string          `json:"operation"`
	Kind          string          `json:"kind"`
	Project       string          `json:"project"`
	Environment   string          `json:"environment"`
	Engine        string          `json:"engine"`
	Resource      string          `json:"resource"`
	PayloadSHA256 string          `json:"payloadSHA256"`
	CreatedAt     string          `json:"createdAt"`
	ExpiresAt     string          `json:"expiresAt"`
	ErrorCode     string          `json:"errorCode"`
	Reconcile     bool            `json:"reconcileRequired"`
	Payload       json.RawMessage `json:"payload"`
	Requester     struct {
		Name string `json:"name"`
		UID  uint32 `json:"uid"`
		PID  int32  `json:"pid"`
	} `json:"requester"`
	Review *struct {
		Op           string   `json:"op"`
		Table        string   `json:"table"`
		SQL          string   `json:"sql"`
		Columns      []string `json:"columns"`
		Values       []string `json:"values"`
		Predicate    []string `json:"predicate"`
		ExpectedRows int      `json:"expectedRows"`
		SnapshotRows int      `json:"snapshotRows"`
		SamplePKs    []string `json:"samplePks"`
		PK           []string `json:"pk"`
		Triggers     []string `json:"triggers"`
		RLS          bool     `json:"rowLevelSecurity"`
		Warnings     []string `json:"warnings"`
		Statements   int      `json:"statements"`
		// conexiones aws
		Command string `json:"command"`
		Account string `json:"account"`
		Region  string `json:"region"`
		Role    string `json:"role"`
		// Terraform
		Name        string   `json:"name"`
		Files       []string `json:"files"`
		FilesSHA256 string   `json:"filesSHA256"`
		PlanRole    string   `json:"planRole"`
		DeployRole  string   `json:"deployRole"`
	} `json:"review"`
}

func dbOpsUsage() { usage() }

func dbOpsMain(a []string) {
	if len(a) == 0 {
		dbOpsUsage()
	}
	switch a[0] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		state := fs.String("state", "", "filter by state")
		_ = fs.Parse(a[1:])
		b, code, err := api("GET", "/admin/v1/db-operations?state="+*state, nil)
		if err != nil {
			fatal(1, "%v", err)
		}
		if code != 200 {
			fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
		}
		fmt.Fprintln(stdout, string(b))
	case "show":
		if len(a) != 2 {
			dbOpsUsage()
		}
		var d dbDetail
		getJSON("/admin/v1/db-operations/"+validID(a[1]), &d)
		printDBDetail(d)
	case "get": // JSON completo (incluido el contenido) para herramientas como «ws tf apply»
		if len(a) != 2 {
			dbOpsUsage()
		}
		rawJSON("GET", "/admin/v1/db-operations/"+validID(a[1]), nil)
	case "tf-session":
		if len(a) != 2 {
			dbOpsUsage()
		}
		rawJSON("POST", "/admin/v1/db-operations/"+validID(a[1])+"/tf-session", map[string]string{})
	case "tf-approve":
		fs := flag.NewFlagSet("tf-approve", flag.ExitOnError)
		sha := fs.String("sha", "", "hash of the reviewed content")
		if len(a) < 2 {
			dbOpsUsage()
		}
		id := validID(a[1])
		_ = fs.Parse(a[2:])
		rawJSON("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": *sha})
	case "tf-finish":
		fs := flag.NewFlagSet("tf-finish", flag.ExitOnError)
		result := fs.String("result", "", "executed | failed | indeterminate")
		code := fs.String("code", "", "short code")
		detail := fs.String("detail", "", "detail without secrets (≤200)")
		plan := fs.String("plan-sha", "", "SHA-256 of the applied plan")
		dur := fs.Int64("duration-ms", 0, "")
		if len(a) < 2 {
			dbOpsUsage()
		}
		id := validID(a[1])
		_ = fs.Parse(a[2:])
		rawJSON("POST", "/admin/v1/db-operations/"+id+"/tf-finish", map[string]any{"result": *result, "code": *code, "detail": *detail, "planSHA256": *plan, "durationMs": *dur})
	case "reject":
		if len(a) < 2 {
			dbOpsUsage()
		}
		fs := flag.NewFlagSet("reject", flag.ExitOnError)
		rcode := fs.String("code", "", "rejected_by_approver | tf_plan_failed | tf_plan_declined")
		_ = fs.Parse(a[2:])
		body := map[string]string{}
		if *rcode != "" {
			body["code"] = *rcode
		}
		b, code, err := api("POST", "/admin/v1/db-operations/"+validID(a[1])+"/reject", body)
		if err != nil {
			fatal(1, "%v", err)
		}
		if code != 200 {
			fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
		}
		fmt.Fprintln(stdout, string(b))
	case "approve":
		if len(a) != 2 {
			dbOpsUsage()
		}
		dbApprove(validID(a[1]))
	case "to-reconcile":
		printToReconcile()
	case "reconcile":
		switch {
		case len(a) == 1:
			printToReconcile()
		case len(a) == 2:
			guidedReconcile(resolveID(a[1]))
		default:
			dbReconcile(validID(a[1]), a[2:])
		}
	default:
		dbOpsUsage()
	}
}

func printDBDetail(d dbDetail) {
	w := func(f string, a ...any) { fmt.Fprintf(stdout, f+"\n", a...) }
	w("Operation     : %s  [%s]", d.OpID, d.State)
	w("Requester     : %s (uid %d, pid %d)", d.Requester.Name, d.Requester.UID, d.Requester.PID)
	w("Connection    : %s (%s) · project %s · environment %s · engine %s", d.Connection, d.ConnectionID, d.Project, d.Environment, d.Engine)
	if d.Kind == "aws_call" {
		w("AWS operation : %s", d.Resource)
	} else {
		w("DML operation : %s on %s", d.Kind, d.Resource)
	}
	w("Hash          : %s", d.PayloadSHA256)
	w("Created/expires: %s / %s", d.CreatedAt, d.ExpiresAt)
	if d.ErrorCode != "" {
		w("Code          : %s", d.ErrorCode)
	}
	if r := d.Review; r != nil && d.Kind == "tf_apply" {
		w("Terraform     : %s · %d file(s) · fingerprint %s", r.Name, len(r.Files), r.FilesSHA256)
		w("Account/region: %s / %s", r.Account, r.Region)
		w("Plan with     : %s (session secex-plan-%s)", r.PlanRole, d.OpID)
		w("Apply with    : %s (session secex-%s)", r.DeployRole, d.OpID)
		for _, f := range r.Files {
			w("  %s", f)
		}
		w("Note          : it is planned and applied from the host with «ws tf apply %s»: you see the plan before approving.", d.OpID)
		return
	}
	if r := d.Review; r != nil && d.Kind == "aws_call" {
		w("Account/region: %s / %s", r.Account, r.Region)
		w("Role          : %s (session secex-%s in CloudTrail)", r.Role, d.OpID)
		w("FULL CALL (exactly this runs, with --region and --output json):")
		w("----------------------------------------------------------------")
		fmt.Fprintln(stdout, visibleSQL(r.Command))
		w("----------------------------------------------------------------")
		w("Note          : the real limit is the IAM policy of the write role. If the result is indeterminate, check it in AWS before reconciling.")
		return
	}
	if r := d.Review; r != nil && r.Op == "migration" {
		w("Migration     : %s · %d statement(s), in ONE transaction with the write credential", r.Table, r.Statements)
		for _, x := range r.Warnings {
			w("WARNING       : %s", x)
		}
		w("FULL SQL (exactly this runs):")
		w("----------------------------------------------------------------")
		fmt.Fprintln(stdout, visibleSQL(r.SQL))
		w("----------------------------------------------------------------")
		w("Note          : the static check does not inspect dynamic SQL in DO blocks or functions; the real limit is the write role.")
		return
	}
	if r := d.Review; r != nil {
		w("Schema.table  : %s · PK: %s", r.Table, strings.Join(r.PK, ", "))
		w("Columns       : %s", strings.Join(r.Columns, ", "))
		w("Predicate     : %s", strings.Join(r.Predicate, " AND "))
		w("Expected rows : %d (preview when prepared: %d)", r.ExpectedRows, r.SnapshotRows)
		w("Parameterised SQL (the values are NOT in the SQL):\n  %s", r.SQL)
		for _, v := range r.Values {
			w("  %s", v)
		}
		if len(r.SamplePKs) > 0 {
			w("Keys of the reviewed rows (sample): %s", strings.Join(r.SamplePKs, ", "))
		}
		w("Triggers      : %s · RLS: %v", strings.Join(r.Triggers, ", "), r.RLS)
		for _, x := range r.Warnings {
			w("WARNING       : %s", x)
		}
		w("Note          : the preview is a temporary READ taken when prepared; it does not guarantee the result. On execution the content is checked again and, if it changed, NOTHING is written.")
	}
}

// recomputeDB recalcula el hash a partir del sobre y del payload mostrados.
func recomputeDB(d dbDetail) string {
	return dbops.Envelope{V: 1, Connector: d.Connector, ConnectionID: d.ConnectionID, Alias: d.Connection, Operation: d.Operation, Kind: d.Kind, Body: d.Payload}.Hash()
}

func dbApprove(id string) {
	requireIsolatedTerminal("approve")
	var d dbDetail
	getJSON("/admin/v1/db-operations/"+id, &d)
	if d.State != "pending" {
		fatal(1, "the operation is not pending (state %s)", d.State)
	}
	if d.Kind == "tf_apply" {
		fatal(1, "it is a Terraform change: it is approved by looking at its plan, with «ws tf apply %s» on the operator's machine", id)
	}
	printDBDetail(d)
	if len(d.Payload) == 0 || recomputeDB(d) != d.PayloadSHA256 {
		fatal(1, "VERIFICATION FAILED: the content shown does not match the operation hash; not approved")
	}
	fmt.Fprintln(stdout, "Verification   : the hash was recomputed locally from the content shown and matches")
	want := "approve " + d.PayloadSHA256[:12]
	fmt.Fprintf(stdout, "\nConfirming EXECUTES the change in the database %q (environment %s), once. A COMMIT does not undo external effects of triggers.\nTo approve, type exactly: %s\n> ", d.Connection, d.Environment, want)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		fatal(1, "no confirmation: not approved")
	}
	if strings.TrimSpace(line) != want {
		fatal(1, "wrong confirmation: not approved")
	}
	b, code, err := api("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": d.PayloadSHA256})
	if err != nil {
		fatal(1, "%v", err)
	}
	fmt.Fprintln(stdout, string(b))
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
}

func dbReconcile(id string, args []string) {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	applied := fs.Bool("applied", false, "I checked that the change WAS applied")
	notApplied := fs.Bool("not-applied", false, "I checked that the change was NOT applied")
	evidence := fs.String("evidence", "", "mandatory evidence note (10-500 characters, no keys)")
	attest := fs.Bool("attest", false, "state it on your own responsibility when the service cannot check the database")
	_ = fs.Parse(args)
	if *applied == *notApplied {
		fatal(2, "give exactly one of --applied or --not-applied")
	}
	if err := ops.ValidEvidence(*evidence); err != nil {
		fatal(2, "--evidence: %v", err)
	}
	requireIsolatedTerminal("reconcile")
	var d dbDetail
	getJSON("/admin/v1/db-operations/"+id, &d)
	if d.State != "indeterminate" || !d.Reconcile {
		fatal(1, "the operation is not waiting for reconciliation (state %s)", d.State)
	}
	printDBDetail(d)
	res := "not_applied"
	if *applied {
		res = "applied"
	}
	want := "reconcile " + id[:8] + " " + res
	fmt.Fprintf(stdout, "\nYou state that you CHECKED in %s that the change %s applied.\nTo confirm, type exactly: %s\n> ", where(d), map[string]string{"applied": "WAS", "not_applied": "was NOT"}[res], want)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		fatal(1, "no confirmation: not reconciled")
	}
	if strings.TrimSpace(line) != want {
		fatal(1, "wrong confirmation: not reconciled")
	}
	b, code, err := api("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": res, "evidence": *evidence, "attest": *attest})
	if err != nil {
		fatal(1, "%v", err)
	}
	fmt.Fprintln(stdout, string(b))
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
}

// visibleSQL escapa cualquier carácter que pudiera alterar la terminal (el servidor ya los rechaza; esto es defensa en
// profundidad para que lo mostrado sea exactamente lo que se ejecuta).
func visibleSQL(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c:
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// rawJSON hace la llamada e imprime el JSON del servidor tal cual (salida para herramientas); error → código 1.
func rawJSON(method, path string, body any) {
	b, code, err := api(method, path, body)
	if err != nil {
		fatal(1, "%v", err)
	}
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
	fmt.Fprintln(stdout, string(b))
}
