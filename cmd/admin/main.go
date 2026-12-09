// secure-exec-admin: canal administrativo para revisar y aprobar operaciones de escritura.
//
// SEGURIDAD: esta herramienta NO es la barrera. La barrera es el sistema operativo:
//   - el socket administrativo pertenece a otro grupo que el del agente;
//   - el servidor identifica al proceso con SO_PEERCRED y solo acepta UIDs con rol
//     «approver» en la política, distintos del solicitante.
//
// El requisito de terminal interactiva y la frase de confirmación son una ayuda para que
// el operador REVISE lo que aprueba (hash incluido); no autentican a nadie y no impiden que
// un proceso con el mismo UID del operador lo simule. Ejecútese con una identidad que el
// agente no controle (p. ej. con sudo desde la cuenta del administrador).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"example.com/secure-executor/internal/ops"
)

const adminSocket = "/run/secure-executor-admin/admin.sock"

var client = &http.Client{Timeout: 150 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", adminSocket)
}}}

// isTerminal indica si f es un terminal real (TCGETS). Variable para pruebas.
var isTerminal = func(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t)))
	return e == 0
}

var (
	stdin  io.Reader = os.Stdin
	stdout io.Writer = os.Stdout
)

func api(method, path string, v any) ([]byte, int, error) {
	var body io.Reader
	if v != nil {
		b, _ := json.Marshal(v)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return nil, 0, err
	}
	if v != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 3<<20))
	return b, resp.StatusCode, err
}

func fatal(code int, msg string, a ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+msg+"\n", a...)
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage:
  secure-exec-admin operations list [--state pending]
  secure-exec-admin operations show ID [--content]
  secure-exec-admin operations approve ID      (needs an interactive terminal)
  secure-exec-admin operations reject ID
  secure-exec-admin db-operations list [--state pending]
  secure-exec-admin db-operations show ID
  secure-exec-admin db-operations approve ID   (needs an interactive terminal; EXECUTES the change in the database)
  secure-exec-admin db-operations reject ID [--code tf_plan_failed|tf_plan_declined]
  secure-exec-admin db-operations get ID                         (full JSON, for tools)
  secure-exec-admin db-operations tf-session ID                  (Terraform: read-role session for the plan)
  secure-exec-admin db-operations tf-approve ID --sha HASH       (Terraform: approves and hands over the deploy session)
  secure-exec-admin db-operations tf-finish ID --result executed|failed|indeterminate [--code C] [--detail D] [--plan-sha S]
  secure-exec-admin db-operations reconcile [ID]
                                           (guided: without ID lists what has an unknown result; with ID, or its
                                            first 8 characters, shows it, lets the executor check it in the
                                            database or in CloudTrail and records the outcome)
  secure-exec-admin db-operations reconcile ID (--applied | --not-applied) --evidence "NOTE" [--attest]
                                           (the same with the statement given as flags; the service checks the
                                            database or CloudTrail before accepting it)
  secure-exec-admin operations reconcile ID (--applied [--template-id N] | --not-applied)
                                           --evidence "NOTE" [--attest]
                                           (needs a terminal; only for indeterminate operations.
                                            The evidence note is mandatory (10-500 characters, no
                                            keys) and is recorded. The service checks Brevo; a
                                            statement that contradicts what it finds is rejected.
                                            --attest only when it cannot be checked: it is marked
                                            «operator-attested»)

Run it with an approver identity (e.g. sudo), NEVER with the agent's identity.
The server decides by SO_PEERCRED; this tool only helps to review what is approved.`)
	os.Exit(2)
}

type detail struct {
	OpID           string `json:"opId"`
	State          string `json:"state"`
	Kind           string `json:"kind"`
	Account        string `json:"account"`
	AccountID      string `json:"accountId"`
	TemplateID     int    `json:"templateId"`
	PayloadSHA256  string `json:"payloadSHA256"`
	HTMLSHA256     string `json:"htmlSHA256"`
	HTMLBytes      int    `json:"htmlBytes"`
	BaseSHA256     string `json:"baseSHA256"`
	CreatedAt      string `json:"createdAt"`
	ExpiresAt      string `json:"expiresAt"`
	ErrorCode      string `json:"errorCode"`
	RemoteHTTP     int    `json:"remoteHttp"`
	Reconcile      bool   `json:"reconcileRequired"`
	Reconciliation *struct {
		Resolution   string `json:"resolution"`
		By           string `json:"by"`
		At           string `json:"at"`
		Verification string `json:"verification"`
		Evidence     string `json:"evidence"`
	} `json:"reconciliation"`
	Requester struct {
		Name string `json:"name"`
		UID  uint32 `json:"uid"`
		PID  int32  `json:"pid"`
	} `json:"requester"`
	Target struct {
		Name        string `json:"name"`
		Subject     string `json:"subject"`
		SenderEmail string `json:"senderEmail"`
		SenderName  string `json:"senderName"`
	} `json:"target"`
}

func getJSON(path string, out any) {
	b, code, err := api("GET", path, nil)
	if err != nil {
		fatal(1, "%v", err)
	}
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
	if err := json.Unmarshal(b, out); err != nil {
		fatal(1, "invalid response: %v", err)
	}
}

func validID(s string) string {
	if !ops.ValidID(s) {
		fatal(2, "invalid operation ID (32 hexadecimal characters)")
	}
	return s
}

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "db-operations" {
		dbOpsMain(os.Args[2:])
		return
	}
	if len(os.Args) < 3 || os.Args[1] != "operations" {
		usage()
	}
	switch os.Args[2] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		state := fs.String("state", "", "filter by state")
		_ = fs.Parse(os.Args[3:])
		b, code, err := api("GET", "/admin/v1/operations?state="+*state, nil)
		if err != nil {
			fatal(1, "%v", err)
		}
		if code != 200 {
			fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
		}
		fmt.Fprintln(stdout, string(b))
	case "show":
		if len(os.Args) < 4 {
			usage()
		}
		id := validID(os.Args[3])
		fs := flag.NewFlagSet("show", flag.ExitOnError)
		content := fs.Bool("content", false, "also print the full HTML")
		_ = fs.Parse(os.Args[4:])
		var d detail
		getJSON("/admin/v1/operations/"+id, &d)
		printDetail(d)
		if *content {
			var c struct {
				HTML string `json:"htmlContent"`
			}
			getJSON("/admin/v1/operations/"+id+"/content", &c)
			fmt.Fprintln(stdout, "--- HTML content ---")
			fmt.Fprintln(stdout, c.HTML)
		}
	case "reject":
		if len(os.Args) != 4 {
			usage()
		}
		id := validID(os.Args[3])
		b, code, err := api("POST", "/admin/v1/operations/"+id+"/reject", map[string]string{})
		if err != nil {
			fatal(1, "%v", err)
		}
		if code != 200 {
			fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
		}
		fmt.Fprintln(stdout, string(b))
	case "approve":
		if len(os.Args) != 4 {
			usage()
		}
		approve(validID(os.Args[3]))
	case "reconcile":
		if len(os.Args) < 5 {
			usage()
		}
		reconcile(validID(os.Args[3]), os.Args[4:])
	default:
		usage()
	}
}

func printDetail(d detail) {
	w := stdout
	fmt.Fprintf(w, "Operation      : %s (state %s)\n", d.OpID, d.State)
	fmt.Fprintf(w, "Account        : %s (id %s)\n", d.Account, d.AccountID)
	switch d.Kind {
	case "create":
		fmt.Fprintf(w, "Action         : CREATE INACTIVE template «%s»\n", d.Target.Name)
		fmt.Fprintf(w, "Subject        : %s\n", d.Target.Subject)
		fmt.Fprintf(w, "Sender         : %s <%s>\n", d.Target.SenderName, d.Target.SenderEmail)
	default:
		fmt.Fprintf(w, "Action         : UPDATE the HTML of template %d «%s» (subject «%s»)\n", d.TemplateID, d.Target.Name, d.Target.Subject)
		fmt.Fprintf(w, "Remote base    : sha256 %s (checked again on execution)\n", d.BaseSHA256)
	}
	fmt.Fprintf(w, "Requester      : %s (uid %d, pid %d)\n", d.Requester.Name, d.Requester.UID, d.Requester.PID)
	fmt.Fprintf(w, "Created/expires: %s / %s\n", d.CreatedAt, d.ExpiresAt)
	fmt.Fprintf(w, "HTML           : %d bytes, sha256 %s\n", d.HTMLBytes, d.HTMLSHA256)
	fmt.Fprintf(w, "Operation hash : %s\n", d.PayloadSHA256)
	if d.ErrorCode != "" {
		fmt.Fprintf(w, "Code           : %s\n", d.ErrorCode)
	}
	if d.RemoteHTTP != 0 {
		fmt.Fprintf(w, "Brevo HTTP     : %d\n", d.RemoteHTTP)
	}
	if d.State == "indeterminate" {
		if d.Reconciliation != nil {
			fmt.Fprintf(w, "Reconciliation : %s by %s (%s), %s\n", d.Reconciliation.Resolution, d.Reconciliation.By, d.Reconciliation.At, d.Reconciliation.Verification)
			if d.Reconciliation.Evidence != "" {
				fmt.Fprintf(w, "Evidence       : %s\n", d.Reconciliation.Evidence)
			}
		} else {
			fmt.Fprintln(w, "WARNING        : INDETERMINATE result. Brevo may have applied the change. Check the template (name/id) in Brevo and reconcile; it is not retried by itself.")
		}
	}
}

// recompute reconstruye el payload canónico a partir de lo mostrado y de su contenido:
// si el servidor mostrara una cosa y firmara otra, el hash no coincidiría.
func recompute(d detail, html string) string {
	p := ops.Payload{V: 1, Kind: ops.Kind(d.Kind), AccountID: d.AccountID, Alias: d.Account, TemplateID: d.TemplateID,
		Name: d.Target.Name, Subject: d.Target.Subject, SenderEmail: d.Target.SenderEmail, SenderName: d.Target.SenderName, HTML: html, BaseSHA256: d.BaseSHA256}
	return p.Hash()
}

// requireIsolatedTerminal: terminal interactivo (ayuda al operador, NO prueba de presencia
// humana) y no compartido con otra identidad (mitigación H-3).
func requireIsolatedTerminal(what string) {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		fatal(3, "%s needs an interactive terminal (stdin and stdout); scripts and pipes are not accepted", what)
	}
	if err := terminalCheck(os.Stdin); err != nil {
		fatal(3, "%s refused: %v", what, err)
	}
}

func reconcile(id string, args []string) {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	applied := fs.Bool("applied", false, "I checked in Brevo that the change WAS applied")
	notApplied := fs.Bool("not-applied", false, "I checked in Brevo that the change was NOT applied")
	tid := fs.Int("template-id", 0, "id of the created template (optional, with --applied)")
	evidence := fs.String("evidence", "", "mandatory evidence note (10-500 characters, no keys)")
	attest := fs.Bool("attest", false, "state it on your own responsibility when the service cannot check Brevo")
	_ = fs.Parse(args)
	if *applied == *notApplied {
		fatal(2, "give exactly one of --applied or --not-applied")
	}
	if *tid < 0 || (*tid > 0 && !*applied) {
		fatal(2, "--template-id only with --applied, and positive")
	}
	if err := ops.ValidEvidence(*evidence); err != nil {
		fatal(2, "--evidence: %v", err)
	}
	requireIsolatedTerminal("reconcile")
	var d detail
	getJSON("/admin/v1/operations/"+id, &d)
	if d.State != "indeterminate" || d.Reconciliation != nil {
		fatal(1, "the operation is not waiting for reconciliation (state %s)", d.State)
	}
	printDetail(d)
	res := "not_applied"
	if *applied {
		res = "applied"
	}
	want := "reconcile " + id[:8] + " " + res
	fmt.Fprintf(stdout, "\nYou state that you CHECKED in Brevo that the change %s applied.\nTo confirm, type exactly: %s\n> ", map[string]string{"applied": "WAS", "not_applied": "was NOT"}[res], want)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		fatal(1, "no confirmation: not reconciled")
	}
	if strings.TrimSpace(line) != want {
		fatal(1, "wrong confirmation: not reconciled")
	}
	b, code, err := api("POST", "/admin/v1/operations/"+id+"/reconcile", map[string]any{"resolution": res, "templateId": *tid, "evidence": *evidence, "attest": *attest})
	if err != nil {
		fatal(1, "%v", err)
	}
	fmt.Fprintln(stdout, string(b))
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, strings.TrimSpace(string(b)))
	}
}

// terminalCheck es variable para pruebas.
var terminalCheck = checkTerminalIsolation

func approve(id string) {
	requireIsolatedTerminal("approve")
	var d detail
	getJSON("/admin/v1/operations/"+id, &d)
	if d.State != "pending" {
		fatal(1, "the operation is not pending (state %s)", d.State)
	}
	var c struct {
		HTML          string `json:"htmlContent"`
		HTMLSHA256    string `json:"htmlSHA256"`
		PayloadSHA256 string `json:"payloadSHA256"`
	}
	getJSON("/admin/v1/operations/"+id+"/content", &c)
	printDetail(d)
	if ops.HashString(c.HTML) != d.HTMLSHA256 || len(c.HTML) != d.HTMLBytes || recompute(d, c.HTML) != d.PayloadSHA256 || c.PayloadSHA256 != d.PayloadSHA256 {
		fatal(1, "VERIFICATION FAILED: the content or the data shown do not match the operation hash; not approved")
	}
	fmt.Fprintln(stdout, "Verification   : the hash was recomputed locally from what is shown and matches")
	fmt.Fprintln(stdout, "--- preview (first lines of the HTML; use «show --content» to see all of it) ---")
	for i, ln := range strings.SplitN(c.HTML, "\n", 21) {
		if i == 20 {
			fmt.Fprintln(stdout, "[…]")
			break
		}
		if len(ln) > 120 {
			ln = ln[:120] + "…"
		}
		fmt.Fprintln(stdout, strings.TrimRight(ln, "\r"))
	}
	want := "approve " + d.PayloadSHA256[:12]
	fmt.Fprintf(stdout, "\nIt only WRITES to Brevo if you confirm. To approve, type exactly: %s\n> ", want)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		fatal(1, "no confirmation: not approved")
	}
	if strings.TrimSpace(line) != want {
		fatal(1, "wrong confirmation: not approved")
	}
	b, code, err := api("POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": d.PayloadSHA256})
	if err != nil {
		fatal(1, "%v", err)
	}
	fmt.Fprintln(stdout, string(b))
	if code != 200 {
		fatal(1, "server HTTP %d: %s", code, errors.New(strings.TrimSpace(string(b))))
	}
}
