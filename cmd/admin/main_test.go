package main

// La CLI administrativa se ejecuta como subproceso (main termina con os.Exit) contra un
// servidor real (server.Run) en sockets temporales. El subproceso reemplaza `client`
// (socket) e `isTerminal` (TTY simulado); la prueba con un TTY real usa `script`.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/server"
)

func TestMain(m *testing.M) {
	if os.Getenv("SECEX_ADMIN_HELPER") == "1" {
		sock := os.Getenv("SECEX_SOCK")
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
		fake := os.Getenv("SECEX_FAKE_TTY") == "1"
		isTerminal = func(*os.File) bool { return fake }
		if os.Getenv("SECEX_TTY_SHARED") == "1" { // simula un terminal compartido con otra identidad
			terminalCheck = func(*os.File) error { return errors.New("processes of another identity share the terminal") }
		} else {
			terminalCheck = func(*os.File) error { return nil } // el pty simulado no es un terminal real
		}
		var args []string
		_ = json.Unmarshal([]byte(os.Getenv("SECEX_ARGS")), &args)
		os.Args = append([]string{"secure-exec-admin"}, args...)
		main()
		os.Exit(0)
	}
	client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("acceso a socket real bloqueado en pruebas")
	}}}
	os.Exit(m.Run())
}

const (
	kA = "xkeysib-FAKE-ADMIN-A-0000000000001"

	agentUID    = 41001
	approverUID = 42001
)

const catalog = `{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`

const policy = `{"version":1,
 "identities":[{"name":"claude-agent","uid":41001,"role":"agent"},{"name":"op-admin","uid":42001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get","templates.create","templates.update"]},
           {"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`

type rig struct {
	sock, adminSock string
	fake            *brevotest.Fake
	A               *brevotest.Store
	agent           *http.Client
}

func newDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func group(t *testing.T) string {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("grupo propio no resoluble: %v", err)
	}
	return g.Name
}

// start: adminAs es el UID que el servidor verá en el socket administrativo.
func start(t *testing.T, dir string, adminAs uint32) *rig {
	t.Helper()
	creds := t.TempDir()
	for n, c := range map[string]string{"brevo_a": kA + "\n", "accounts.json": catalog, "policy.json": policy} {
		if err := os.WriteFile(filepath.Join(creds, n), []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fake := brevotest.New(t)
	r := &rig{sock: filepath.Join(dir, "e.sock"), adminSock: filepath.Join(dir, "adm", "admin.sock"), fake: fake, A: fake.Store(kA)}
	peer := func(c net.Conn) (auth.Cred, error) {
		if c.LocalAddr().String() == r.adminSock {
			return auth.Cred{PID: 777, UID: adminAs, GID: 1}, nil
		}
		return auth.Cred{PID: 666, UID: agentUID, GID: 1}, nil
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		done <- server.Run(ctx, server.RunOptions{SocketPath: r.sock, AdminSocketPath: r.adminSock, AdminGroup: group(t), AllowSharedAdminGroup: true, StateDir: t.TempDir(),
			CredentialsDir: creds, Brevo: fake.Client(), Logger: log.New(io.Discard, "", 0), Peer: peer, Ready: ready})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("no arrancó: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	t.Cleanup(func() { cancel(); <-done })
	r.agent = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "unix", r.sock)
	}}}
	return r
}

// prepare como agente (HTTP directo); devuelve opId y hash.
func (r *rig) prepare(t *testing.T, body any) (string, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "http://unix/v1/accounts/tienda-a/operations", bytes.NewReader(b))
	resp, err := r.agent.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 202 {
		t.Fatalf("%d %s", resp.StatusCode, out)
	}
	var m struct{ OpID, PayloadSHA256 string }
	_ = json.Unmarshal(out, &m)
	return m.OpID, m.PayloadSHA256
}

func runAdmin(t *testing.T, sock string, tty bool, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ab, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0])
	tt := "0"
	if tty {
		tt = "1"
	}
	cmd.Env = append(os.Environ(), "SECEX_ADMIN_HELPER=1", "SECEX_SOCK="+sock, "SECEX_ARGS="+string(ab), "SECEX_FAKE_TTY="+tt)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

const html = "<html>\r\nHola {{ contact.FIRSTNAME }} ñ SECRETO-REVISADO\r\n</html>\n"

func createBody() map[string]any {
	return map[string]any{"kind": "create", "name": "Nueva", "subject": "Asunto", "senderEmail": "a@b.test", "senderName": "Rem", "htmlContent": html}
}

func TestListarYMostrar(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	out, e, c := runAdmin(t, r.adminSock, false, "", "operations", "list", "--state", "pending")
	if c != 0 || !strings.Contains(out, id) {
		t.Fatalf("%d %q %q", c, out, e)
	}
	out, e, c = runAdmin(t, r.adminSock, false, "", "operations", "show", id)
	for _, w := range []string{id, "CREATE INACTIVE template «Nueva»", "tienda-a", "claude-agent (uid 41001", h, "Rem <a@b.test>"} {
		if c != 0 || !strings.Contains(out, w) {
			t.Fatalf("falta %q: %d %q %q", w, c, out, e)
		}
	}
	if strings.Contains(out, "SECRETO-REVISADO") {
		t.Fatal("show sin --content no imprime el HTML")
	}
	out, _, c = runAdmin(t, r.adminSock, false, "", "operations", "show", id, "--content")
	if c != 0 || !strings.Contains(out, "SECRETO-REVISADO") {
		t.Fatalf("%d %q", c, out)
	}
	if r.A.Writes() != 0 {
		t.Fatal("ver no escribe")
	}
}

func TestAprobarExigeTerminalInteractivo(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	// sin TTY (script/tubería): se niega aunque se pase la frase correcta por stdin
	out, e, c := runAdmin(t, r.adminSock, false, "approve "+h[:12]+"\n", "operations", "approve", id)
	if c != 3 || !strings.Contains(e, "interactive terminal") || strings.Contains(out, id) {
		t.Fatalf("%d %q %q", c, out, e)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestAprobarConFraseCorrectaEjecuta(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	out, e, c := runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id)
	if c != 0 {
		t.Fatalf("%d %q %q", c, out, e)
	}
	for _, w := range []string{"recomputed locally", "To approve, type exactly: approve " + h[:12], `"executed":true`, "SECRETO-REVISADO"} {
		if !strings.Contains(out, w) {
			t.Errorf("falta %q en la salida:\n%s", w, out)
		}
	}
	posts := r.A.CallsOf("POST")
	if len(posts) != 1 || !strings.Contains(string(posts[0].Body), "SECRETO-REVISADO") || r.A.Tpl(1).Active {
		t.Fatalf("Brevo: %d POST", len(posts))
	}
	// repetir: la autorización es de un solo uso
	if _, e, c = runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id); c != 1 || !strings.Contains(e, "not pending") {
		t.Fatalf("%d %q", c, e)
	}
	if r.A.Writes() != 1 {
		t.Fatalf("escrituras %d", r.A.Writes())
	}
}

func TestAprobarConConfirmacionIncorrectaNoHaceNada(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, h := r.prepare(t, createBody())
	for _, in := range []string{"", "\n", "si\n", "approve\n", "approve " + strings.Repeat("0", 12) + "\n", "APPROVE " + h[:12] + "\n", "approve " + h[:11] + "\n", "approve " + h + "\n"} {
		if _, e, c := runAdmin(t, r.adminSock, true, in, "operations", "approve", id); c != 1 || !strings.Contains(e, "not approved") {
			t.Errorf("entrada %q: %d %q", in, c, e)
		}
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
	// sigue pendiente: aún se puede aprobar correctamente
	if _, e, c := runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id); c != 0 {
		t.Fatalf("%d %q", c, e)
	}
}

func TestRechazar(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	id, _ := r.prepare(t, createBody())
	out, e, c := runAdmin(t, r.adminSock, false, "", "operations", "reject", id)
	if c != 0 || !strings.Contains(out, `"rejected"`) {
		t.Fatalf("%d %q %q", c, out, e)
	}
	if _, e, c = runAdmin(t, r.adminSock, true, "approve xxxxxxxxxxxx\n", "operations", "approve", id); c != 1 {
		t.Fatalf("aprobar rechazada: %d %q", c, e)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestUsoEIDsInvalidos(t *testing.T) {
	r := start(t, newDir(t), approverUID)
	for _, args := range [][]string{
		{}, {"operations"}, {"otra", "list"}, {"operations", "borrar"}, {"operations", "show"}, {"operations", "approve"},
		{"operations", "approve", "../../etc/passwd"}, {"operations", "show", "ZZZ"}, {"operations", "reject", strings.Repeat("a", 31)}, {"operations", "approve", strings.Repeat("a", 32), "extra"},
	} {
		if _, _, c := runAdmin(t, r.adminSock, true, "", args...); c != 2 {
			t.Errorf("%v: %d", args, c)
		}
	}
}

// El servidor es la barrera: con la identidad del agente la CLI administrativa no sirve.
func TestLaCLIAdministrativaConIdentidadDeAgenteEsRechazada(t *testing.T) {
	r := start(t, newDir(t), agentUID) // el servidor verá al AGENTE en el socket administrativo
	id, h := r.prepare(t, createBody())
	for _, args := range [][]string{{"operations", "list"}, {"operations", "show", id}, {"operations", "reject", id}} {
		if _, e, c := runAdmin(t, r.adminSock, true, "", args...); c != 1 || !strings.Contains(e, "not_an_approver") {
			t.Errorf("%v: %d %q", args, c, e)
		}
	}
	// incluso cumpliendo TTY y frase correcta
	if _, e, c := runAdmin(t, r.adminSock, true, "approve "+h[:12]+"\n", "operations", "approve", id); c != 1 || !strings.Contains(e, "not_an_approver") {
		t.Fatalf("autoaprobación vía CLI: %d %q", c, e)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

// Un servidor (o intermediario) que muestre una cosa y firme otra es detectado antes de aprobar.
func TestVerificacionLocalDetectaDatosIncoherentes(t *testing.T) {
	var approvals int
	good := ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "Nueva", Subject: "Asunto", SenderEmail: "a@b.test", SenderName: "Rem", HTML: "<html>real</html>"}
	for name, tamper := range map[string]func(map[string]any, map[string]any){
		"HTML distinto del hash": func(d, c map[string]any) { c["htmlContent"] = "<html>OTRO</html>" },
		"destino distinto":       func(d, c map[string]any) { d["target"].(map[string]any)["name"] = "Otra plantilla" },
		"cuenta distinta":        func(d, c map[string]any) { d["accountId"] = "acct-z" },
		"hash de contenido":      func(d, c map[string]any) { c["payloadSHA256"] = strings.Repeat("0", 64) },
	} {
		dir := newDir(t)
		sock := filepath.Join(dir, "s.sock")
		ln, _ := net.Listen("unix", sock)
		id := strings.Repeat("a", 32)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d := map[string]any{"opId": id, "state": "pending", "kind": "create", "account": "tienda-a", "accountId": "acct-a", "templateId": 0, "payloadSHA256": good.Hash(),
				"htmlSHA256": ops.HashString(good.HTML), "htmlBytes": len(good.HTML), "baseSHA256": "", "createdAt": "x", "expiresAt": "y",
				"requester": map[string]any{"name": "claude-agent", "uid": 41001, "pid": 1},
				"target":    map[string]any{"name": "Nueva", "subject": "Asunto", "senderEmail": "a@b.test", "senderName": "Rem"}}
			c := map[string]any{"htmlContent": good.HTML, "htmlSHA256": ops.HashString(good.HTML), "payloadSHA256": good.Hash()}
			tamper(d, c)
			switch {
			case r.Method == "POST":
				approvals++
				w.WriteHeader(200)
			case strings.HasSuffix(r.URL.Path, "/content"):
				_ = json.NewEncoder(w).Encode(c)
			default:
				_ = json.NewEncoder(w).Encode(d)
			}
		}))
		srv.Listener.Close()
		srv.Listener = ln
		srv.Start()
		_, e, c := runAdmin(t, sock, true, "approve "+good.Hash()[:12]+"\n", "operations", "approve", id)
		srv.Close()
		if c != 1 || !strings.Contains(e, "VERIFICATION FAILED") {
			t.Errorf("%s: %d %q", name, c, e)
		}
	}
	if approvals != 0 {
		t.Fatalf("no debe enviarse ninguna aprobación (%d)", approvals)
	}
}

// Con un TTY de verdad (pseudo-terminal vía script) el requisito se cumple.
func TestTerminalRealConScript(t *testing.T) {
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script no disponible")
	}
	dir := newDir(t)
	r := start(t, dir, approverUID)
	id, h := r.prepare(t, createBody())
	// binario real con el socket administrativo sustituido (el código es el mismo)
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	const orig = `const adminSocket = "/run/secure-executor-admin/admin.sock"`
	if !strings.Contains(string(src), orig) {
		t.Fatal("constante no encontrada")
	}
	bd := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bd, "cmd", "admin"), 0700)
	_ = os.WriteFile(filepath.Join(bd, "cmd", "admin", "main.go"), []byte(strings.Replace(string(src), orig, `const adminSocket = "`+r.adminSock+`"`, 1)), 0600)
	tty, err := os.ReadFile("tty.go")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bd, "cmd", "admin", "tty.go"), tty, 0600)
	dbo, err := os.ReadFile("dbops.go")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bd, "cmd", "admin", "dbops.go"), dbo, 0600)
	rec, err := os.ReadFile("reconcile.go")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bd, "cmd", "admin", "reconcile.go"), rec, 0600)
	mod, _ := os.ReadFile("../../go.mod")
	_ = os.WriteFile(filepath.Join(bd, "go.mod"), bytes.Replace(mod, []byte("module example.com/secure-executor"), []byte("module example.com/secure-executor"), 1), 0600)
	if err := copyTree("../../internal", filepath.Join(bd, "internal")); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(bd, "adminbin")
	b := exec.Command("go", "build", "-o", bin, "./cmd/admin")
	b.Dir = bd
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(in string) (string, error) {
		cmd := exec.Command("script", "-qefc", bin+" operations approve "+id, "/dev/null")
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// 1. sin escribir nada en el terminal: EOF → no se aprueba
	if out, _ := run(""); strings.Contains(out, "interactive terminal") || r.A.Writes() != 0 {
		t.Fatalf("con TTY real no debe quejarse del terminal ni escribir: %q", out)
	}
	// 2. con la frase correcta se ejecuta
	out, err := run("approve " + h[:12] + "\n")
	if err != nil || !strings.Contains(out, "executed") || r.A.Writes() != 1 {
		t.Fatalf("%v %q escrituras=%d", err, out, r.A.Writes())
	}
	// 3. y el mismo binario, SIN pseudo-terminal, se niega
	id2, h2 := r.prepare(t, createBody())
	cmd := exec.Command(bin, "operations", "approve", id2)
	cmd.Stdin = strings.NewReader("approve " + h2[:12] + "\n")
	o2, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 || !strings.Contains(string(o2), "interactive terminal") || r.A.Writes() != 1 {
		t.Fatalf("sin TTY real debe negarse: %v %q", err, o2)
	}
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(t, 0700)
		}
		if strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(t, b, 0600)
	})
}
