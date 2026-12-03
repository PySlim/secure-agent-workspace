package main

// Integración CLI ↔ servidor REAL (server.Run en sockets Unix temporales, Brevo simulado).
// Hay un único UID real: la identidad (agente/aprobador) se asigna según el socket de
// llegada con RunOptions.Peer; la lectura de SO_PEERCRED real se prueba en internal/server.
// Incluye la comparación con la CLI de v0.2.0-f1 compilada desde el tag.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/server"
)

const (
	ikA = "xkeysib-FAKE-INTEG-A-0000000000001"
	ikB = "xkeysib-FAKE-INTEG-B-0000000000002"

	agentUID    = 41001
	approverUID = 42001
)

const intCatalog = `{"version":1,"accounts":[
 {"id":"acct-a","alias":"tienda-a","name":"Tienda A","enabled":true,"credential":"brevo_a"},
 {"id":"acct-b","alias":"tienda-b","enabled":true,"credential":"brevo_b"},
 {"id":"acct-c","alias":"tienda-c","enabled":false,"credential":"brevo_c"},
 {"id":"acct-d","alias":"tienda-d","enabled":true,"credential":"brevo_d"}
]%s}`

const intPolicy = `{"version":1,
 "identities":[{"name":"claude-agent","uid":41001,"role":"agent"},{"name":"op-admin","uid":42001,"role":"approver"}],
 "grants":[
  {"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get","templates.create","templates.update"]},
  {"identity":"claude-agent","account":"tienda-b","operations":["templates.list","templates.get"]},
  {"identity":"claude-agent","account":"tienda-c","operations":["templates.list","templates.get"]},
  {"identity":"claude-agent","account":"tienda-d","operations":["templates.list","templates.get"]},
  {"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`

type rig struct {
	sock, adminSock string
	state           string
	fake            *brevotest.Fake
	A, B            *brevotest.Store
	admin           *http.Client
}

func tmpDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func myGroup(t *testing.T) string {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("grupo propio no resoluble: %v", err)
	}
	return g.Name
}

// startServer arranca server.Run con política y estado; sockets en dir.
func startServer(t *testing.T, dir string, files map[string]string, state string) *rig {
	t.Helper()
	creds := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(creds, n), []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fake := brevotest.New(t)
	r := &rig{sock: filepath.Join(dir, "e.sock"), adminSock: filepath.Join(dir, "adm", "admin.sock"), state: state, fake: fake, A: fake.Store(ikA), B: fake.Store(ikB)}
	peer := func(c net.Conn) (auth.Cred, error) {
		if c.LocalAddr().String() == r.adminSock {
			return auth.Cred{PID: 777, UID: approverUID, GID: 1}, nil
		}
		return auth.Cred{PID: 666, UID: agentUID, GID: 1}, nil
	}
	ro := server.RunOptions{SocketPath: r.sock, CredentialsDir: creds, Brevo: fake.Client(), Logger: log.New(io.Discard, "", 0), Peer: peer}
	if state != "" {
		ro.StateDir, ro.AdminSocketPath, ro.AdminGroup, ro.AllowSharedAdminGroup = state, r.adminSock, myGroup(t), true
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	ro.Ready = ready
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- server.Run(ctx, ro) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("el servidor no arrancó: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout arrancando")
	}
	t.Cleanup(func() { cancel(); <-done })
	r.admin = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "unix", r.adminSock)
	}}}
	return r
}

func multiFiles(legacy string) map[string]string {
	return map[string]string{
		"brevo_a": ikA + "\n", "brevo_b": ikB + "\n",
		"accounts.json": strings.Replace(intCatalog, "%s", legacy, 1), "policy.json": intPolicy,
	}
}

func (r *rig) admReq(t *testing.T, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://unix"+path, rd)
	resp, err := r.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func noSecrets(t *testing.T, outs ...string) {
	t.Helper()
	all := strings.Join(outs, "\n")
	for _, s := range []string{ikA, ikB, "xkeysib-", "brevo_a", "brevo_b"} {
		if strings.Contains(all, s) {
			t.Fatalf("la salida contiene %q", s)
		}
	}
}

func opID(t *testing.T, out string) string {
	t.Helper()
	m := regexp.MustCompile(`op=([0-9a-f]{32})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("sin opId en la salida compacta: %q", out)
	}
	return m[1]
}

func TestIntegracionCuentasYLecturaPorIdentidad(t *testing.T) {
	r := startServer(t, tmpDir(t), multiFiles(""), "")
	html := "<!DOCTYPE html>\r\n<body>{{ params.n }} {{contact.EMAIL}} {% if a %}b{% endif %} ñ 日本 €\r\n<a href=\"https://t.test/?u={{ unsubscribe }}&x=1\">v</a></body>\n\n"
	idA := r.A.Add("Plantilla A", "Asunto A", false, html)
	r.B.Add("Plantilla B", "Asunto B", false, "<html>solo-b</html>")

	out, errs, code := runCLIAt(t, r.sock, "brevo", "accounts", "list", "--json")
	if code != 0 {
		t.Fatalf("%d %q", code, errs)
	}
	var al struct {
		Count    int
		Accounts []struct{ Alias, Status string }
	}
	if err := json.Unmarshal([]byte(out), &al); err != nil || al.Count != 4 {
		t.Fatalf("%v %s", err, out)
	}
	st := map[string]string{}
	for _, a := range al.Accounts {
		st[a.Alias] = a.Status
	}
	if st["tienda-a"] != "available" || st["tienda-c"] != "disabled" || st["tienda-d"] != "credential_missing" {
		t.Fatalf("%v", st)
	}
	noSecrets(t, out, errs)

	out, errs, code = runCLIAt(t, r.sock, "brevo", "templates", "list", "--account", "tienda-a")
	if code != 0 || !strings.Contains(out, "Plantilla A") || strings.Contains(out, "Plantilla B") || strings.Contains(out, "htmlContent") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	dest := filepath.Join(t.TempDir(), "p.html")
	out, errs, code = runCLIAt(t, r.sock, "brevo", "templates", "get", "1", "--account", "tienda-a", "--output", dest)
	if code != 0 || strings.Contains(out, "params.n") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if b, _ := os.ReadFile(dest); string(b) != html {
		t.Fatal("el HTML descargado no es idéntico byte a byte")
	}
	var meta map[string]any
	mb, _ := os.ReadFile(dest + ".meta.json")
	_ = json.Unmarshal(mb, &meta)
	if meta["sha256"] != hash(html) || meta["account"] != "tienda-a" || meta["id"].(float64) != float64(idA) {
		t.Fatalf("%v", meta)
	}
	noSecrets(t, out, errs, string(mb))
	if len(r.fake.UnknownCalls()) != 0 {
		t.Fatal("llamadas con clave desconocida")
	}
}

func TestIntegracionErroresDeCuentaYPermisos(t *testing.T) {
	r := startServer(t, tmpDir(t), multiFiles(""), "")
	r.A.Add("A", "s", false, "<html>a</html>")
	dest := func() string { return filepath.Join(t.TempDir(), "x.html") }
	for alias, want := range map[string]string{
		"nadie":    "not_authorized", // sin permiso o inexistente: indistinguible
		"tienda-c": "account_disabled",
		"tienda-d": "credential_missing",
	} {
		_, errs, code := runCLIAt(t, r.sock, "brevo", "templates", "list", "--account", alias)
		if code != 1 || !strings.Contains(errs, want) {
			t.Errorf("list %s: %d %q", alias, code, errs)
		}
		d := dest()
		if alias != "nadie" {
			_, errs, code = runCLIAt(t, r.sock, "brevo", "templates", "get", "1", "--account", alias, "--output", d)
			if code != 1 {
				t.Errorf("get %s: %d %q", alias, code, errs)
			}
		}
		if _, err := os.Stat(d); err == nil {
			t.Errorf("no debe crearse archivo para %s", alias)
		}
		noSecrets(t, errs)
	}
	if r.fake.TotalCalls() != 0 {
		t.Fatal("ninguna de esas cuentas debe llegar a Brevo")
	}
	for _, args := range [][]string{
		{"brevo", "templates", "list"},
		{"brevo", "templates", "get", "1", "--output", dest()},
		{"brevo", "templates", "list", "--account", "A"},
	} {
		if _, _, code := runCLIAt(t, r.sock, args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestIntegracionEscrituraSoloPreparaYApruebaElOperador(t *testing.T) {
	r := startServer(t, tmpDir(t), multiFiles(""), t.TempDir())
	old := "<html>viejo {{ params.a }}</html>"
	id := r.A.Add("N", "S", false, old)
	d := t.TempDir()
	f := writeFile(t, d, "nuevo.html", "<html>nuevo SECRETO-LOCAL {{ contact.FIRSTNAME }}</html>\r\n")

	// create: queda pendiente
	out, stderr, code := runCLIAt(t, r.sock, "brevo", "templates", "create", "--account", "tienda-a", "--file", f, "--name", "Nueva", "--subject", "S", "--sender-email", "a@b.test")
	if code != 0 || !strings.Contains(stderr, "PENDIENTE") {
		t.Fatalf("create: %d %q %q", code, out, stderr)
	}
	opCreate := opID(t, out)
	// update: también (con respaldo)
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0700)
	out, stderr, code = runCLIAt(t, r.sock, "brevo", "templates", "update", "1", "--account", "tienda-a", "--file", f, "--backup-dir", bk)
	if code != 0 {
		t.Fatalf("update: %d %q %q", code, out, stderr)
	}
	opUpdate := opID(t, out)
	if r.A.Writes() != 0 || r.A.Tpl(id).HTML != old {
		t.Fatal("preparar no escribe en Brevo")
	}
	// el archivo local cambia DESPUÉS de preparar: lo aprobado es lo preparado
	if err := os.WriteFile(f, []byte("<html>CAMBIADO tras preparar</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	// el agente ve su operación pendiente, sin contenido
	out, _, code = runCLIAt(t, r.sock, "brevo", "operations", "status", opCreate)
	if code != 0 || !strings.Contains(out, "estado=pending") || !strings.Contains(out, "PENDIENTE") || strings.Contains(out, "SECRETO-LOCAL") {
		t.Fatalf("%d %q", code, out)
	}
	// el operador aprueba por el canal administrativo
	c, b := r.admReq(t, "GET", "/admin/v1/operations/"+opCreate, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	var det struct{ PayloadSHA256 string }
	_ = json.Unmarshal([]byte(b), &det)
	if c, b = r.admReq(t, "POST", "/admin/v1/operations/"+opCreate+"/approve", map[string]string{"payloadSHA256": det.PayloadSHA256}); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	posts := r.A.CallsOf("POST")
	if len(posts) != 1 || !strings.Contains(string(posts[0].Body), "nuevo SECRETO-LOCAL") || strings.Contains(string(posts[0].Body), "CAMBIADO") {
		t.Fatalf("se debe ejecutar el contenido preparado: %s", posts[0].Body)
	}
	// update: aprobar el segundo; el remoto no cambió, se aplica
	_, b = r.admReq(t, "GET", "/admin/v1/operations/"+opUpdate, nil)
	_ = json.Unmarshal([]byte(b), &det)
	if c, b = r.admReq(t, "POST", "/admin/v1/operations/"+opUpdate+"/approve", map[string]string{"payloadSHA256": det.PayloadSHA256}); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if got := r.A.Tpl(id).HTML; got != "<html>nuevo SECRETO-LOCAL {{ contact.FIRSTNAME }}</html>\r\n" {
		t.Fatalf("HTML remoto: %q", got)
	}
	ents, _ := os.ReadDir(bk)
	if bb, _ := os.ReadFile(filepath.Join(bk, ents[0].Name())); string(bb) != old {
		t.Fatal("respaldo incorrecto")
	}
	if len(r.B.Calls()) != 0 {
		t.Fatal("la cuenta B no debe recibir llamadas")
	}
	// el agente no puede aprobar con la CLI: no existe ese comando en su binario
	if _, _, code := runCLIAt(t, r.sock, "brevo", "operations", "approve", opCreate); code != 2 {
		t.Errorf("la CLI del agente no debe tener approve: %d", code)
	}
}

func TestIntegracionAgenteNoPuedeEscribirDirectamente(t *testing.T) {
	r := startServer(t, tmpDir(t), multiFiles(`,"legacy":{"alias":"tienda-a","writes":false}`), t.TempDir())
	r.A.Add("A", "s", false, "<html>a</html>")
	// por el socket del agente, con HTTP crudo (lo que haría un agente que evita la CLI)
	agent := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "unix", r.sock)
	}}}
	for _, p := range [][2]string{
		{"POST", "/brevo/templates"}, {"PUT", "/brevo/templates/1"},
		{"POST", "/admin/v1/operations/" + strings.Repeat("a", 32) + "/approve"}, {"GET", "/admin/v1/operations"},
	} {
		req, _ := http.NewRequest(p[0], "http://unix"+p[1], strings.NewReader(`{"payloadSHA256":"`+strings.Repeat("a", 64)+`"}`))
		resp, err := agent.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 410 && resp.StatusCode != 404 {
			t.Errorf("%v -> %d", p, resp.StatusCode)
		}
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
	// la CLI nueva exige --account también para preparar
	f := writeFile(t, t.TempDir(), "p.html", goodHTML)
	if _, _, code := runCLIAt(t, r.sock, "brevo", "templates", "create", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test"); code != 2 {
		t.Errorf("create sin cuenta: %d", code)
	}
	// preparar en una cuenta sin permiso de escritura (b: solo lectura)
	_, errs, code := runCLIAt(t, r.sock, "brevo", "templates", "create", "--account", "tienda-b", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test")
	if code != 1 || !strings.Contains(errs, "not_authorized") {
		t.Errorf("%d %q", code, errs)
	}
}

// ---------- compatibilidad con la CLI de v0.2.0-f1 ----------

const f1Tag = "v0.2.0-f1"

// buildF1CLI compila la CLI exacta del tag, cambiando únicamente la ruta del socket.
func buildF1CLI(t *testing.T, sock string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git no disponible")
	}
	src, err := exec.Command("git", "-C", "../..", "show", f1Tag+":cmd/cli/main.go").Output()
	if err != nil {
		t.Skipf("tag %s no disponible: %v", f1Tag, err)
	}
	const orig = `const socket = "/run/secure-executor/executor.sock"`
	if !strings.Contains(string(src), orig) {
		t.Fatal("no se encontró la constante del socket en la CLI de F1")
	}
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "cmd", "cli"), 0700)
	_ = os.WriteFile(filepath.Join(dir, "cmd", "cli", "main.go"), []byte(strings.Replace(string(src), orig, `const socket = "`+sock+`"`, 1)), 0600)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module f1cli\n\ngo 1.22\n"), 0600)
	bin := filepath.Join(dir, "f1cli")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/cli")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compilando CLI de F1: %v\n%s", err, out)
	}
	return bin
}

func runBin(t *testing.T, bin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var o, e strings.Builder
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

// Con la CLI v0.1/F1: la LECTURA se conserva (modo compatibilidad), la ESCRITURA directa no.
func TestCompatibilidadCLIDeF1LecturaSiEscrituraNo(t *testing.T) {
	dir := tmpDir(t)
	bin := buildF1CLI(t, filepath.Join(dir, "e.sock"))
	pol := `{"version":1,"identities":[{"name":"claude-agent","uid":41001,"role":"agent"},{"name":"op-admin","uid":42001,"role":"approver"}],
	 "grants":[{"identity":"claude-agent","account":"legacy","operations":["templates.list","templates.get","templates.create","templates.update"]},
	           {"identity":"op-admin","account":"legacy","operations":["operations.approve"]}]}`
	r := startServer(t, dir, map[string]string{"brevo_api_key": ikA, "policy.json": pol}, t.TempDir())
	html := "<html>\r\n{{ params.n }} ñ 日本\r\n</html>\n"
	r.A.Add("Plantilla", "Asunto", false, html)

	if o, e, c := runBin(t, bin, "health"); c != 0 || !strings.Contains(o, `"ok"`) {
		t.Fatalf("health %d %q %q", c, o, e)
	}
	if o, e, c := runBin(t, bin, "brevo", "templates", "list"); c != 0 || !strings.Contains(o, `"count":1`) || !strings.Contains(o, "Plantilla") {
		t.Fatalf("list %d %q %q", c, o, e)
	}
	d := t.TempDir()
	dest := filepath.Join(d, "p.html")
	if _, e, c := runBin(t, bin, "brevo", "templates", "get", "1", "--output", dest); c != 0 {
		t.Fatalf("get %q", e)
	}
	if b, _ := os.ReadFile(dest); string(b) != html {
		t.Fatal("HTML distinto")
	}
	// INCOMPATIBILIDAD INEVITABLE Y DELIBERADA: create/update de la CLI antigua ya no escriben
	newF := writeFile(t, d, "n.html", "<html>otro {{ x }}</html>")
	if _, e, c := runBin(t, bin, "brevo", "templates", "create", "--file", newF, "--name", "N", "--subject", "S", "--sender-email", "a@b.test", "--confirm"); c != 1 || !strings.Contains(e, "410") || !strings.Contains(e, "direct_write_removed") {
		t.Fatalf("create antiguo debe rechazarse con 410: %d %q", c, e)
	}
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0700)
	if _, e, c := runBin(t, bin, "brevo", "templates", "update", "1", "--file", newF, "--backup-dir", bk, "--confirm"); c != 1 || !strings.Contains(e, "410") {
		t.Fatalf("update antiguo debe rechazarse con 410: %d %q", c, e)
	}
	if r.A.Writes() != 0 {
		t.Fatal("la CLI antigua no debe poder escribir")
	}
}

func TestCompatibilidadCLIDeF1ConCatalogoYLegacyRetirado(t *testing.T) {
	dir := tmpDir(t)
	bin := buildF1CLI(t, filepath.Join(dir, "e.sock"))
	r := startServer(t, dir, multiFiles(`,"legacy":{"alias":"tienda-a","writes":false}`), "")
	r.A.Add("Solo A", "s", false, "<html>a</html>")
	r.B.Add("Solo B", "s", false, "<html>b</html>")
	if o, _, c := runBin(t, bin, "brevo", "templates", "list"); c != 0 || !strings.Contains(o, "Solo A") || strings.Contains(o, "Solo B") {
		t.Fatalf("list %d %q", c, o)
	}
	if len(r.B.Calls()) != 0 {
		t.Fatal("B no recibe llamadas")
	}
	dir2 := tmpDir(t)
	bin2 := buildF1CLI(t, filepath.Join(dir2, "e.sock"))
	r2 := startServer(t, dir2, multiFiles(""), "") // sin legacy: rutas antiguas retiradas
	r2.A.Add("Solo A", "s", false, "<html>a</html>")
	if _, e, c := runBin(t, bin2, "brevo", "templates", "list"); c != 1 || !strings.Contains(e, "404") {
		t.Errorf("%d %q", c, e)
	}
	if r2.fake.TotalCalls() != 0 {
		t.Fatal("sin legacy no debe haber llamadas")
	}
}
