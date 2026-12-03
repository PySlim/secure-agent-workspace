package main

// Pruebas de caracterización de la CLI v0.1.
// Los comandos se ejecutan en un subproceso (el binario de pruebas se reutiliza como
// "secure-exec"), porque main() termina con os.Exit. El subproceso reemplaza la
// variable `client` para hablar con un servidor de prueba en un socket Unix temporal;
// nunca se usa /run/secure-executor/executor.sock. El código de producción no cambia.
//

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"example.com/secure-executor/internal/pgtest"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("SECEX_CLI_HELPER") == "1" {
		sock := os.Getenv("SECEX_SOCK")
		client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
		var args []string
		_ = json.Unmarshal([]byte(os.Getenv("SECEX_ARGS")), &args)
		os.Args = append([]string{"secure-exec"}, args...)
		main()
		os.Exit(0)
	}
	// Red de seguridad: ninguna prueba en proceso puede alcanzar el socket real.
	client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("acceso a socket real bloqueado en pruebas")
	}}}
	os.Exit(pgtest.Run(m))
}

type rec struct {
	Method, Path string
	Body         []byte
}

type stub struct {
	mu   sync.Mutex
	reqs []rec
	sock string
}

func (s *stub) calls() []rec { s.mu.Lock(); defer s.mu.Unlock(); return append([]rec(nil), s.reqs...) }
func (s *stub) writes() int {
	n := 0
	for _, r := range s.calls() {
		if r.Method == "POST" || r.Method == "PUT" {
			n++
		}
	}
	return n
}

func newStub(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body []byte)) *stub {
	t.Helper()
	dir, err := os.MkdirTemp("", "sx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s := &stub{sock: filepath.Join(dir, "s")}
	l, err := net.Listen("unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, rec{r.Method, r.URL.Path, b})
		s.mu.Unlock()
		h(w, r, b)
	}))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return s
}

func runCLI(t *testing.T, s *stub, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	sock := "/nonexistent/sock"
	if s != nil {
		sock = s.sock
	}
	return runCLIAt(t, sock, args...)
}

func runCLIAt(t *testing.T, sock string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ab, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SECEX_CLI_HELPER=1", "SECEX_SOCK="+sock, "SECEX_ARGS="+string(ab))
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code = 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

func tplJSON(id int, html string, active bool) string {
	b, _ := json.Marshal(map[string]any{"id": id, "name": "Nombre", "subject": "Asunto", "isActive": active, "htmlContent": html, "sha256": hash(html)})
	return string(b)
}

const fakeOpID = "0123456789abcdef0123456789abcdef"

// Servidor tipo ejecutor para una plantilla fija. prepStatus: código al preparar (202 = ok).
func tplServer(t *testing.T, id int, html string, active bool, prepStatus int) *stub {
	return newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) {
		switch {
		case r.Method == "GET" && (r.URL.Path == fmt.Sprintf("/brevo/templates/%d", id) || r.URL.Path == fmt.Sprintf("/v1/accounts/principal/brevo/templates/%d", id)):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, tplJSON(id, html, active))
		case r.Method == "POST" && r.URL.Path == "/v1/accounts/principal/operations":
			if prepStatus >= 300 {
				http.Error(w, "stale_base: rechazado", prepStatus)
				return
			}
			w.WriteHeader(202)
			fmt.Fprintf(w, `{"opId":"%s","state":"pending","payloadSHA256":"%s","expiresAt":"2026-11-21T12:15:00Z","requiresApproval":true}`, fakeOpID, hash("x"))
		default:
			http.NotFound(w, r)
		}
	})
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodHTML = "<html>ok</html>"

// ---------- funciones puras ----------

func TestHashVectorConocido(t *testing.T) {
	if hash("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("sha256 de 'abc' incorrecto")
	}
	if len(hash("")) != 64 {
		t.Fatal("longitud")
	}
}

func TestReadHTML(t *testing.T) {
	d := t.TempDir()
	if _, err := readHTML(writeFile(t, d, "a", strings.Repeat("a", 10))); err == nil {
		t.Error("10 bytes debe fallar")
	}
	if s, err := readHTML(writeFile(t, d, "b", strings.Repeat("a", 11))); err != nil || len(s) != 11 {
		t.Errorf("11 bytes debe pasar: %v", err)
	}
	exact := strings.Repeat("a", maxHTML)
	if s, err := readHTML(writeFile(t, d, "c", exact)); err != nil || s != exact {
		t.Errorf("1 MiB exacto debe pasar: %v", err)
	}
	if _, err := readHTML(writeFile(t, d, "d", exact+"a")); err == nil {
		t.Error("1 MiB + 1 debe fallar")
	}
	crlf := "<html>\r\n  {{ x }}  \r\n</html>\r\n\r\n"
	if s, _ := readHTML(writeFile(t, d, "e", crlf)); s != crlf {
		t.Error("readHTML no debe recortar ni normalizar contenido")
	}
	if _, err := readHTML(d); err == nil {
		t.Error("directorio debe fallar")
	}
	if _, err := readHTML(filepath.Join(d, "no-existe")); err == nil {
		t.Error("inexistente debe fallar")
	}
	link := filepath.Join(d, "link")
	_ = os.Symlink(filepath.Join(d, "b"), link)
	if _, err := readHTML(link); err == nil {
		t.Error("enlace simbólico debe rechazarse")
	}
}

func TestWriteExclusive(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "sub", "dir", "f.html")
	if err := writeExclusive(p, []byte("uno")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Errorf("modo %v", st.Mode().Perm())
	}
	if err := writeExclusive(p, []byte("dos")); err == nil {
		t.Error("no debe sobrescribir")
	}
	if b, _ := os.ReadFile(p); string(b) != "uno" {
		t.Error("contenido original alterado")
	}
	tgt := writeFile(t, d, "objetivo", "intacto")
	lnk := filepath.Join(d, "lnk")
	_ = os.Symlink(tgt, lnk)
	if err := writeExclusive(lnk, []byte("x")); err == nil {
		t.Error("no debe seguir enlaces simbólicos existentes")
	}
	if b, _ := os.ReadFile(tgt); string(b) != "intacto" {
		t.Error("el destino del enlace fue modificado")
	}
}

func TestFieldString(t *testing.T) {
	m := map[string]json.RawMessage{"a": json.RawMessage(`"x"`), "n": json.RawMessage(`5`)}
	if fieldString(m, "a") != "x" || fieldString(m, "n") != "" || fieldString(m, "z") != "" {
		t.Fatal("fieldString")
	}
}

// ---------- uso y errores de argumentos ----------

func TestUsoYArgumentos(t *testing.T) {
	d := t.TempDir()
	f := writeFile(t, d, "p.html", goodHTML)
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) { w.WriteHeader(200) })
	for name, args := range map[string][]string{
		"sin args":            {},
		"proveedor erróneo":   {"otro", "templates", "list"},
		"recurso erróneo":     {"brevo", "otro", "list"},
		"comando desconocido": {"brevo", "templates", "borrar"},
		"list con extra":      {"brevo", "templates", "list", "--account", "principal", "x"},
		"list sin account":    {"brevo", "templates", "list"},
		"list alias inválido": {"brevo", "templates", "list", "--account", "Mala_Cuenta"},
		"get sin account":     {"brevo", "templates", "get", "5", "--output", filepath.Join(d, "o")},
		"get alias inválido":  {"brevo", "templates", "get", "5", "--account", "../x", "--output", filepath.Join(d, "o")},
		"accounts sin list":   {"brevo", "accounts"},
		"accounts list extra": {"brevo", "accounts", "list", "x"},
		"get sin id":          {"brevo", "templates", "get"},
		"get id texto":        {"brevo", "templates", "get", "abc", "--output", filepath.Join(d, "o")},
		"get id cero":         {"brevo", "templates", "get", "0", "--output", filepath.Join(d, "o")},
		"get sin output":      {"brevo", "templates", "get", "5"},
		"create sin campos":   {"brevo", "templates", "create", "--account", "principal", "--file", f},
		"create sin account":  {"brevo", "templates", "create", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test"},
		"create alias malo":   {"brevo", "templates", "create", "--account", "../x", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test"},
		"update sin id":       {"brevo", "templates", "update"},
		"update sin backup":   {"brevo", "templates", "update", "5", "--account", "principal", "--file", f},
		"update sin file":     {"brevo", "templates", "update", "5", "--account", "principal", "--backup-dir", d},
		"update sin account":  {"brevo", "templates", "update", "5", "--file", f, "--backup-dir", d},
		"update id inválido":  {"brevo", "templates", "update", "-3", "--account", "principal", "--file", f, "--backup-dir", d},
		"operations sin sub":  {"brevo", "operations"},
		"operations extra":    {"brevo", "operations", "list", "x"},
		"status sin id":       {"brevo", "operations", "status"},
		"status id malo":      {"brevo", "operations", "status", "../../etc"},
		"cancel id malo":      {"brevo", "operations", "cancel", "XYZ"},
	} {
		_, stderr, code := runCLI(t, s, args...)
		if code != 2 || !strings.Contains(stderr, "Uso:") {
			t.Errorf("%s: código %d, stderr=%q", name, code, stderr)
		}
	}
	if n := len(s.calls()); n != 0 {
		t.Fatalf("errores de uso no deben contactar al servidor (%d llamadas)", n)
	}
	if _, err := os.Stat(filepath.Join(d, "o")); err == nil {
		t.Fatal("no debe crearse archivo de salida")
	}
}

// ---------- health / list ----------

func TestHealthYList(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) {
		switch r.URL.Path {
		case "/health":
			fmt.Fprint(w, `{"service":"secure-executor","status":"ok"}`)
		case "/v1/accounts/principal/brevo/templates":
			fmt.Fprint(w, `{"count":1,"returned":1,"templates":[{"id":1,"name":"A"}]}`)
		}
	})
	out, _, code := runCLI(t, s, "health")
	if code != 0 || !strings.Contains(out, `"status":"ok"`) {
		t.Fatalf("health: %d %q", code, out)
	}
	out, _, code = runCLI(t, s, "brevo", "templates", "list", "--account", "principal")
	if code != 0 || !strings.Contains(out, "plantillas=1") {
		t.Fatalf("list: %d %q", code, out)
	}
}

func TestErroresDeServidorYConexion(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) { http.Error(w, "fallo interno", 500) })
	_, stderr, code := runCLI(t, s, "brevo", "templates", "list", "--account", "principal")
	if code != 1 || !strings.Contains(stderr, "servidor HTTP 500") || !strings.Contains(stderr, "fallo interno") {
		t.Fatalf("%d %q", code, stderr)
	}
	_, stderr, code = runCLI(t, nil, "health")
	if code != 1 || !strings.HasPrefix(stderr, "Error:") {
		t.Fatalf("sin socket: %d %q", code, stderr)
	}
}

// ---------- get ----------

func TestGetExporta(t *testing.T) {
	html := "<html>\r\n{{ params.n }} {{contact.EMAIL}} ñ 日本 €\r\n</html>\n"
	s := tplServer(t, 7, html, false, 200)
	d := t.TempDir()
	out := filepath.Join(d, "nuevo", "p.html")
	stdout, stderr, code := runCLI(t, s, "brevo", "templates", "get", "7", "--account", "principal", "--output", out)
	if code != 0 || !strings.Contains(stdout, "Plantilla 7 exportada") {
		t.Fatalf("%d %q %q", code, stdout, stderr)
	}
	b, _ := os.ReadFile(out)
	if string(b) != html {
		t.Fatal("HTML exportado no coincide byte a byte")
	}
	st, _ := os.Stat(out)
	if st.Mode().Perm() != 0600 {
		t.Errorf("modo %v", st.Mode().Perm())
	}
	var meta map[string]any
	mb, err := os.ReadFile(out + ".meta.json")
	if err != nil || json.Unmarshal(mb, &meta) != nil {
		t.Fatalf("metadatos: %v", err)
	}
	if meta["sha256"] != hash(html) || meta["id"].(float64) != 7 || meta["name"] != "Nombre" || meta["subject"] != "Asunto" {
		t.Fatalf("metadatos %v", meta)
	}
	if strings.Contains(stdout, "params.n") {
		t.Error("no debe volcar el HTML a consola")
	}
}

func TestGetNoSobrescribe(t *testing.T) {
	s := tplServer(t, 7, goodHTML, false, 200)
	d := t.TempDir()
	out := writeFile(t, d, "p.html", "previo")
	_, stderr, code := runCLI(t, s, "brevo", "templates", "get", "7", "--account", "principal", "--output", out)
	if code != 1 || !strings.HasPrefix(stderr, "Error:") {
		t.Fatalf("%d %q", code, stderr)
	}
	if b, _ := os.ReadFile(out); string(b) != "previo" {
		t.Fatal("archivo existente sobrescrito")
	}
}

func TestGetMetadatosYaExisten(t *testing.T) {
	s := tplServer(t, 7, goodHTML, false, 200)
	d := t.TempDir()
	out := filepath.Join(d, "p.html")
	writeFile(t, d, "p.html.meta.json", "previo")
	_, stderr, code := runCLI(t, s, "brevo", "templates", "get", "7", "--account", "principal", "--output", out)
	if code != 1 || !strings.Contains(stderr, "metadatos no guardados") {
		t.Fatalf("%d %q", code, stderr)
	}
	if b, _ := os.ReadFile(out); string(b) != goodHTML {
		t.Fatal("el HTML sí debe quedar exportado")
	}
}

func TestGetSinHTMLYErrorServidor(t *testing.T) {
	d := t.TempDir()
	s := tplServer(t, 7, "", false, 200)
	_, stderr, code := runCLI(t, s, "brevo", "templates", "get", "7", "--account", "principal", "--output", filepath.Join(d, "a.html"))
	if code != 1 || !strings.Contains(stderr, "sin HTML") {
		t.Fatalf("%d %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(d, "a.html")); err == nil {
		t.Fatal("no debe crear archivo vacío")
	}
	_, stderr, code = runCLI(t, s, "brevo", "templates", "get", "8", "--account", "principal", "--output", filepath.Join(d, "b.html"))
	if code != 1 || !strings.Contains(stderr, "servidor HTTP 404") {
		t.Fatalf("%d %q", code, stderr)
	}
}

// ---------- create / update: solo PREPARAN ----------

func prepBody(t *testing.T, s *stub) map[string]any {
	t.Helper()
	for _, c := range s.calls() {
		if c.Method == "POST" {
			var m map[string]any
			if err := json.Unmarshal(c.Body, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	t.Fatal("no hubo POST de preparación")
	return nil
}

func TestCreatePreparaYNoEscribe(t *testing.T) {
	d := t.TempDir()
	html := "<html>\r\n{{ params.n }} ñ\r\n</html>\n"
	f := writeFile(t, d, "p.html", html)
	s := tplServer(t, 7, goodHTML, false, 202)
	out, stderr, code := runCLI(t, s, "brevo", "templates", "create", "--account", "principal", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test", "--sender-name", "Nom")
	if code != 0 || !strings.Contains(out, fakeOpID) || !strings.Contains(stderr, "PENDIENTE") || !strings.Contains(stderr, "NO se ha escrito nada") || !strings.Contains(stderr, "operations approve "+fakeOpID) {
		t.Fatalf("%d %q %q", code, out, stderr)
	}
	cs := s.calls()
	if len(cs) != 1 || cs[0].Method != "POST" || cs[0].Path != "/v1/accounts/principal/operations" {
		t.Fatalf("llamadas %+v", cs)
	}
	m := prepBody(t, s)
	want := map[string]string{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "senderName": "Nom", "htmlContent": html}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("campo %s = %v, quería %q", k, m[k], v)
		}
	}
	if len(m) != len(want) {
		t.Errorf("campos extra: %v", m)
	}
}

func TestConfirmEstaObsoletoYNoAutoriza(t *testing.T) {
	d := t.TempDir()
	f := writeFile(t, d, "p.html", goodHTML)
	s := tplServer(t, 7, goodHTML, false, 202)
	_, stderr, code := runCLI(t, s, "brevo", "templates", "create", "--account", "principal", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test", "--confirm")
	if code != 0 || !strings.Contains(stderr, "obsoleto") || !strings.Contains(stderr, "SIEMPRE requiere la aprobación") {
		t.Fatalf("%d %q", code, stderr)
	}
	// con o sin --confirm el resultado es el mismo: una operación pendiente
	for _, c := range s.calls() {
		if c.Method == "PUT" || strings.HasPrefix(c.Path, "/brevo/") {
			t.Fatalf("no debe usar rutas de escritura directa: %+v", c)
		}
	}
}

func TestCreateArchivosInvalidos(t *testing.T) {
	d := t.TempDir()
	s := tplServer(t, 7, goodHTML, false, 202)
	_ = os.Symlink(writeFile(t, d, "real.html", goodHTML), filepath.Join(d, "lnk.html"))
	base := []string{"brevo", "templates", "create", "--account", "principal", "--name", "N", "--subject", "S", "--sender-email", "a@b.test", "--file"}
	for name, f := range map[string]string{
		"inexistente": filepath.Join(d, "x.html"),
		"directorio":  d,
		"symlink":     filepath.Join(d, "lnk.html"),
		"10 bytes":    writeFile(t, d, "c.html", strings.Repeat("a", 10)),
		"1MiB+1":      writeFile(t, d, "g.html", strings.Repeat("a", maxHTML+1)),
	} {
		_, stderr, code := runCLI(t, s, append(append([]string{}, base...), f)...)
		if code != 1 || !strings.HasPrefix(stderr, "Error:") {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
	}
	if len(s.calls()) != 0 {
		t.Fatalf("archivos inválidos no deben llegar al servidor")
	}
}

func TestCreateUnMiBExactoYErroresDelServidor(t *testing.T) {
	d := t.TempDir()
	big := strings.Repeat("a", maxHTML)
	f := writeFile(t, d, "g.html", big)
	s := tplServer(t, 7, goodHTML, false, 202)
	_, _, code := runCLI(t, s, "brevo", "templates", "create", "--account", "principal", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test")
	if code != 0 || prepBody(t, s)["htmlContent"] != big {
		t.Fatalf("1 MiB exacto debe prepararse íntegro: %d", code)
	}
	for _, st := range []int{403, 429, 503} {
		bad := tplServer(t, 7, goodHTML, false, st)
		_, stderr, code := runCLI(t, bad, "brevo", "templates", "create", "--account", "principal", "--file", f, "--name", "N", "--subject", "S", "--sender-email", "a@b.test")
		if code != 1 || !strings.Contains(stderr, fmt.Sprintf("servidor HTTP %d", st)) {
			t.Errorf("%d: %d %q", st, code, stderr)
		}
	}
}

func TestUpdatePreparaConRespaldoYBaseEsperada(t *testing.T) {
	d := t.TempDir()
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0700)
	old := "<html>\r\nviejo {{ params.a }} ñ\r\n</html>\n"
	neu := "<html>\r\nnuevo {{ contact.FIRSTNAME }} 日本\r\n</html>\n"
	f := writeFile(t, d, "p.html", neu)
	s := tplServer(t, 7, old, false, 202)
	out, stderr, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", bk)
	if code != 0 || !strings.Contains(out, "Respaldo:") || !strings.Contains(out, fakeOpID) || !strings.Contains(stderr, "PENDIENTE") {
		t.Fatalf("%d %q %q", code, out, stderr)
	}
	ents, _ := os.ReadDir(bk)
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "brevo-7-") {
		t.Fatalf("respaldos: %v", ents)
	}
	if b, _ := os.ReadFile(filepath.Join(bk, ents[0].Name())); string(b) != old {
		t.Fatal("el respaldo debe contener el HTML original exacto")
	}
	st, _ := os.Stat(filepath.Join(bk, ents[0].Name()))
	if st.Mode().Perm() != 0600 {
		t.Errorf("modo del respaldo %v", st.Mode().Perm())
	}
	cs := s.calls()
	if len(cs) != 2 || cs[0].Method != "GET" || cs[0].Path != "/v1/accounts/principal/brevo/templates/7" || cs[1].Method != "POST" {
		t.Fatalf("secuencia GET(v2),POST(prepare) esperada: %+v", cs)
	}
	m := prepBody(t, s)
	if m["kind"] != "update" || m["htmlContent"] != neu || m["expectedSHA256"] != hash(old) || m["templateId"].(float64) != 7 || len(m) != 4 {
		t.Fatalf("preparación inesperada: %v", m)
	}
}

func TestUpdateBloqueaActivaSinRespaldoNiPreparacion(t *testing.T) {
	d := t.TempDir()
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0700)
	f := writeFile(t, d, "p.html", "<html>nuevo</html>")
	s := tplServer(t, 7, "<html>viejo</html>", true, 202)
	_, stderr, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", bk)
	ents, _ := os.ReadDir(bk)
	if code != 1 || !strings.Contains(stderr, "ACTIVA") || s.writes() != 0 || len(ents) != 0 {
		t.Fatalf("%d %q escrituras=%d respaldos=%d", code, stderr, s.writes(), len(ents))
	}
}

func TestUpdateErroresPrevios(t *testing.T) {
	d := t.TempDir()
	f := writeFile(t, d, "p.html", "<html>nuevo</html>")
	notDir := writeFile(t, d, "archivo", "x")
	s := tplServer(t, 7, "<html>viejo</html>", false, 202)
	for name, bk := range map[string]string{"backup inexistente": filepath.Join(d, "nada"), "backup es archivo": notDir} {
		_, stderr, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", bk)
		if code != 1 || !strings.HasPrefix(stderr, "Error:") {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
	}
	short := writeFile(t, d, "s.html", "corto")
	if _, _, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", short, "--backup-dir", d); code != 1 {
		t.Errorf("HTML corto debe fallar: %d", code)
	}
	if len(s.calls()) != 0 {
		t.Fatalf("errores previos no deben contactar al servidor: %+v", s.calls())
	}
	empty := tplServer(t, 7, "", false, 202)
	_, stderr, code := runCLI(t, empty, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", d)
	if code != 1 || !strings.Contains(stderr, "no se pudo recuperar HTML original") || empty.writes() != 0 {
		t.Fatalf("%d %q", code, stderr)
	}
}

func TestUpdateRechazoDelServidorConservaRespaldo(t *testing.T) {
	d := t.TempDir()
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0700)
	f := writeFile(t, d, "p.html", "<html>nuevo</html>")
	s := tplServer(t, 7, "<html>viejo</html>", false, 409)
	_, stderr, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", bk)
	ents, _ := os.ReadDir(bk)
	if code != 1 || !strings.Contains(stderr, "respaldo "+bk) || !strings.Contains(stderr, "servidor HTTP 409") || len(ents) != 1 {
		t.Fatalf("%d %q respaldos=%d", code, stderr, len(ents))
	}
}

func TestUpdateRespaldoNoCreableCancela(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignora permisos")
	}
	d := t.TempDir()
	bk := filepath.Join(d, "bk")
	_ = os.Mkdir(bk, 0500)
	f := writeFile(t, d, "p.html", "<html>nuevo</html>")
	s := tplServer(t, 7, "<html>viejo</html>", false, 202)
	_, stderr, code := runCLI(t, s, "brevo", "templates", "update", "7", "--account", "principal", "--file", f, "--backup-dir", bk)
	if code != 1 || !strings.Contains(stderr, "respaldo no creado, operación cancelada") || s.writes() != 0 {
		t.Fatalf("%d %q escrituras=%d", code, stderr, s.writes())
	}
}

func TestOperationsListStatusCancel(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/operations":
			fmt.Fprint(w, `{"count":1,"operations":[{"opId":"`+fakeOpID+`","state":"pending"}]}`)
		case r.Method == "GET" && r.URL.Path == "/v1/operations/"+fakeOpID:
			fmt.Fprint(w, `{"opId":"`+fakeOpID+`","state":"pending"}`)
		case r.Method == "POST" && r.URL.Path == "/v1/operations/"+fakeOpID+"/cancel":
			fmt.Fprint(w, `{"opId":"`+fakeOpID+`","state":"canceled"}`)
		default:
			http.NotFound(w, r)
		}
	})
	for args, want := range map[string]string{"list": "1 operaciones propias", "status " + fakeOpID: "estado=pending", "cancel " + fakeOpID: "estado=canceled", "list --json": `"count":1`, "status " + fakeOpID + " --json": `"pending"`} {
		out, stderr, code := runCLI(t, s, append([]string{"brevo", "operations"}, strings.Fields(args)...)...)
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %q %q", args, code, out, stderr)
		}
	}
	if _, stderr, code := runCLI(t, s, "brevo", "operations", "status", strings.Repeat("a", 32)); code != 1 || !strings.Contains(stderr, "servidor HTTP 404") {
		t.Errorf("%d %q", code, stderr)
	}
}
