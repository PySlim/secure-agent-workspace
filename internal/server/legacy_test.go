package server

// Compatibilidad de LECTURA v0.1 (portada de F1/F2): las rutas antiguas /brevo/templates…
// siguen respondiendo igual en modo compatibilidad (sin catálogo), ahora bajo política:
// la identidad de prueba necesita permiso explícito sobre la cuenta «legacy».
// Las pruebas de escritura directa de F1 se sustituyeron por las del flujo
// preparar → aprobar (writeflow_test.go); las rutas antiguas de escritura responden 410.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
)

const testKey = "xkeysib-TESTSENTINEL-0123456789abcdef"

const legacyUID = 1000

const legacyPolicy = `{"version":1,
 "identities":[{"name":"claude-agent","uid":1000,"role":"agent"}],
 "grants":[{"identity":"claude-agent","account":"legacy","operations":["templates.list","templates.get"]}]}`

type env struct {
	t     *testing.T
	fake  *brevotest.Store
	all   *brevotest.Fake
	srv   *httptest.Server
	logs  *syncBuf
	creds string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "brevo_api_key"), []byte(testKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	all := brevotest.New(t)
	logs := &syncBuf{}
	cat := config.Synthesize()
	h := New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: all.Client(), Logger: log.New(logs, "", 0), Policy: mustPolicy(t, legacyPolicy)}).AgentHandler()
	srv := httptest.NewServer(injectCred(h, auth.Cred{PID: 1, UID: legacyUID, GID: 1}))
	t.Cleanup(srv.Close)
	return &env{t: t, fake: all.Store(testKey), all: all, srv: srv, logs: logs, creds: dir}
}

func (e *env) do(method, path string, body any) (int, string) {
	e.t.Helper()
	return doReq(e.t, e.srv.URL, method, path, body)
}

func doReq(t *testing.T, base, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
	case []byte:
		rd = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, rd)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) noLeak(out ...string) {
	e.t.Helper()
	all := e.logs.String() + strings.Join(out, "\n")
	if strings.Contains(all, testKey) || strings.Contains(all, "xkeysib-") {
		e.t.Fatalf("la clave aparece en respuestas o logs")
	}
}

func jm(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("JSON inválido: %v: %q", err, s)
	}
	return m
}

// ---------- health y rutas ----------

func TestHealthYRutas(t *testing.T) {
	e := newEnv(t)
	code, body := e.do("GET", "/health", nil)
	if code != 200 || jm(t, body)["status"] != "ok" || jm(t, body)["service"] != "secure-executor" {
		t.Fatalf("health: %d %s", code, body)
	}
	for _, c := range []struct {
		m, p string
		want int
	}{
		{"DELETE", "/brevo/templates/1", 405},
		{"DELETE", "/brevo/templates", 405},
		{"POST", "/brevo/templates/1", 405},
		{"GET", "/brevo/contacts", 404},
		{"POST", "/brevo/smtp/email", 404},
		{"POST", "/brevo/campaigns", 404},
		{"GET", "/otra", 404},
	} {
		if code, _ := e.do(c.m, c.p, nil); code != c.want {
			t.Errorf("%s %s = %d, quería %d", c.m, c.p, code, c.want)
		}
	}
	if e.all.TotalCalls() != 0 {
		t.Fatalf("health/rutas inexistentes no deben llamar a Brevo")
	}
}

// ---------- list ----------

func TestListVacia(t *testing.T) {
	e := newEnv(t)
	code, body := e.do("GET", "/brevo/templates", nil)
	m := jm(t, body)
	if code != 200 || m["count"].(float64) != 0 || m["returned"].(float64) != 0 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestListSinHTMLNiRemitente(t *testing.T) {
	e := newEnv(t)
	e.fake.Add("A", "Asunto A", false, "<html>secreto-html</html>")
	e.fake.Add("B", "Asunto B", true, "<html>otro</html>")
	code, body := e.do("GET", "/brevo/templates", nil)
	if code != 200 {
		t.Fatalf("%d", code)
	}
	if strings.Contains(body, "secreto-html") || strings.Contains(body, "htmlContent") || strings.Contains(body, "ok@example.com") {
		t.Fatalf("list no debe exponer HTML ni remitente: %s", body)
	}
	m := jm(t, body)
	ts := m["templates"].([]any)
	if len(ts) != 2 || ts[1].(map[string]any)["isActive"] != true || ts[0].(map[string]any)["name"] != "A" {
		t.Fatalf("contenido inesperado: %s", body)
	}
	c := e.fake.CallsOf("GET")[0]
	if c.APIKey != testKey || c.Accept != "application/json" || c.Query != "limit=50&offset=0" {
		t.Fatalf("cabeceras/consulta inesperadas: %+v", c)
	}
	e.noLeak(body)
}

func TestListPaginacion(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 120; i++ {
		e.fake.Add(fmt.Sprintf("T%03d", i), "s", false, "<html>x</html>")
	}
	code, body := e.do("GET", "/brevo/templates", nil)
	m := jm(t, body)
	if code != 200 || m["count"].(float64) != 120 || m["returned"].(float64) != 120 {
		t.Fatalf("%d %.200s", code, body)
	}
	var qs []string
	for _, c := range e.fake.CallsOf("GET") {
		qs = append(qs, c.Query)
	}
	if strings.Join(qs, "|") != "limit=50&offset=0|limit=50&offset=50|limit=50&offset=100" {
		t.Fatalf("paginación: %v", qs)
	}
}

func TestListTopeDe20Paginas(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 1200; i++ {
		e.fake.Add("T", "s", false, "<html>x</html>")
	}
	_, body := e.do("GET", "/brevo/templates", nil)
	m := jm(t, body)
	if m["count"].(float64) != 1200 || m["returned"].(float64) != 1000 || len(e.fake.CallsOf("GET")) != 20 {
		t.Fatalf("tope esperado 1000/20 págs: returned=%v calls=%d", m["returned"], len(e.fake.CallsOf("GET")))
	}
}

func TestListErrores(t *testing.T) {
	e := newEnv(t)
	e.fake.SetFail("LIST", 500)
	code, body := e.do("GET", "/brevo/templates", nil)
	if code != 502 {
		t.Fatalf("upstream 500 -> %d", code)
	}
	e.noLeak(body)
	e.fake.SetFail("LIST", 0)
	e.fake.SetBadList(true)
	if code, _ = e.do("GET", "/brevo/templates", nil); code != 502 {
		t.Fatalf("JSON inválido -> %d", code)
	}
	os.Remove(filepath.Join(e.creds, "brevo_api_key"))
	e.fake.SetBadList(false)
	before := len(e.fake.Calls())
	if code, _ = e.do("GET", "/brevo/templates", nil); code != 502 || len(e.fake.Calls()) != before {
		t.Fatalf("sin credencial -> %d y no debe llamar a Brevo", code)
	}
}

// ---------- get ----------

func TestGet(t *testing.T) {
	e := newEnv(t)
	html := "<html>Hola {{ contact.FIRSTNAME }} {{params.x}} ñ 日本 &amp; <a href=\"https://x.test/?a=1&b=2\">v</a>\r\n</html>\n"
	id := e.fake.Add("Plantilla", "Asunto", false, html)
	code, body := e.do("GET", fmt.Sprintf("/brevo/templates/%d", id), nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	m := jm(t, body)
	if m["htmlContent"] != html {
		t.Fatalf("HTML no preservado byte a byte")
	}
	if m["sha256"] != hashHTML(html) || len(m["sha256"].(string)) != 64 {
		t.Fatalf("sha256 incorrecto")
	}
	if m["name"] != "Plantilla" || m["subject"] != "Asunto" || m["isActive"] != false || m["modifiedAt"] == "" || m["sender"] == nil {
		t.Fatalf("metadatos: %s", body)
	}
	if c := e.fake.CallsOf("GET")[0]; c.APIKey != testKey || c.Path != "/v3/smtp/templates/1" {
		t.Fatalf("llamada inesperada %+v", c)
	}
	e.noLeak(body)
}

func TestGetErrores(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"abc", "0", "-1", "1.5", "99999999999999999999"} {
		if code, _ := e.do("GET", "/brevo/templates/"+id, nil); code != 400 {
			t.Errorf("id %q -> %d, quería 400", id, code)
		}
	}
	if e.all.TotalCalls() != 0 {
		t.Fatalf("ID inválido no debe llegar a Brevo")
	}
	code, body := e.do("GET", "/brevo/templates/42", nil)
	if code != 502 || strings.Contains(body, "not found") {
		t.Fatalf("inexistente -> %d %s", code, body)
	}
	e.noLeak(body)
}

// Las rutas antiguas de escritura ya no existen (F3): 410 sin tocar Brevo ni crear operaciones.
func TestLegacyEscrituraDirectaRetirada(t *testing.T) {
	e := newEnv(t)
	id := e.fake.Add("N", "S", false, "<html>actual</html>")
	body := map[string]string{"templateName": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>nuevo</html>", "expectedSHA256": hashHTML("<html>actual</html>")}
	for _, r := range [][2]string{{"POST", "/brevo/templates"}, {"PUT", "/brevo/templates/1"}} {
		code, b := e.do(r[0], r[1], body)
		if code != 410 || !strings.Contains(b, "direct_write_removed") {
			t.Errorf("%s %s -> %d %q", r[0], r[1], code, b)
		}
	}
	if e.fake.Writes() != 0 || e.fake.Tpl(id).HTML != "<html>actual</html>" || len(e.fake.Calls()) != 0 {
		t.Fatal("no debe haber ninguna llamada a Brevo")
	}
}
