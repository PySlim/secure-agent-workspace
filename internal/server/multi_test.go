package server

// Lecturas multicuenta (F2) ahora bajo autorización por identidad (F3).

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMultiListarCuentasSegunIdentidad(t *testing.T) {
	r := newRig(t, rigOpts{})
	code, body := r.get("/v1/accounts")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	j := jm(t, body)
	if j["count"].(float64) != 6 {
		t.Fatalf("%s", body)
	}
	got := map[string]string{}
	var prev string
	for _, a := range j["accounts"].([]any) {
		x := a.(map[string]any)
		alias := x["alias"].(string)
		got[alias] = x["status"].(string)
		if alias <= prev {
			t.Errorf("no ordenado por alias")
		}
		prev = alias
	}
	want := map[string]string{"tienda-a": "available", "tienda-b": "available", "tienda-c": "disabled",
		"tienda-d": "credential_missing", "tienda-e": "credential_invalid", "tienda-f": "credential_invalid"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, quería %s", k, got[k], v)
		}
	}
	if strings.Contains(body, "brevo_") {
		t.Errorf("no debe revelar nombres de credencial: %s", body)
	}
	r.noLeak(body)
	if r.fake.TotalCalls() != 0 {
		t.Fatal("listar cuentas no debe llamar a Brevo")
	}
	// otra identidad ve SOLO sus cuentas
	code, body = r.do(uOther, "GET", "/v1/accounts", nil)
	j = jm(t, body)
	if code != 200 || j["count"].(float64) != 1 || !strings.Contains(body, "tienda-b") || strings.Contains(body, "tienda-a") {
		t.Fatalf("other-agent: %d %s", code, body)
	}
	// sin identidad: nada (no basta con estar conectado al socket)
	if code, body = r.do(uStranger, "GET", "/v1/accounts", nil); code != 403 || !strings.HasPrefix(body, "identity_unknown") {
		t.Fatalf("stranger: %d %s", code, body)
	}
}

func TestMultiDosCuentasSimultaneasAisladas(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("Solo A", "asunto A", false, "<html>HTML-de-A</html>")
	r.B.Add("Solo B", "asunto B", true, "<html>HTML-de-B</html>")
	errc := make(chan error, 40)
	for i := 0; i < 20; i++ {
		go func() {
			c, b := r.get("/v1/accounts/tienda-a/brevo/templates")
			if c != 200 || !strings.Contains(b, "Solo A") || strings.Contains(b, "Solo B") {
				errc <- fmt.Errorf("A: %d %s", c, b)
				return
			}
			errc <- nil
		}()
		go func() {
			c, b := r.get("/v1/accounts/tienda-b/brevo/templates/1")
			if c != 200 || !strings.Contains(b, "HTML-de-B") || strings.Contains(b, "HTML-de-A") {
				errc <- fmt.Errorf("B: %d %s", c, b)
				return
			}
			errc <- nil
		}()
	}
	for i := 0; i < 40; i++ {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range r.A.Calls() {
		if c.APIKey != kA {
			t.Fatalf("A recibió clave ajena")
		}
	}
	for _, c := range r.B.Calls() {
		if c.APIKey != kB {
			t.Fatalf("B recibió clave ajena")
		}
	}
	if len(r.A.Calls()) != 20 || len(r.B.Calls()) != 20 || len(r.fake.UnknownCalls()) != 0 {
		t.Fatalf("llamadas A=%d B=%d desconocidas=%d", len(r.A.Calls()), len(r.B.Calls()), len(r.fake.UnknownCalls()))
	}
}

func TestMultiLecturaPorCuentaYAislamientoDeIDs(t *testing.T) {
	r := newRig(t, rigOpts{})
	html := "<html>\r\nHola {{ contact.FIRSTNAME }} {{params.x}} ñ 日本 &amp; <a href=\"https://x.test/?a=1&b=2\">v</a>\r\n</html>\n"
	id := r.A.Add("Plantilla A", "Asunto A", false, html)
	code, body := r.get(fmt.Sprintf("/v1/accounts/tienda-a/brevo/templates/%d", id))
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	j := jm(t, body)
	if j["htmlContent"] != html || j["sha256"] != hashHTML(html) || j["name"] != "Plantilla A" || j["isActive"] != false {
		t.Fatalf("HTML o metadatos alterados: %s", body)
	}
	if code, body = r.get(fmt.Sprintf("/v1/accounts/tienda-b/brevo/templates/%d", id)); code != 502 {
		t.Fatalf("B no debe ver plantillas de A: %d %s", code, body)
	}
	r.noLeak(body)
}

func TestMultiPaginacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	for i := 0; i < 120; i++ {
		r.A.Add(fmt.Sprintf("A%03d", i), "s", false, "<html>x</html>")
	}
	r.B.Add("B000", "s", false, "<html>x</html>")
	code, body := r.get("/v1/accounts/tienda-a/brevo/templates")
	j := jm(t, body)
	if code != 200 || j["count"].(float64) != 120 || j["returned"].(float64) != 120 || strings.Contains(body, "htmlContent") || strings.Contains(body, "ok@example.com") {
		t.Fatalf("%d %.200s", code, body)
	}
	var qs []string
	for _, c := range r.A.CallsOf("GET") {
		qs = append(qs, c.Query)
	}
	if strings.Join(qs, "|") != "limit=50&offset=0|limit=50&offset=50|limit=50&offset=100" {
		t.Fatalf("paginación: %v", qs)
	}
	if len(r.B.Calls()) != 0 {
		t.Fatal("B no debe recibir llamadas al listar A")
	}
}

func TestMultiErroresDeAliasYSinEnumeracion(t *testing.T) {
	r := newRig(t, rigOpts{})
	for _, c := range []struct {
		alias string
		code  int
		tag   string
	}{
		{"Tienda-A", 400, "invalid_alias"},
		{"a", 400, "invalid_alias"},
		{"tienda_a", 400, "invalid_alias"},
		{"-tienda", 400, "invalid_alias"},
		{strings.Repeat("a", 33), 400, "invalid_alias"},
		{"tienda%20a", 400, "invalid_alias"},
		// inexistente y sin permiso son INDISTINGUIBLES: no se pueden enumerar cuentas
		{"inexistente", 403, "not_authorized"},
		{"tienda-z", 403, "not_authorized"},
		{"tienda-c", 403, "account_disabled"}, // permiso de list, cuenta deshabilitada
	} {
		code, body := r.get("/v1/accounts/" + c.alias + "/brevo/templates")
		if code != c.code || !strings.Contains(body, c.tag) {
			t.Errorf("%s: %d %q, quería %d %s", c.alias, code, body, c.code, c.tag)
		}
	}
	// get en tienda-c: sin permiso templates.get → not_authorized
	if code, body := r.get("/v1/accounts/tienda-c/brevo/templates/1"); code != 403 || !strings.Contains(body, "not_authorized") {
		t.Errorf("get c: %d %q", code, body)
	}
	// other-agent no tiene permiso sobre tienda-a: mismo error que una cuenta inexistente
	c1, b1 := r.do(uOther, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	c2, b2 := r.do(uOther, "GET", "/v1/accounts/no-existe/brevo/templates", nil)
	if c1 != 403 || c2 != 403 || b1 != b2 {
		t.Errorf("enumeración posible: %d %q vs %d %q", c1, b1, c2, b2)
	}
	if r.fake.TotalCalls() != 0 {
		t.Fatalf("nada de esto debe llegar a Brevo (%d)", r.fake.TotalCalls())
	}
}

func TestMultiTraversalYRutasEspeciales(t *testing.T) {
	r := newRig(t, rigOpts{})
	for _, p := range []string{
		"/v1/accounts/..%2f..%2fetc/brevo/templates",
		"/v1/accounts/../brevo/templates",
		"/v1/accounts//brevo/templates",
		"/v1/accounts/tienda-a/brevo/templates/..%2f1",
		"/v1/accounts/tienda-a/brevo/templates/1/extra",
		"/v1/accounts/brevo/templates",
		"/v1/brevo/templates",
	} {
		if code, body := r.get(p); code == 200 {
			t.Errorf("%s: no debió responder 200: %.100s", p, body)
		}
	}
	if len(r.A.Calls()) != 0 || len(r.fake.UnknownCalls()) != 0 {
		t.Fatalf("llamadas inesperadas")
	}
}

func TestMultiCredencialesAisladasPorCuenta(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>a</html>")
	r.B.Add("B1", "s", false, "<html>b</html>")
	for alias, tag := range map[string]string{"tienda-d": "credential_missing", "tienda-e": "credential_invalid", "tienda-f": "credential_invalid"} {
		code, body := r.get("/v1/accounts/" + alias + "/brevo/templates")
		if code != 503 || !strings.HasPrefix(body, tag) {
			t.Errorf("%s: %d %q", alias, code, body)
		}
		if code, body = r.get("/v1/accounts/" + alias + "/brevo/templates/1"); code != 503 || !strings.HasPrefix(body, tag) {
			t.Errorf("get %s: %d %q", alias, code, body)
		}
	}
	if len(r.B.Calls()) != 0 || r.fake.TotalCalls() != 0 {
		t.Fatalf("las cuentas mal configuradas no deben llamar a Brevo (B=%d total=%d)", len(r.B.Calls()), r.fake.TotalCalls())
	}
	for _, a := range []string{"tienda-a", "tienda-b"} {
		if code, _ := r.get("/v1/accounts/" + a + "/brevo/templates"); code != 200 {
			t.Errorf("%s dejó de funcionar: %d", a, code)
		}
	}
	const kNew = "xkeysib-FAKE-REPUESTA-00000000000009"
	if err := os.WriteFile(filepath.Join(r.creds, "brevo_d"), []byte(kNew+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r.fake.Store(kNew).Add("D1", "s", false, "<html>d</html>")
	if code, _ := r.get("/v1/accounts/tienda-d/brevo/templates"); code != 200 {
		t.Errorf("tras reponer la credencial: %d", code)
	}
}

func TestMultiErroresUpstreamYRegistros(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>a</html>")
	r.A.SetFail("LIST", 500)
	r.A.SetFail("GET", 500)
	code, body := r.get("/v1/accounts/tienda-a/brevo/templates")
	if code != 502 {
		t.Fatalf("%d", code)
	}
	code2, body2 := r.get("/v1/accounts/tienda-a/brevo/templates/1")
	if code2 != 502 {
		t.Fatalf("%d", code2)
	}
	r.A.SetFail("LIST", 0)
	r.A.SetBadList(true)
	code3, body3 := r.get("/v1/accounts/tienda-a/brevo/templates")
	if code3 != 502 {
		t.Fatalf("JSON inválido -> %d", code3)
	}
	if !strings.Contains(r.logs.String(), "cuenta=tienda-a") {
		t.Errorf("el registro debe identificar la cuenta: %s", r.logs.String())
	}
	r.noLeak(body, body2, body3)
}

func TestMultiSinRutasDeEscrituraDirecta(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>actual</html>")
	payload := map[string]string{"templateName": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>nuevo</html>", "expectedSHA256": hashHTML("<html>actual</html>")}
	for _, rt := range [][2]string{
		{"POST", "/v1/accounts/tienda-a/brevo/templates"},
		{"PUT", "/v1/accounts/tienda-a/brevo/templates/1"},
		{"PATCH", "/v1/accounts/tienda-a/brevo/templates/1"},
		{"DELETE", "/v1/accounts/tienda-a/brevo/templates/1"},
		{"POST", "/v1/accounts/tienda-a/brevo/templates/1"},
		{"POST", "/v1/accounts"},
		{"PUT", "/v1/accounts/tienda-a"},
		{"POST", "/v1/accounts/tienda-b/brevo/smtp/email"},
		{"POST", "/brevo/templates"}, // sin legacy configurado
		{"PUT", "/brevo/templates/1"},
	} {
		code, _ := r.do(uAgent, rt[0], rt[1], payload)
		if code != 405 && code != 404 {
			t.Errorf("%s %s -> %d (debe estar ausente)", rt[0], rt[1], code)
		}
	}
	if r.fake.TotalCalls() != 0 || r.A.Tpl(1).HTML != "<html>actual</html>" {
		t.Fatalf("no debe haber llamadas a Brevo (%d)", r.fake.TotalCalls())
	}
}

func TestMultiSinCuentaPredeterminada(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>a</html>")
	for _, p := range []string{"/brevo/templates", "/brevo/templates/1", "/v1/accounts/brevo/templates", "/templates"} {
		if code, _ := r.get(p); code != 404 {
			t.Errorf("%s -> %d, quería 404", p, code)
		}
	}
	req, _ := http.NewRequest("GET", r.base(r.agentS, uAgent, false)+"/brevo/templates?account=tienda-a", nil)
	req.Header.Set("X-Account", "tienda-a")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 || r.fake.TotalCalls() != 0 {
		t.Fatalf("%d, llamadas=%d", resp.StatusCode, r.fake.TotalCalls())
	}
}

// ---------- compatibilidad v0.1 con catálogo: SOLO lectura ----------

const legacyToA = `,"legacy":{"alias":"tienda-a","writes":false}`

func TestLegacyLecturaSoloDeSuCuentaYBajoPolitica(t *testing.T) {
	r := newRig(t, rigOpts{legacy: legacyToA})
	r.A.Add("A1", "s", false, "<html>de-A</html>")
	r.B.Add("B1", "s", false, "<html>de-B</html>")
	code, body := r.get("/brevo/templates")
	if code != 200 || !strings.Contains(body, "A1") || strings.Contains(body, "B1") {
		t.Fatalf("legacy list: %d %s", code, body)
	}
	if code, body = r.get("/brevo/templates/1"); code != 200 || !strings.Contains(body, "de-A") {
		t.Fatalf("legacy get: %d %s", code, body)
	}
	// ?account= no cambia la cuenta
	if code, body = r.get("/brevo/templates?account=tienda-b"); code != 200 || strings.Contains(body, "B1") {
		t.Fatalf("%d %s", code, body)
	}
	// other-agent NO tiene permiso sobre la cuenta legacy (tienda-a): las rutas antiguas no son un atajo
	if code, body = r.do(uOther, "GET", "/brevo/templates", nil); code != 403 || !strings.Contains(body, "not_authorized") {
		t.Fatalf("other-agent legacy: %d %s", code, body)
	}
	if code, _ = r.do(uStranger, "GET", "/brevo/templates", nil); code != 403 {
		t.Fatalf("stranger legacy: %d", code)
	}
	if len(r.B.Calls()) != 0 {
		t.Fatalf("B no recibe llamadas por rutas legacy")
	}
}

func TestLegacyEscrituraDirectaRetiradaConCatalogo(t *testing.T) {
	r := newRig(t, rigOpts{legacy: legacyToA})
	r.A.Add("A1", "s", false, "<html>de-A</html>")
	body := map[string]string{"templateName": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>nueva</html>", "expectedSHA256": hashHTML("<html>de-A</html>")}
	for _, uid := range []uint32{uAgent, uOther, uStranger, uApprover} {
		for _, rt := range [][2]string{{"POST", "/brevo/templates"}, {"PUT", "/brevo/templates/1"}, {"POST", "/brevo/templates?account=tienda-b"}} {
			if code, b := r.do(uid, rt[0], rt[1], body); code != 410 || !strings.Contains(b, "direct_write_removed") {
				t.Errorf("uid %d %s %s -> %d %q", uid, rt[0], rt[1], code, b)
			}
		}
	}
	if r.fake.TotalCalls() != 0 || len(r.store.List(nil, "")) != 0 {
		t.Fatal("ni llamadas a Brevo ni operaciones creadas")
	}
	if ev, ok := r.findEvent("legacy_write", "denied"); !ok || ev.ErrorCode != "direct_write_removed" {
		t.Errorf("falta auditoría del intento")
	}
}

func TestLegacyCuentaDeshabilitadaOSinCredencial(t *testing.T) {
	// legacy→tienda-c (deshabilitada): claude-agent solo tiene templates.list sobre c
	r := newRig(t, rigOpts{legacy: `,"legacy":{"alias":"tienda-c","writes":false}`})
	if code, b := r.get("/brevo/templates"); code != 403 || !strings.Contains(b, "account_disabled") {
		t.Errorf("list: %d %q", code, b)
	}
	if code, b := r.get("/brevo/templates/1"); code != 403 || !strings.Contains(b, "not_authorized") {
		t.Errorf("get: %d %q", code, b)
	}
	r2 := newRig(t, rigOpts{legacy: `,"legacy":{"alias":"tienda-d","writes":false}`}) // sin credencial: 502 como v0.1
	if code, _ := r2.get("/brevo/templates"); code != 502 {
		t.Errorf("legacy sin credencial -> %d, quería 502 (comportamiento v0.1)", code)
	}
	if r.fake.TotalCalls()+r2.fake.TotalCalls() != 0 {
		t.Fatal("no debe llamar a Brevo")
	}
}

func TestLegacyNoUsaLaCredencialDeOtraCuenta(t *testing.T) {
	r := newRig(t, rigOpts{legacy: legacyToA})
	_ = os.WriteFile(filepath.Join(r.creds, "brevo_a"), []byte("basura"), 0600)
	if code, _ := r.get("/brevo/templates"); code != 502 {
		t.Errorf("-> %d", code)
	}
	if r.fake.TotalCalls() != 0 {
		t.Fatalf("hubo %d llamadas a Brevo", r.fake.TotalCalls())
	}
}
