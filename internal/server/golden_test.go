package server

// PRUEBA DE ORO del comportamiento externo de Brevo (F1 v0.3.0).
//
// Ejecuta un escenario guionado contra el servidor (canales de agente y administrativo,
// rutas legacy, lecturas, preparación, aprobación, indeterminado, conciliación, límites,
// fallo de auditoría) y registra una transcripción: peticiones, códigos, cuerpos JSON,
// archivos persistidos en operations/, líneas de auditoría, líneas de registro y llamadas
// salientes a Brevo. La referencia (testdata/golden/server.golden) se capturó con el código
// de v0.2.0 (commit ae9c07b) ANTES de refactorizar; cualquier diferencia es una regresión.
//
// Normalización (única): los identificadores de operación (32 hex, aleatorios) se
// sustituyen por OP#n según su orden de aparición. Reloj, PIDs y UIDs son deterministas.
// GOLDEN_UPDATE=1 regenera la referencia (solo se hizo sobre ae9c07b).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/brevotest"
)

var hex32 = regexp.MustCompile(`\b[0-9a-f]{32}\b`)

type transcript struct {
	t *testing.T
	b strings.Builder
}

func (tr *transcript) f(format string, a ...any) { fmt.Fprintf(&tr.b, format, a...) }

func (tr *transcript) step(name string, code int, body string, req string) {
	tr.f("### %s\n> %s\n< %d\n< %s\n\n", name, req, code, strings.TrimSpace(body))
}

func (tr *transcript) normalized() string {
	seen := map[string]int{}
	return hex32.ReplaceAllStringFunc(tr.b.String(), func(s string) string {
		if _, ok := seen[s]; !ok {
			seen[s] = len(seen) + 1
		}
		return fmt.Sprintf("OP#%d", seen[s])
	})
}

func (tr *transcript) dump(title string, r *rig) {
	tr.f("=== %s: archivos de operations/ ===\n", title)
	if r.stateDr != "" {
		ents, _ := os.ReadDir(r.stateDr)
		names := []string{}
		for _, e := range ents {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		// el orden de los nombres depende del ID aleatorio: se ordena por contenido normalizado
		var blobs []string
		for _, n := range names {
			b, _ := os.ReadFile(filepath.Join(r.stateDr, n))
			fi, _ := os.Stat(filepath.Join(r.stateDr, n))
			blobs = append(blobs, fmt.Sprintf("[%s perm=%o] %s", filepath.Ext(n), fi.Mode().Perm(), strings.TrimSpace(string(b))))
		}
		sort.Slice(blobs, func(i, j int) bool {
			return hex32.ReplaceAllString(blobs[i], "X") < hex32.ReplaceAllString(blobs[j], "X")
		})
		for _, b := range blobs {
			tr.f("%s\n", b)
		}
	}
	tr.f("=== %s: auditoría ===\n%s", title, r.audBuf.String())
	tr.f("=== %s: registro ===\n%s", title, r.logs.String())
	for _, s := range []struct {
		n string
		s *brevotest.Store
	}{{"A", r.A}, {"B", r.B}} {
		tr.f("=== %s: llamadas salientes a Brevo (cuenta %s) ===\n", title, s.n)
		for _, c := range s.s.Calls() {
			key := "KEY-" + s.n
			if c.APIKey != s.s.Key {
				key = "KEY-DESCONOCIDA"
			}
			tr.f("%s %s?%s key=%s accept=%s ct=%s body=%s\n", c.Method, c.Path, c.Query, key, c.Accept, c.ContentType, c.Body)
		}
	}
	tr.f("=== %s: llamadas con clave desconocida: %d ===\n\n", title, len(r.fake.UnknownCalls()))
}

func TestGoldenBrevoServidor(t *testing.T) {
	tr := &transcript{t: t}
	r := newRig(t, rigOpts{legacy: `,"legacy":{"alias":"tienda-a","writes":false}`})
	r.A.Add("Plantilla A1", "Asunto A1", false, "<html>a1 {{ params.x }}\r\n</html>\n")
	r.A.Add("Plantilla A2 activa", "Asunto A2", true, "<html>a2</html>")
	r.B.Add("Plantilla B1", "Asunto B1", false, "<html>b1</html>")

	tick := func() { r.clk.Advance(time.Second) }
	agent := func(name string, uid uint32, method, path string, body any) (int, string) {
		tick()
		code, out := r.do(uid, method, path, body)
		tr.step(name, code, out, fmt.Sprintf("agente uid=%d %s %s body=%v", uid, method, path, body))
		return code, out
	}
	admin := func(name string, uid uint32, method, path string, body any) (int, string) {
		tick()
		code, out := r.adm(uid, method, path, body)
		tr.step(name, code, out, fmt.Sprintf("admin uid=%d %s %s body=%v", uid, method, path, body))
		return code, out
	}

	// --- rutas, identidad y lecturas ---
	agent("health", uAgent, "GET", "/health", nil)
	agent("ruta inexistente", uAgent, "GET", "/v1/nada", nil)
	agent("cuentas del agente", uAgent, "GET", "/v1/accounts", nil)
	agent("cuentas de un desconocido", uStranger, "GET", "/v1/accounts", nil)
	agent("cuentas de un aprobador en canal del agente", uApprover, "GET", "/v1/accounts", nil)
	agent("lista a", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	agent("get a1", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/1", nil)
	agent("get a2 activa", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/2", nil)
	agent("get inexistente", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/99", nil)
	agent("get id inválido", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/abc", nil)
	agent("lista b", uAgent, "GET", "/v1/accounts/tienda-b/brevo/templates", nil)
	agent("lista c (solo list, cuenta deshabilitada)", uAgent, "GET", "/v1/accounts/tienda-c/brevo/templates", nil)
	agent("get c (sin permiso)", uAgent, "GET", "/v1/accounts/tienda-c/brevo/templates/1", nil)
	agent("lista d (credencial ausente)", uAgent, "GET", "/v1/accounts/tienda-d/brevo/templates", nil)
	agent("lista e (credencial inválida)", uAgent, "GET", "/v1/accounts/tienda-e/brevo/templates", nil)
	agent("lista f (symlink)", uAgent, "GET", "/v1/accounts/tienda-f/brevo/templates", nil)
	agent("cuenta inexistente", uAgent, "GET", "/v1/accounts/nadie/brevo/templates", nil)
	agent("alias inválido", uAgent, "GET", "/v1/accounts/NO_VALIDO/brevo/templates", nil)
	agent("otro agente sin permiso en a", uOther, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	agent("otro agente en b", uOther, "GET", "/v1/accounts/tienda-b/brevo/templates", nil)

	// --- legacy ---
	agent("legacy lista", uAgent, "GET", "/brevo/templates", nil)
	agent("legacy get", uAgent, "GET", "/brevo/templates/1", nil)
	agent("legacy POST", uAgent, "POST", "/brevo/templates", map[string]string{"x": "y"})
	agent("legacy PUT", uAgent, "PUT", "/brevo/templates/1", map[string]string{"x": "y"})

	// --- preparación ---
	agent("preparar sin permiso (otro agente en a)", uOther, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>x</html>"))
	agent("preparar create en b (agente sin create)", uAgent, "POST", "/v1/accounts/tienda-b/operations", createBody("<html>x</html>"))
	agent("preparar kind inválido", uAgent, "POST", "/v1/accounts/tienda-a/operations", map[string]string{"kind": "delete"})
	agent("preparar JSON con campo desconocido", uAgent, "POST", "/v1/accounts/tienda-a/operations", `{"kind":"create","zzz":1}`)
	agent("preparar create sin nombre", uAgent, "POST", "/v1/accounts/tienda-a/operations", map[string]string{"kind": "create", "htmlContent": "<html>contenido largo</html>"})
	agent("preparar HTML corto", uAgent, "POST", "/v1/accounts/tienda-a/operations", createBody("<p>x</p>"))
	agent("preparar update base obsoleta", uAgent, "POST", "/v1/accounts/tienda-a/operations", updateBody(1, "<html>nuevo</html>", strings.Repeat("0", 64)))
	agent("preparar update sin hash", uAgent, "POST", "/v1/accounts/tienda-a/operations", map[string]any{"kind": "update", "templateId": 1, "htmlContent": "<html>nuevo</html>"})
	_, g1 := r.get("/v1/accounts/tienda-a/brevo/templates/1")
	base1, _ := jm(t, g1)["sha256"].(string)
	_, g2 := r.get("/v1/accounts/tienda-a/brevo/templates/2")
	base2, _ := jm(t, g2)["sha256"].(string)
	agent("preparar update de plantilla activa", uAgent, "POST", "/v1/accounts/tienda-a/operations", updateBody(2, "<html>nuevo2</html>", base2))

	html := "<!DOCTYPE html>\r\n<body>{{ params.n }} {% if a %}b{% endif %} ñ 日本 €</body>\n\n"
	_, _, idCreate := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody(html))
		tr.step("preparar create", c, b, "agente prepare create tienda-a")
		return c, b, id
	}()
	_, _, idUpdate := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", updateBody(1, "<html>a1 v2 {{ params.x }}</html>", base1))
		tr.step("preparar update", c, b, "agente prepare update tienda-a/1")
		return c, b, id
	}()
	_, _, idCancel := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>para cancelar</html>"))
		tr.step("preparar para cancelar", c, b, "agente prepare create")
		return c, b, id
	}()
	_, _, idReject := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>para rechazar</html>"))
		tr.step("preparar para rechazar", c, b, "agente prepare create")
		return c, b, id
	}()

	// --- consultas de operaciones ---
	agent("mis operaciones", uAgent, "GET", "/v1/operations", nil)
	agent("estado de create", uAgent, "GET", "/v1/operations/"+idCreate, nil)
	agent("operación de otro agente", uOther, "GET", "/v1/operations/"+idCreate, nil)
	agent("id de operación inválido", uAgent, "GET", "/v1/operations/zz", nil)
	agent("cancelar", uAgent, "POST", "/v1/operations/"+idCancel+"/cancel", nil)
	agent("cancelar otra vez", uAgent, "POST", "/v1/operations/"+idCancel+"/cancel", nil)
	agent("el agente no ve el contenido", uAgent, "GET", "/v1/operations/"+idCreate+"/content", nil)

	// --- canal administrativo ---
	admin("admin: el agente no es aprobador", uAgent, "GET", "/admin/v1/operations", nil)
	admin("admin: desconocido", uStranger, "GET", "/admin/v1/operations", nil)
	admin("admin: lista", uApprover, "GET", "/admin/v1/operations", nil)
	admin("admin: show create", uApprover, "GET", "/admin/v1/operations/"+idCreate, nil)
	admin("admin: contenido create", uApprover, "GET", "/admin/v1/operations/"+idCreate+"/content", nil)
	admin("admin: aprobador de solo b no ve la operación de a", uApproverB, "GET", "/admin/v1/operations/"+idCreate, nil)
	admin("admin: rechazar", uApprover, "POST", "/admin/v1/operations/"+idReject+"/reject", nil)
	admin("admin: aprobar con hash incorrecto", uApprover, "POST", "/admin/v1/operations/"+idCreate+"/approve", map[string]string{"payloadSHA256": strings.Repeat("a", 64)})
	admin("admin: aprobar sin hash", uApprover, "POST", "/admin/v1/operations/"+idCreate+"/approve", map[string]string{})
	admin("admin: aprobar de b sin permiso en a", uApproverB, "POST", "/admin/v1/operations/"+idCreate+"/approve", map[string]string{"payloadSHA256": r.hashOf(idCreate)})
	admin("admin: aprobar create", uApprover, "POST", "/admin/v1/operations/"+idCreate+"/approve", map[string]string{"payloadSHA256": r.hashOf(idCreate)})
	admin("admin: aprobar create otra vez (uso único)", uApprover, "POST", "/admin/v1/operations/"+idCreate+"/approve", map[string]string{"payloadSHA256": r.hashOf(idCreate)})
	// la plantilla remota cambia tras preparar el update → stale
	r.A.SetHTML(1, "<html>cambiado fuera</html>")
	admin("admin: aprobar update con base remota cambiada (stale)", uApprover, "POST", "/admin/v1/operations/"+idUpdate+"/approve", map[string]string{"payloadSHA256": r.hashOf(idUpdate)})
	r.A.SetHTML(1, "<html>a1 {{ params.x }}\r\n</html>\n")
	_, g1 = r.get("/v1/accounts/tienda-a/brevo/templates/1")
	base1, _ = jm(t, g1)["sha256"].(string)
	_, _, idUpdate2 := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", updateBody(1, "<html>a1 v2 {{ params.x }}</html>", base1))
		tr.step("preparar update (2.º)", c, b, "agente prepare update tienda-a/1")
		return c, b, id
	}()
	admin("admin: aprobar update", uApprover, "POST", "/admin/v1/operations/"+idUpdate2+"/approve", map[string]string{"payloadSHA256": r.hashOf(idUpdate2)})
	agent("estado de create tras ejecutar", uAgent, "GET", "/v1/operations/"+idCreate, nil)
	agent("lista tras ejecutar", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	agent("get de la plantilla creada", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/3", nil)
	admin("admin: lista final", uApprover, "GET", "/admin/v1/operations", nil)

	// --- expiración ---
	_, _, idExp := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>expirará</html>"))
		tr.step("preparar para expirar", c, b, "agente prepare create")
		return c, b, id
	}()
	hExp := r.hashOf(idExp)
	r.clk.Advance(16 * time.Minute)
	admin("admin: aprobar expirada", uApprover, "POST", "/admin/v1/operations/"+idExp+"/approve", map[string]string{"payloadSHA256": hExp})

	// --- resultado indeterminado, bloqueo y conciliación ---
	_, _, idInd := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>indeterminada</html>"))
		tr.step("preparar (será indeterminada)", c, b, "agente prepare create")
		return c, b, id
	}()
	r.A.SetLose("POST", brevotest.Lose502)
	admin("admin: aprobar con respuesta perdida (indeterminate)", uApprover, "POST", "/admin/v1/operations/"+idInd+"/approve", map[string]string{"payloadSHA256": r.hashOf(idInd)})
	r.A.SetLose("POST", "")
	agent("estado indeterminada", uAgent, "GET", "/v1/operations/"+idInd, nil)
	agent("preparar equivalente bloqueado", uAgent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>indeterminada</html>"))
	admin("admin: aprobar indeterminada otra vez", uApprover, "POST", "/admin/v1/operations/"+idInd+"/approve", map[string]string{"payloadSHA256": r.hashOf(idInd)})
	admin("admin: conciliar sin evidencia", uApprover, "POST", "/admin/v1/operations/"+idInd+"/reconcile", map[string]any{"resolution": "applied"})
	admin("admin: conciliar applied", uApprover, "POST", "/admin/v1/operations/"+idInd+"/reconcile", map[string]any{"resolution": "applied", "templateId": 4, "evidence": "plantilla 4 verificada en el panel de Brevo", "attest": true})
	admin("admin: conciliar otra vez", uApprover, "POST", "/admin/v1/operations/"+idInd+"/reconcile", map[string]any{"resolution": "not_applied", "evidence": "segunda conciliación no válida", "attest": true})
	agent("preparar equivalente tras conciliar", uAgent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>indeterminada</html>"))

	// --- fallo definitivo 4xx de Brevo ---
	_, _, idF := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>fallará</html>"))
		tr.step("preparar (fallará con 4xx)", c, b, "agente prepare create")
		return c, b, id
	}()
	r.A.SetFail("POST", 400)
	admin("admin: aprobar con 400 de Brevo (failed)", uApprover, "POST", "/admin/v1/operations/"+idF+"/approve", map[string]string{"payloadSHA256": r.hashOf(idF)})
	r.A.SetFail("POST", 0)

	// --- reinicio: lo pendiente se conserva; lo ejecutado/indeterminado nunca se reintenta ---
	_, _, idP := func() (int, string, string) {
		tick()
		c, b, id := r.prepare(uAgent, "tienda-a", createBody("<html>pendiente tras reinicio</html>"))
		tr.step("preparar (sobrevive al reinicio)", c, b, "agente prepare create")
		return c, b, id
	}()
	tr.dump("servidor 1", r)
	if d := os.Getenv("GOLDEN_FIXTURE_DIR"); d != "" { // exporta los registros reales (solo para generar fixtures de compatibilidad)
		_ = os.MkdirAll(d, 0700)
		ents, _ := os.ReadDir(r.stateDr)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(r.stateDr, e.Name()))
			_ = os.WriteFile(filepath.Join(d, e.Name()), b, 0600)
		}
	}

	r2 := r.restart(rigOpts{legacy: `,"legacy":{"alias":"tienda-a","writes":false}`})
	code, out := r2.do(uAgent, "GET", "/v1/operations", nil)
	tr.step("tras reinicio: mis operaciones", code, out, "agente GET /v1/operations")
	code, out = r2.adm(uApprover, "POST", "/admin/v1/operations/"+idP+"/approve", map[string]string{"payloadSHA256": r2.hashOf(idP)})
	tr.step("tras reinicio: aprobar pendiente", code, out, "admin approve")
	tr.dump("servidor 2 (tras reinicio)", r2)

	// --- escrituras deshabilitadas / fallo de auditoría ---
	r3 := newRig(t, rigOpts{noAdmin: true})
	code, out = r3.do(uAgent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>sin canal admin</html>"))
	tr.step("sin canal administrativo: preparar", code, out, "agente prepare create")
	r4 := newRig(t, rigOpts{failAudit: &failingSink{after: -1}})
	code, out = r4.do(uAgent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>auditoría rota</html>"))
	tr.step("auditoría caída: preparar", code, out, "agente prepare create")
	code, out = r4.do(uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	tr.step("auditoría caída: lectura", code, out, "agente GET lista")
	tr.dump("auditoría caída", r4)

	got := tr.normalized()
	path := filepath.Join("testdata", "golden", "server.golden")
	if os.Getenv("GOLDEN_UPDATE") == "1" {
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatal(err)
		}
		t.Logf("referencia escrita: %s (%d bytes)", path, len(got))
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		_ = os.WriteFile(path+".actual", []byte(got), 0644)
		t.Fatalf("la transcripción difiere de la referencia de v0.2.0 (ver %s.actual)", path)
	}
}
