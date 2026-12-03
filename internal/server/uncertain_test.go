package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/ops"
)

// H-1: una escritura que Brevo APLICÓ pero cuya respuesta se perdió (o fue 5xx) no es un
// fallo confirmado: es INDETERMINADA, no se reintenta, bloquea equivalentes y conserva
// evidencia para conciliar, sin claves ni HTML.

const marcaHTML = "SENTINELA-HTML-H1"

func htmlMarca() string { return "<html>" + marcaHTML + "</html>" }

// sinContenidoEnDisco comprueba que ningún archivo del almacén conserve el HTML.
func sinContenidoEnDisco(t *testing.T, r *rig) {
	t.Helper()
	ents, _ := os.ReadDir(r.stateDr)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(r.stateDr, e.Name()))
		if strings.Contains(string(b), marcaHTML) {
			t.Fatalf("el HTML sigue en disco: %s", e.Name())
		}
	}
}

func TestCreacionAplicadaConRespuestaPerdidaEsIndeterminada(t *testing.T) {
	casos := []struct {
		modo, codigo string
		http         int
	}{
		{brevotest.LoseDrop, "brevo_uncertain_transport", 0},
		{brevotest.Lose502, "brevo_uncertain_http_502", 502},
		{brevotest.Lose500, "brevo_uncertain_http_500", 500},
		{brevotest.LoseHang, "brevo_uncertain_transport", 0}, // tiempo agotado del cliente
		{brevotest.LoseNoID, "brevo_uncertain_no_id", 201},
		{brevotest.LoseGarble, "brevo_uncertain_no_id", 201},
		{brevotest.LoseBody, "brevo_uncertain_read_body", 201},
	}
	for _, c := range casos {
		t.Run(c.modo, func(t *testing.T) {
			fake := brevotest.New(t)
			cl := fake.Client()
			cl.HTTP.Timeout = 300 * time.Millisecond
			r := newRig(t, rigOpts{fake: fake, client: cl})
			_, _, id := r.prepare(uAgent, "tienda-a", createBody(htmlMarca()))
			h := r.hashOf(id)
			r.A.SetLose("POST", c.modo) // Brevo CREA la plantilla y la respuesta se pierde
			code, body := r.approve(uApprover, id, h)
			m := jm(t, body)
			if code != 502 || m["state"] != "indeterminate" || m["errorCode"] != c.codigo || m["reconcileRequired"] != true {
				t.Fatalf("%d %s", code, body)
			}
			if c.http != 0 && int(m["remoteHttp"].(float64)) != c.http {
				t.Fatalf("evidencia remoteHttp: %v", m["remoteHttp"])
			}
			if r.A.Writes() != 1 {
				t.Fatalf("Brevo aplicó %d escrituras, quería 1", r.A.Writes())
			}
			// nunca se reintenta, ni solo ni reaprobando
			r.A.SetLose("POST", "")
			if code, _ = r.approve(uApprover, id, h); code != 409 || r.A.Writes() != 1 {
				t.Fatalf("reaprobar: %d, escrituras %d", code, r.A.Writes())
			}
			// evidencia conservada: destino, hashes, aprobador; contenido purgado
			rec, _ := r.store.Get(id)
			if rec.State != ops.Indeterminate || rec.Payload != nil || rec.Target == nil || rec.Target.Name != "Nueva" ||
				rec.PayloadSHA256 != h || rec.HTMLSHA256 == "" || rec.Approver == nil || rec.FinishedAt == nil || rec.AccountID != "acct-a" {
				t.Fatalf("evidencia insuficiente: %+v", rec)
			}
			sinContenidoEnDisco(t, r)
			if ev, ok := r.findEvent("execute", "error"); !ok || ev.State != "indeterminate" || ev.ErrorCode != c.codigo || ev.OpID != id {
				t.Errorf("auditoría: %+v", ev)
			}
			r.noLeak(body, marcaHTML)
			if strings.Contains(r.logs.String()+r.audBuf.String(), marcaHTML) {
				t.Fatal("HTML en registros")
			}
			// el agente ve el estado y que requiere conciliación, no el contenido
			code, b := r.do(uAgent, "GET", "/v1/operations/"+id, nil)
			if code != 200 || jm(t, b)["reconcileRequired"] != true || strings.Contains(b, marcaHTML) {
				t.Fatalf("%d %s", code, b)
			}
			// una operación EQUIVALENTE queda bloqueada (también tras reiniciar y tras la retención)
			if code, b, _ := r.prepare(uAgent, "tienda-a", createBody(htmlMarca())); code != 409 || !strings.Contains(b, "reconciliation_required") {
				t.Fatalf("equivalente: %d %s", code, b)
			}
			r.clk.Advance(1000 * time.Hour)
			r2 := r.restart(rigOpts{})
			if code, b, _ := r2.prepare(uAgent, "tienda-a", createBody(htmlMarca())); code != 409 || !strings.Contains(b, "reconciliation_required") {
				t.Fatalf("tras reinicio y retención: %d %s", code, b)
			}
			if _, err := r2.store.Get(id); err != nil {
				t.Fatalf("la indeterminada sin conciliar no se descarta: %v", err)
			}
			// una operación NO equivalente (otro nombre / otra cuenta) sí se admite
			otra := createBody("<html>otra</html>")
			otra["name"] = "Distinta"
			if code, b, _ := r2.prepare(uAgent, "tienda-a", otra); code != 202 {
				t.Fatalf("no equivalente: %d %s", code, b)
			}
			// el agente NO puede conciliar; un aprobador sin permiso sobre la cuenta tampoco
			if code, _ := r2.do(uAgent, "POST", "/v1/operations/"+id+"/reconcile", map[string]any{"resolution": "not_applied", "evidence": "x-evidencia-larga"}); code != 404 && code != 405 {
				t.Fatalf("el agente no tiene ruta de conciliación: %d", code)
			}
			if code, _ := r2.adm(uApproverB, "POST", "/admin/v1/operations/"+id+"/reconcile", map[string]any{"resolution": "not_applied", "evidence": "comprobado en el panel de Brevo por el operador"}); code != 404 {
				t.Fatalf("aprobador sin permiso: %d", code)
			}
			if code, _ := r2.adm(uApprover, "POST", "/admin/v1/operations/"+id+"/reconcile", map[string]any{"resolution": "quizas", "evidence": "comprobado en el panel de Brevo por el operador"}); code != 400 {
				t.Fatalf("resolución inválida: %d", code)
			}
			code, b = r2.adm(uApprover, "POST", "/admin/v1/operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "templateId": 1, "evidence": "comprobado en el panel de Brevo por el operador"})
			if code != 200 || jm(t, b)["reconcileRequired"] != false {
				t.Fatalf("conciliar: %d %s", code, b)
			}
			if code, _ = r2.adm(uApprover, "POST", "/admin/v1/operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "comprobado en el panel de Brevo por el operador"}); code != 409 {
				t.Fatalf("doble conciliación: %d", code)
			}
			if ev, ok := r2.findEvent("reconcile", "ok"); !ok || ev.OpID != id {
				t.Errorf("auditoría de conciliación: %+v", ev)
			}
			// conciliada: ya se puede preparar de nuevo (decisión consciente del operador)
			if code, b, _ := r2.prepare(uAgent, "tienda-a", createBody(htmlMarca())); code != 202 {
				t.Fatalf("tras conciliar: %d %s", code, b)
			}
		})
	}
}

func TestActualizacionAplicadaConRespuestaPerdidaEsIndeterminada(t *testing.T) {
	r := newRig(t, rigOpts{})
	base := "<html>base</html>"
	t1 := r.A.Add("N1", "S", false, base)
	t2 := r.A.Add("N2", "S", false, base)
	_, _, id := r.prepare(uAgent, "tienda-a", updateBody(t1, htmlMarca(), hashHTML(base)))
	h := r.hashOf(id)
	r.A.SetLose("PUT", brevotest.Lose502)
	code, body := r.approve(uApprover, id, h)
	if code != 502 || jm(t, body)["state"] != "indeterminate" || jm(t, body)["errorCode"] != "brevo_uncertain_http_502" {
		t.Fatalf("%d %s", code, body)
	}
	if r.A.Tpl(t1).HTML != htmlMarca() {
		t.Fatal("el simulado debía haber aplicado el cambio")
	}
	r.A.SetLose("PUT", "")
	if code, _ = r.approve(uApprover, id, h); code != 409 || r.A.Writes() != 1 {
		t.Fatalf("no se reintenta: %d %d", code, r.A.Writes())
	}
	// misma plantilla: bloqueada (aunque la base haya cambiado, hay que conciliar primero)
	if code, b, _ := r.prepare(uAgent, "tienda-a", updateBody(t1, "<html>x2</html>", hashHTML(htmlMarca()))); code != 409 || !strings.Contains(b, "reconciliation_required") {
		t.Fatalf("misma plantilla: %d %s", code, b)
	}
	// otra plantilla: permitida
	if code, b, _ := r.prepare(uAgent, "tienda-a", updateBody(t2, "<html>x</html>", hashHTML(base))); code != 202 {
		t.Fatalf("otra plantilla: %d %s", code, b)
	}
	rec, _ := r.store.Get(id)
	if rec.TemplateID != t1 || rec.Target == nil || rec.RemoteHTTP != 502 {
		t.Fatalf("evidencia: %+v", rec)
	}
	sinContenidoEnDisco(t, r)
	r.noLeak(body)
}

func TestErroresPreviosAlEnvioSiSonFallosConfirmados(t *testing.T) {
	// 4xx (salvo 408) = Brevo rechazó: failed. Lectura previa fallida (aunque sea 5xx) = no se
	// escribió nada: failed. 408 y 5xx de ESCRITURA = indeterminate.
	for _, c := range []struct {
		st    int
		want  ops.State
		write bool
	}{{400, ops.Failed, true}, {401, ops.Failed, true}, {404, ops.Failed, true}, {429, ops.Failed, true}, {408, ops.Indeterminate, true}, {503, ops.Indeterminate, true}} {
		r := newRig(t, rigOpts{})
		_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
		r.A.SetFail("POST", c.st)
		code, body := r.approve(uApprover, id, r.hashOf(id))
		if code != 502 || ops.State(jm(t, body)["state"].(string)) != c.want {
			t.Errorf("POST %d: %d %s", c.st, code, body)
		}
	}
}

func TestStoreConciliacionYRetencion(t *testing.T) {
	clk := newClock()
	dir := filepath.Join(t.TempDir(), "operations")
	lim := ops.Limits{TTL: time.Hour, MaxPendingPerUID: 5, MaxPendingTotal: 10, PreparePerMinute: 10, Retention: time.Hour, MaxPendingBytes: 1 << 20}
	s, err := ops.Open(dir, lim, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	p := ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "Nombre", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>hola</html>"}
	rec, _ := s.New(ops.Requester{Name: "x", UID: 1}, p, 0)
	if _, err := s.Begin(rec.ID, ops.Approver{Name: "ap", UID: 2}, rec.PayloadSHA256); err != nil {
		t.Fatal(err)
	}
	// caída durante la ejecución → tras reabrir: indeterminate con destino conservado
	s2, err := ops.Open(dir, lim, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := s2.Get(rec.ID)
	if got.State != ops.Indeterminate || got.ErrorCode != "interrupted_during_execution" || got.Target == nil || got.Target.Name != "Nombre" || got.Payload != nil {
		t.Fatalf("%+v", got)
	}
	if _, ok := s2.Blocking("acct-a", ops.Create, " nombre ", 0); !ok {
		t.Fatal("debe bloquear equivalentes (sin distinguir mayúsculas ni espacios)")
	}
	if _, ok := s2.Blocking("acct-b", ops.Create, "Nombre", 0); ok {
		t.Fatal("otra cuenta no es equivalente")
	}
	if _, ok := s2.Blocking("acct-a", ops.Update, "Nombre", 5); ok {
		t.Fatal("otra operación no es equivalente")
	}
	clk.Advance(100 * time.Hour)
	s2.Sweep()
	if _, err := s2.Get(rec.ID); err != nil {
		t.Fatal("no se descarta sin conciliar")
	}
	if _, err := s2.Reconcile(rec.ID, ops.Approver{Name: "ap", UID: 2}, ops.ReconcileInfo{Resolution: "x", Verification: ops.VerifAttested, Evidence: "evidencia suficiente"}); err != ops.ErrBadResolution {
		t.Fatalf("%v", err)
	}
	if _, err := s2.Reconcile(rec.ID, ops.Approver{Name: "ap", UID: 2}, ops.ReconcileInfo{Resolution: ops.ResNotApplied, Verification: ops.VerifAttested, Evidence: "corto"}); err != ops.ErrBadEvidence {
		t.Fatalf("sin evidencia suficiente no se concilia: %v", err)
	}
	if _, err := s2.Reconcile(rec.ID, ops.Approver{Name: "ap", UID: 2}, ops.ReconcileInfo{Resolution: ops.ResNotApplied, Verification: ops.VerifAttested, Evidence: "comprobado en el panel de Brevo"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Blocking("acct-a", ops.Create, "Nombre", 0); ok {
		t.Fatal("conciliada: ya no bloquea")
	}
	clk.Advance(100 * time.Hour)
	s2.Sweep() // conciliada y vieja: ahora sí se retira
	if _, err := s2.Get(rec.ID); err == nil {
		t.Fatal("la conciliada vieja debía retirarse")
	}
}
