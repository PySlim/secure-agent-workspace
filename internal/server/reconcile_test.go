package server

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/ops"
)

// F4: la conciliación no puede borrar una incertidumbre en silencio: exige evidencia, el
// servicio verifica en Brevo (solo lectura) y una declaración que contradice una
// comprobación concluyente no se puede forzar.

const evid = "comprobado en el panel de Brevo por el operador"

func recon(r *rig, uid uint32, id string, body map[string]any) (int, string) {
	return r.adm(uid, "POST", "/admin/v1/operations/"+id+"/reconcile", body)
}

// indeterminada crea una operación create indeterminada; applied indica si Brevo la aplicó.
func indeterminadaCreate(t *testing.T, r *rig, applied bool) string {
	t.Helper()
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(htmlMarca()))
	if applied {
		r.A.SetLose("POST", brevotest.Lose502)
	} else {
		r.A.SetFail("POST", 503) // Brevo falló sin aplicar
	}
	if code, b := r.approve(uApprover, id, r.hashOf(id)); code != 502 || r.state(id) != ops.Indeterminate {
		t.Fatalf("%d %s", code, b)
	}
	r.A.SetLose("POST", "")
	r.A.SetFail("POST", 0)
	return id
}

func TestConciliarExigeEvidencia(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, true)
	for _, ev := range []string{"", "corto", strings.Repeat("x", 501), "con clave xkeysib-ABCDEFG123456", "salto\nde línea valido"} {
		if code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": ev}); code != 400 || !strings.Contains(b, "evidence_required") {
			t.Fatalf("evidencia %q: %d %s", ev, code, b)
		}
	}
	if rec, _ := r.store.Get(id); rec.Reconciled != nil {
		t.Fatal("sin evidencia no se concilia")
	}
	// sin cuerpo con campos desconocidos tampoco
	if code, _ := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid, "forzar": true}); code != 400 {
		t.Fatalf("campo desconocido: %d", code)
	}
}

func TestConciliarContradiccionConLoRemotoSeRechazaSinForzar(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, true) // Brevo SÍ la creó
	// declarar «no se aplicó» contradice lo comprobado; ni siquiera --attest lo permite
	for _, attest := range []bool{false, true} {
		code, b := recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid, "attest": attest})
		if code != 409 || !strings.Contains(b, "evidence_conflict") {
			t.Fatalf("attest=%v: %d %s", attest, code, b)
		}
	}
	if code, _ := recon(r, uApprover, id, map[string]any{"resolution": "applied", "templateId": 999, "evidence": evid}); code != 409 {
		t.Fatalf("templateId no comprobado: %d", code)
	}
	if rec, _ := r.store.Get(id); rec.Reconciled != nil {
		t.Fatal("no debía conciliarse")
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody(htmlMarca())); code != 409 {
		t.Fatalf("sigue bloqueada: %d %s", code, b)
	}
	if ev, ok := r.findEvent("reconcile", "denied"); !ok || ev.ErrorCode != "evidence_conflict" || ev.OpID != id {
		t.Errorf("el intento contradictorio queda auditado: %+v", ev)
	}
	// la declaración correcta se acepta, verificada, con el id remoto
	code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid})
	rc := jm(t, b)["reconciliation"].(map[string]any)
	if code != 200 || rc["verification"] != "remote-verified" || rc["evidence"] != evid {
		t.Fatalf("%d %s", code, b)
	}
	rec, _ := r.store.Get(id)
	if rec.ResultID != 1 || rec.Reconciled.EvidenceSHA256 != ops.HashString(evid) || len(rec.Reconciled.RemoteIDs) != 1 {
		t.Fatalf("%+v", rec.Reconciled)
	}
	// la auditoría lleva el hash de la nota, no el texto
	ev, ok := r.findEvent("reconcile", "ok")
	if !ok || ev.Verification != "remote-verified" || ev.EvidenceSHA256 != ops.HashString(evid) || ev.Resolution != "applied" {
		t.Fatalf("%+v", ev)
	}
	if strings.Contains(r.audBuf.String(), evid) {
		t.Fatal("el texto de la evidencia no va a la auditoría")
	}
	// el agente ve la verificación pero no la nota
	code, b = r.do(uAgent, "GET", "/v1/operations/"+id, nil)
	if code != 200 || !strings.Contains(b, "remote-verified") || strings.Contains(b, evid) {
		t.Fatalf("%d %s", code, b)
	}
}

func TestConciliarNoAplicadaVerificada(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, false) // Brevo NO la creó
	if code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 409 || !strings.Contains(b, "evidence_conflict") {
		t.Fatalf("declarar aplicada sin que exista: %d %s", code, b)
	}
	code, b := recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid})
	if code != 200 || jm(t, b)["reconciliation"].(map[string]any)["verification"] != "remote-verified" {
		t.Fatalf("%d %s", code, b)
	}
}

func TestConciliarSinVerificacionExigeAttest(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, true)
	r.A.SetFail("LIST", 500) // Brevo no permite verificar
	code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid})
	if code != 503 || !strings.Contains(b, "verification_unavailable") {
		t.Fatalf("%d %s", code, b)
	}
	code, b = recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid, "attest": true})
	if code != 200 || jm(t, b)["reconciliation"].(map[string]any)["verification"] != "operator-attested" {
		t.Fatalf("%d %s", code, b)
	}
	if ev, ok := r.findEvent("reconcile", "ok"); !ok || ev.Verification != "operator-attested" {
		t.Fatalf("%+v", ev)
	}
}

func TestConciliarNoConcluyenteExigeAttest(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, false)
	r.A.Add("Nueva", "otro", false, "<html>otro contenido</html>") // mismo nombre, otro HTML
	code, b := recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid})
	if code != 503 || !strings.Contains(b, "no es concluyente") {
		t.Fatalf("%d %s", code, b)
	}
	if code, b = recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid, "attest": true}); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
}

func TestConciliarActualizacionComparaConAprobadoYBase(t *testing.T) {
	base := "<html>base</html>"
	mk := func(t *testing.T) (*rig, string, int) {
		r := newRig(t, rigOpts{})
		tid := r.A.Add("N", "S", false, base)
		_, _, id := r.prepare(uAgent, "tienda-a", updateBody(tid, htmlMarca(), hashHTML(base)))
		r.A.SetLose("PUT", brevotest.Lose502)
		if code, _ := r.approve(uApprover, id, r.hashOf(id)); code != 502 {
			t.Fatal(code)
		}
		r.A.SetLose("PUT", "")
		return r, id, tid
	}
	t.Run("aplicada", func(t *testing.T) { // el simulado aplicó el PUT: el remoto = HTML aprobado
		r, id, _ := mk(t)
		if code, _ := recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid, "attest": true}); code != 409 {
			t.Fatalf("contradicción: %d", code)
		}
		if code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 200 {
			t.Fatalf("%d %s", code, b)
		}
	})
	t.Run("sin cambios", func(t *testing.T) { // el remoto volvió a la base: no se aplicó
		r, id, tid := mk(t)
		r.A.SetHTML(tid, base)
		if code, _ := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 409 {
			t.Fatalf("contradicción: %d", code)
		}
		if code, b := recon(r, uApprover, id, map[string]any{"resolution": "not_applied", "evidence": evid}); code != 200 {
			t.Fatalf("%d %s", code, b)
		}
	})
	t.Run("editada por otra parte", func(t *testing.T) {
		r, id, tid := mk(t)
		r.A.SetHTML(tid, "<html>otra edición</html>")
		if code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 503 {
			t.Fatalf("no concluyente: %d %s", code, b)
		}
		if code, b := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid, "attest": true}); code != 200 {
			t.Fatalf("%d %s", code, b)
		}
	})
}

func TestConciliarSoloPorAprobadoresYNoModificaNada(t *testing.T) {
	r := newRig(t, rigOpts{})
	id := indeterminadaCreate(t, r, true)
	writes := r.A.Writes()
	if code, _ := recon(r, uApproverB, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 404 {
		t.Fatalf("aprobador sin permiso: %d", code)
	}
	recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid})
	if r.A.Writes() != writes {
		t.Fatal("conciliar no escribe en Brevo")
	}
	if code, _ := recon(r, uApprover, id, map[string]any{"resolution": "applied", "evidence": evid}); code != 409 {
		t.Fatalf("doble conciliación: %d", code)
	}
}
