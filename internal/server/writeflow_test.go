package server

// Flujo de escritura en dos etapas: preparar (agente) → aprobar (canal administrativo).
// Brevo simulado; ninguna escritura real.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/ops"
)

const secretHTML = "<html>SECRETO-HTML-XYZ {{ params.n }} ñ 日本\r\n</html>\n"

func createBody(html string) map[string]string {
	return map[string]string{"kind": "create", "name": "Nueva", "subject": "Asunto", "senderEmail": "a@b.test", "senderName": "Rem", "htmlContent": html}
}

func updateBody(id int, html, base string) map[string]any {
	return map[string]any{"kind": "update", "templateId": id, "htmlContent": html, "expectedSHA256": base}
}

// prepare como `uid` en `alias`; devuelve código, cuerpo y opId (si 202).
func (r *rig) prepare(uid uint32, alias string, body any) (int, string, string) {
	r.t.Helper()
	code, b := r.do(uid, "POST", "/v1/accounts/"+alias+"/operations", body)
	id := ""
	if code == 202 {
		id, _ = jm(r.t, b)["opId"].(string)
	}
	return code, b, id
}

func (r *rig) approve(uid uint32, id, hash string) (int, string) {
	r.t.Helper()
	return r.adm(uid, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": hash})
}

func (r *rig) hashOf(id string) string {
	r.t.Helper()
	rec, err := r.store.Get(id)
	if err != nil {
		r.t.Fatal(err)
	}
	return rec.PayloadSHA256
}

func (r *rig) state(id string) ops.State {
	r.t.Helper()
	rec, err := r.store.Get(id)
	if err != nil {
		r.t.Fatal(err)
	}
	return rec.State
}

func TestPrepararNoEscribeYGuardaOperacionInmutable(t *testing.T) {
	r := newRig(t, rigOpts{})
	code, body, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	if code != 202 {
		t.Fatalf("%d %s", code, body)
	}
	j := jm(t, body)
	want := ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "Nueva", Subject: "Asunto", SenderEmail: "a@b.test", SenderName: "Rem", HTML: secretHTML}
	if j["state"] != "pending" || j["requiresApproval"] != true || j["payloadSHA256"] != want.Hash() || j["htmlSHA256"] != hashHTML(secretHTML) {
		t.Fatalf("respuesta inesperada: %s", body)
	}
	if len(id) != 32 {
		t.Fatalf("ID no predecible de 128 bits esperado: %q", id)
	}
	if strings.Contains(body, "SECRETO-HTML") {
		t.Fatal("la respuesta al agente no debe devolver el contenido")
	}
	if r.A.Writes() != 0 || len(r.A.Calls()) != 0 {
		t.Fatalf("preparar no debe tocar Brevo (llamadas=%d)", len(r.A.Calls()))
	}
	rec, _ := r.store.Get(id)
	if rec.State != ops.Pending || rec.Requester.UID != uAgent || rec.Requester.Name != "claude-agent" || rec.AccountID != "acct-a" || rec.Payload == nil || rec.Payload.HTML != secretHTML {
		t.Fatalf("%+v", rec)
	}
	if rec.ExpiresAt.Sub(rec.CreatedAt) != 15*time.Minute {
		t.Errorf("TTL por defecto de 15 min: %v", rec.ExpiresAt.Sub(rec.CreatedAt))
	}
	fi, err := os.Stat(filepath.Join(r.stateDr, id+".json"))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("archivo de la operación: %v %v", err, fi)
	}
	if st, _ := os.Stat(r.stateDr); st.Mode().Perm() != 0700 {
		t.Errorf("directorio %v", st.Mode().Perm())
	}
	ev, ok := r.findEvent("prepare", "ok")
	if !ok || ev.RequesterName != "claude-agent" || *ev.RequesterUID != uAgent || ev.AccountAlias != "tienda-a" || ev.AccountID != "acct-a" ||
		ev.Operation != "templates.create" || ev.OpID != id || ev.PayloadSHA256 != want.Hash() || ev.State != "pending" || ev.Time.IsZero() {
		t.Fatalf("auditoría de prepare: %+v", ev)
	}
	r.noLeak(body)
}

func TestAprobarCrearEjecutaExactamenteLoPreparado(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	code, body := r.approve(uApprover, id, r.hashOf(id))
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	j := jm(t, body)
	if j["state"] != "executed" || j["executed"] != true || j["resultTemplateId"].(float64) != 1 || j["approvedBy"] != "op-admin" {
		t.Fatalf("%s", body)
	}
	posts := r.A.CallsOf("POST")
	if len(posts) != 1 || r.A.Writes() != 1 || len(r.B.Calls()) != 0 {
		t.Fatalf("debe haber exactamente 1 POST en la cuenta A y nada en B (A=%d B=%d)", len(posts), len(r.B.Calls()))
	}
	var sent map[string]any
	_ = json.Unmarshal(posts[0].Body, &sent)
	if sent["isActive"] != false || sent["htmlContent"] != secretHTML || sent["templateName"] != "Nueva" || sent["subject"] != "Asunto" || posts[0].APIKey != kA {
		t.Fatalf("payload enviado a Brevo: %s", posts[0].Body)
	}
	if got := r.A.Tpl(1); got.Active || got.HTML != secretHTML {
		t.Fatalf("%+v", got)
	}
	// contenido purgado tras el estado terminal (también en disco)
	rec, _ := r.store.Get(id)
	if rec.State != ops.Executed || rec.Payload != nil || rec.Approver == nil || rec.Approver.UID != uApprover || rec.ResultID != 1 {
		t.Fatalf("%+v", rec)
	}
	if b, _ := os.ReadFile(filepath.Join(r.stateDr, id+".json")); strings.Contains(string(b), "SECRETO-HTML") {
		t.Fatal("el HTML no debe quedar en disco tras finalizar")
	}
	// auditoría: solicitante y aprobador distintos, resultado y sin HTML ni claves
	ap, ok := r.findEvent("approve", "ok")
	if !ok || ap.ApproverName != "op-admin" || *ap.ApproverUID != uApprover || ap.OpID != id || ap.RequesterName != "" && *ap.RequesterUID == uApprover {
		t.Fatalf("auditoría approve: %+v", ap)
	}
	ex, ok := r.findEvent("execute", "ok")
	if !ok || ex.State != "executed" || ex.ApproverName != "op-admin" || ex.AccountAlias != "tienda-a" || ex.TemplateID != 1 {
		t.Fatalf("auditoría execute: %+v", ex)
	}
	if strings.Contains(r.audBuf.String(), "SECRETO-HTML") || strings.Contains(r.logs.String(), "SECRETO-HTML") {
		t.Fatal("el HTML no debe aparecer en auditoría ni registros")
	}
	if !strings.Contains(r.logs.String(), "Brevo CREATE plantilla id=1 cuenta=tienda-a op="+id) {
		t.Errorf("falta log de creación: %s", r.logs.String())
	}
	r.noLeak(body)
}

func TestAprobarActualizarSoloEnviaHTML(t *testing.T) {
	r := newRig(t, rigOpts{})
	old := "<html>viejo {{ params.a }}</html>"
	id := r.A.Add("Destino", "Asunto", false, old)
	neu := "<html>nuevo {{ contact.FIRSTNAME }} ñ\r\n</html>\n"
	code, body, op := r.prepare(uAgent, "tienda-a", updateBody(id, neu, hashHTML(old)))
	if code != 202 {
		t.Fatalf("%d %s", code, body)
	}
	if r.A.Writes() != 0 || r.A.Tpl(id).HTML != old {
		t.Fatal("preparar no escribe")
	}
	if code, body = r.approve(uApprover, op, r.hashOf(op)); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if strings.Join(r.A.PutKeys(), ",") != "htmlContent" || r.A.Tpl(id).HTML != neu || r.A.Tpl(id).Name != "Destino" || r.A.Tpl(id).Active {
		t.Fatalf("%v %+v", r.A.PutKeys(), r.A.Tpl(id))
	}
	if !strings.Contains(r.logs.String(), "Brevo UPDATE plantilla id=1 cuenta=tienda-a op="+op) {
		t.Errorf("falta log")
	}
}

func TestPrepararAutorizacionPorIdentidadCuentaYOperacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	tid := r.A.Add("N", "S", false, "<html>actual</html>")
	r.B.Add("N", "S", false, "<html>actual</html>")
	upd := func(id int) map[string]any {
		return updateBody(id, "<html>nuevo</html>", hashHTML("<html>actual</html>"))
	}
	for _, c := range []struct {
		name  string
		uid   uint32
		alias string
		body  any
		code  int
		tag   string
	}{
		{"agent crea en a", uAgent, "tienda-a", createBody("<html>hola</html>"), 202, ""},
		{"agent actualiza en a", uAgent, "tienda-a", upd(tid), 202, ""},
		{"agent solo lee en b: crear", uAgent, "tienda-b", createBody("<html>hola</html>"), 403, "not_authorized"},
		{"agent solo lee en b: actualizar", uAgent, "tienda-b", upd(1), 403, "not_authorized"},
		{"other crea en b", uOther, "tienda-b", createBody("<html>hola</html>"), 202, ""},
		{"other no actualiza en b", uOther, "tienda-b", upd(1), 403, "not_authorized"},
		{"other no crea en a", uOther, "tienda-a", createBody("<html>hola</html>"), 403, "not_authorized"},
		{"desconocido", uStranger, "tienda-a", createBody("<html>hola</html>"), 403, "identity_unknown"},
		{"aprobador en canal del agente", uApprover, "tienda-a", createBody("<html>hola</html>"), 403, "wrong_channel"},
		{"cuenta inexistente", uAgent, "no-existe", createBody("<html>hola</html>"), 403, "not_authorized"},
		{"cuenta deshabilitada sin permiso de escritura", uAgent, "tienda-c", createBody("<html>hola</html>"), 403, "not_authorized"},
		{"alias inválido", uAgent, "Mala_Cuenta", createBody("<html>hola</html>"), 400, "invalid_alias"},
	} {
		code, body, _ := r.prepare(c.uid, c.alias, c.body)
		if code != c.code || !strings.Contains(body, c.tag) {
			t.Errorf("%s: %d %q, quería %d %q", c.name, code, body, c.code, c.tag)
		}
	}
	if r.A.Writes() != 0 || r.B.Writes() != 0 {
		t.Fatal("ninguna preparación escribe")
	}
	if n := len(r.store.List(nil, "")); n != 3 {
		t.Fatalf("solo debían crearse 3 operaciones, hay %d", n)
	}
}

func TestEscrituraDirectaPorSocketSinAprobacionEsImposible(t *testing.T) {
	r := newRig(t, rigOpts{legacy: legacyToA})
	tid := r.A.Add("N", "S", false, "<html>actual</html>")
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)

	// 1. el canal del agente NO contiene rutas administrativas
	for _, p := range [][2]string{
		{"POST", "/admin/v1/operations/" + id + "/approve"},
		{"GET", "/admin/v1/operations"},
		{"GET", "/admin/v1/operations/" + id},
		{"GET", "/admin/v1/operations/" + id + "/content"},
		{"POST", "/admin/v1/operations/" + id + "/reject"},
	} {
		if code, b := r.do(uAgent, p[0], p[1], map[string]string{"payloadSHA256": h}); code != 404 {
			t.Errorf("%s %s en canal del agente -> %d %q", p[0], p[1], code, b)
		}
	}
	// 2. en el canal administrativo, ni el agente ni desconocidos ni otros agentes
	for _, uid := range []uint32{uAgent, uOther, uStranger} {
		for _, p := range [][2]string{{"POST", "/admin/v1/operations/" + id + "/approve"}, {"GET", "/admin/v1/operations"}, {"POST", "/admin/v1/operations/" + id + "/reject"}} {
			if code, b := r.adm(uid, p[0], p[1], map[string]string{"payloadSHA256": h}); code != 403 || !strings.Contains(b, "not_an_approver") {
				t.Errorf("uid %d %s %s -> %d %q", uid, p[0], p[1], code, b)
			}
		}
	}
	// 3. la identidad NO se toma de cabeceras, parámetros ni cuerpo
	for _, spoof := range []map[string]string{{"X-Uid": "3001"}, {"X-Forwarded-User": "op-admin"}, {"X-Remote-User": "root"}, {"Authorization": "Bearer op-admin"}} {
		req := newReq(t, r.base(r.adminS, uAgent, true), "POST", "/admin/v1/operations/"+id+"/approve?uid=3001&identity=op-admin", `{"payloadSHA256":"`+h+`","uid":3001,"approver":"op-admin"}`, spoof)
		if req != 403 && req != 400 {
			t.Errorf("suplantación %v -> %d", spoof, req)
		}
	}
	// 4. rutas heredadas y variantes de escritura directa
	for _, p := range [][2]string{{"POST", "/brevo/templates"}, {"PUT", "/brevo/templates/1"}} {
		if code, _ := r.do(uAgent, p[0], p[1], createBody("<html>hola</html>")); code != 410 {
			t.Errorf("%v -> %d", p, code)
		}
	}
	for _, p := range [][2]string{{"POST", "/v1/accounts/tienda-a/brevo/templates"}, {"PUT", "/v1/accounts/tienda-a/brevo/templates/1"}} {
		if code, _ := r.do(uAgent, p[0], p[1], createBody("<html>hola</html>")); code != 404 && code != 405 {
			t.Errorf("%v -> %d", p, code)
		}
	}
	// 5. repetir "preparar" mil veces no escribe: solo crea operaciones pendientes (limitadas)
	if r.A.Writes() != 0 || r.state(id) != ops.Pending {
		t.Fatalf("hubo escritura sin aprobación (escrituras=%d, estado=%s)", r.A.Writes(), r.state(id))
	}
	_ = tid
	if _, ok := r.findEvent("approve", "ok"); ok {
		t.Fatal("no debe existir ninguna aprobación")
	}
}

func TestAprobadorYAgenteNoSeAutoapruebanNiCompartenCanal(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	// aunque el solicitante llegue al canal administrativo, no es aprobador
	if code, _ := r.approve(uAgent, id, r.hashOf(id)); code != 403 {
		t.Fatalf("autoaprobación -> %d", code)
	}
	// un aprobador no puede preparar (separación de funciones)
	if code, b, _ := r.prepare(uApprover, "tienda-a", createBody("<html>hola</html>")); code != 403 || !strings.Contains(b, "wrong_channel") {
		t.Fatalf("aprobador preparando -> %d %s", code, b)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestUsoUnicoYReutilizacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	if code, b := r.approve(uApprover, id, h); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	for i := 0; i < 3; i++ {
		if code, b := r.approve(uApprover, id, h); code != 409 || !strings.Contains(b, "not_pending") {
			t.Fatalf("reutilización %d -> %d %s", i, code, b)
		}
	}
	if r.A.Writes() != 1 {
		t.Fatalf("exactamente una escritura, hubo %d", r.A.Writes())
	}
}

func TestAprobacionesSimultaneasDeLaMismaOperacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-b", createBody("<html>hola</html>"))
	_ = id
	_, _, id = r.prepare(uOther, "tienda-b", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	var wg sync.WaitGroup
	codes := make(chan int, 16)
	for i := 0; i < 16; i++ {
		uid := uApprover
		if i%2 == 1 {
			uid = uApproverB
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := r.approve(uid, id, h)
			codes <- c
		}()
	}
	wg.Wait()
	close(codes)
	ok, conflict := 0, 0
	for c := range codes {
		switch c {
		case 200:
			ok++
		case 409:
			conflict++
		default:
			t.Errorf("código inesperado %d", c)
		}
	}
	if ok != 1 || conflict != 15 || r.B.Writes() != 1 {
		t.Fatalf("ok=%d conflictos=%d escrituras=%d", ok, conflict, r.B.Writes())
	}
}

func TestOperacionesSimultaneasDistintas(t *testing.T) {
	r := newRig(t, rigOpts{})
	const n = 8
	ids := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, b, id := r.prepare(uAgent, "tienda-a", createBody(fmt.Sprintf("<html>plantilla %d</html>", i)))
			if code != 202 {
				t.Errorf("%d %s", code, b)
			}
			ids[i] = id
		}()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, b := r.approve(uApprover, ids[i], r.hashOf(ids[i])); code != 200 {
				t.Errorf("%d %s", code, b)
			}
		}()
	}
	wg.Wait()
	if r.A.Writes() != n {
		t.Fatalf("escrituras %d, quería %d", r.A.Writes(), n)
	}
	seen := map[string]bool{}
	for _, c := range r.A.CallsOf("POST") {
		var m map[string]any
		_ = json.Unmarshal(c.Body, &m)
		h := m["htmlContent"].(string)
		if seen[h] {
			t.Fatalf("contenido duplicado %q", h)
		}
		seen[h] = true
	}
}

func TestOperacionExpiradaNoSeEjecuta(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	h := r.hashOf(id)
	r.clk.Advance(14*time.Minute + 59*time.Second)
	if st := r.state(id); st != ops.Pending {
		t.Fatalf("aún no expira: %s", st)
	}
	r.clk.Advance(2 * time.Second)
	code, b := r.approve(uApprover, id, h)
	if code != 410 || !strings.Contains(b, "expired") {
		t.Fatalf("%d %s", code, b)
	}
	rec, _ := r.store.Get(id)
	if rec.State != ops.Expired || rec.Payload != nil || r.A.Writes() != 0 {
		t.Fatalf("%+v escrituras=%d", rec, r.A.Writes())
	}
	if raw, _ := os.ReadFile(filepath.Join(r.stateDr, id+".json")); strings.Contains(string(raw), "SECRETO-HTML") {
		t.Fatal("el contenido expirado debe purgarse del disco")
	}
	if ev, ok := r.findEvent("approve", "denied"); !ok || ev.ErrorCode != "expired" {
		t.Errorf("falta auditoría del rechazo: %+v", ev)
	}
}

func TestCanceladaYRechazadaNoSeEjecutan(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id1 := r.prepare(uAgent, "tienda-a", createBody("<html>uno</html>"))
	h1 := r.hashOf(id1)
	if code, b := r.do(uAgent, "POST", "/v1/operations/"+id1+"/cancel", nil); code != 200 || jm(t, b)["state"] != "canceled" {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := r.do(uAgent, "POST", "/v1/operations/"+id1+"/cancel", nil); code != 409 {
		t.Fatalf("doble cancelación -> %d", code)
	}
	if code, b := r.approve(uApprover, id1, h1); code != 409 || !strings.Contains(b, "not_pending") {
		t.Fatalf("aprobar cancelada -> %d %s", code, b)
	}
	_, _, id2 := r.prepare(uAgent, "tienda-a", createBody("<html>dos</html>"))
	h2 := r.hashOf(id2)
	if code, b := r.adm(uApprover, "POST", "/admin/v1/operations/"+id2+"/reject", map[string]string{}); code != 200 || jm(t, b)["state"] != "rejected" {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := r.approve(uApprover, id2, h2); code != 409 {
		t.Fatalf("aprobar rechazada -> %d", code)
	}
	if code, _ := r.do(uAgent, "POST", "/v1/operations/"+id2+"/cancel", nil); code != 409 {
		t.Fatalf("cancelar rechazada -> %d", code)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestHashAlteradoOMalFormado(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	good := r.hashOf(id)
	other := ops.HashString("otra cosa")
	if code, b := r.approve(uApprover, id, other); code != 409 || !strings.Contains(b, "hash_mismatch") {
		t.Fatalf("%d %s", code, b)
	}
	for _, bad := range []string{"", "xyz", strings.ToUpper(good), good[:63]} {
		if code, _ := r.approve(uApprover, id, bad); code != 400 {
			t.Errorf("hash %q -> %d", bad, code)
		}
	}
	if code, _ := r.adm(uApprover, "POST", "/admin/v1/operations/"+id+"/approve", `{"payloadSHA256":"`+good+`","extra":1}`); code != 400 {
		t.Errorf("campo extra -> %d", code)
	}
	if r.A.Writes() != 0 || r.state(id) != ops.Pending {
		t.Fatal("un hash erróneo no consume la autorización ni escribe")
	}
	if code, _ := r.approve(uApprover, id, good); code != 200 {
		t.Fatalf("con el hash correcto debe ejecutarse: %d", code)
	}
}

func TestContenidoAlteradoEnDiscoSeDetectaAlReiniciar(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>original</html>"))
	h := r.hashOf(id)
	p := filepath.Join(r.stateDr, id+".json")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "original", "ATACADO!", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	r2 := r.restart(rigOpts{})
	if st := r2.state(id); st != ops.Tampered {
		t.Fatalf("estado %s", st)
	}
	if code, body := r2.approve(uApprover, id, h); code != 409 || !strings.Contains(body, "tampered") {
		t.Fatalf("%d %s", code, body)
	}
	if r2.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestArchivoConPermisosLaxosSeIgnora(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	if err := os.Chmod(filepath.Join(r.stateDr, id+".json"), 0644); err != nil {
		t.Fatal(err)
	}
	r2 := r.restart(rigOpts{})
	if len(r2.store.Warnings) != 1 || !strings.Contains(r2.store.Warnings[0], "permisos") {
		t.Fatalf("advertencias: %v", r2.store.Warnings)
	}
	if code, _ := r2.approve(uApprover, id, h); code != 404 {
		t.Fatalf("operación con permisos laxos no debe ejecutarse: %d", code)
	}
	if r2.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestCambioRemotoTrasPrepararExigeNuevaAprobacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	old := "<html>base</html>"
	tid := r.A.Add("N", "S", false, old)
	_, _, id := r.prepare(uAgent, "tienda-a", updateBody(tid, "<html>mi edición</html>", hashHTML(old)))
	h := r.hashOf(id)
	r.A.SetHTML(tid, "<html>editada por otra persona</html>")
	code, body := r.approve(uApprover, id, h)
	if code != 409 || jm(t, body)["state"] != "stale" || jm(t, body)["errorCode"] != "remote_changed" {
		t.Fatalf("%d %s", code, body)
	}
	if r.A.Writes() != 0 || r.A.Tpl(tid).HTML != "<html>editada por otra persona</html>" {
		t.Fatal("no debe sobrescribir el cambio remoto")
	}
	if code, _ = r.approve(uApprover, id, h); code != 409 {
		t.Fatalf("la autorización consumida no se reutiliza: %d", code)
	}
	// nueva preparación sobre la base actual → nueva aprobación → se ejecuta
	_, _, id2 := r.prepare(uAgent, "tienda-a", updateBody(tid, "<html>mi edición</html>", hashHTML("<html>editada por otra persona</html>")))
	if code, b := r.approve(uApprover, id2, r.hashOf(id2)); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	if r.A.Tpl(tid).HTML != "<html>mi edición</html>" {
		t.Fatal("update no aplicado")
	}
}

func TestPlantillaActivaTrasPrepararNoSeModifica(t *testing.T) {
	r := newRig(t, rigOpts{})
	old := "<html>base</html>"
	tid := r.A.Add("N", "S", false, old)
	_, _, id := r.prepare(uAgent, "tienda-a", updateBody(tid, "<html>edición</html>", hashHTML(old)))
	r.A.SetActive(tid, true)
	code, body := r.approve(uApprover, id, r.hashOf(id))
	if code != 502 || jm(t, body)["errorCode"] != "template_active" || r.A.Writes() != 0 {
		t.Fatalf("%d %s escrituras=%d", code, body, r.A.Writes())
	}
}

func TestPrepararUpdateRechazaBaseObsoleteYActivas(t *testing.T) {
	r := newRig(t, rigOpts{})
	old := "<html>base</html>"
	tid := r.A.Add("N", "S", false, old)
	active := r.A.Add("Act", "S", true, "<html>activa</html>")
	if code, b, _ := r.prepare(uAgent, "tienda-a", updateBody(tid, "<html>nuevo</html>", hashHTML("<html>otra base</html>"))); code != 409 || !strings.Contains(b, "stale_base") {
		t.Errorf("base obsoleta: %d %s", code, b)
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", updateBody(active, "<html>nuevo</html>", hashHTML("<html>activa</html>"))); code != 403 || !strings.Contains(b, "template_active") {
		t.Errorf("activa: %d %s", code, b)
	}
	if code, _, _ := r.prepare(uAgent, "tienda-a", updateBody(99, "<html>nuevo</html>", hashHTML(old))); code != 502 {
		t.Errorf("inexistente: %d", code)
	}
	if n := len(r.store.List(nil, "")); n != 0 {
		t.Fatalf("no debe crearse ninguna operación (%d)", n)
	}
}

func TestPrepararValidaciones(t *testing.T) {
	r := newRig(t, rigOpts{})
	tid := r.A.Add("N", "S", false, "<html>base</html>")
	good := hashHTML("<html>base</html>")
	big := strings.Repeat("a", maxHTML+1)
	for name, body := range map[string]any{
		"kind inválido":         map[string]string{"kind": "delete", "htmlContent": "<html>hola</html>"},
		"sin kind":              map[string]string{"htmlContent": "<html>hola</html>"},
		"create sin nombre":     map[string]string{"kind": "create", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>hola</html>"},
		"create sin asunto":     map[string]string{"kind": "create", "name": "N", "senderEmail": "a@b.test", "htmlContent": "<html>hola</html>"},
		"create sin remitente":  map[string]string{"kind": "create", "name": "N", "subject": "S", "htmlContent": "<html>hola</html>"},
		"create con templateId": map[string]any{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>hola</html>", "templateId": 3},
		"create con hash":       map[string]any{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>hola</html>", "expectedSHA256": good},
		"html 10 bytes":         createBody("0123456789"),
		"html > 1MiB":           createBody(big),
		"update sin hash":       map[string]any{"kind": "update", "templateId": tid, "htmlContent": "<html>nuevo</html>"},
		"update hash mal":       updateBody(tid, "<html>nuevo</html>", strings.ToUpper(good)),
		"update sin id":         updateBody(0, "<html>nuevo</html>", good),
		"update con nombre":     map[string]any{"kind": "update", "templateId": tid, "htmlContent": "<html>nuevo</html>", "expectedSHA256": good, "name": "otro"},
		"campo desconocido":     map[string]any{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>hola</html>", "isActive": true},
		"json inválido":         "{no",
		"cuerpo enorme":         strings.Repeat("x", 3<<20),
	} {
		if code, b, _ := r.prepare(uAgent, "tienda-a", body); code != 400 {
			t.Errorf("%s -> %d %.80s", name, code, b)
		}
	}
	// límites exactos aceptados
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody(strings.Repeat("a", 11))); code != 202 {
		t.Errorf("11 bytes: %d %s", code, b)
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody(strings.Repeat("a", maxHTML))); code != 202 {
		t.Errorf("1 MiB: %d %.80s", code, b)
	}
	if r.A.Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestFalloDefinitivo4xxEsFailedYPermiteReintentoDeOperacionNueva(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	r.A.SetFail("POST", 422) // Brevo RECHAZA explícitamente: fallo confirmado, nada se creó
	code, body := r.approve(uApprover, id, h)
	if code != 502 || jm(t, body)["state"] != "failed" || jm(t, body)["errorCode"] != "brevo_http_422" {
		t.Fatalf("%d %s", code, body)
	}
	r.A.SetFail("POST", 0)
	if code, _ = r.approve(uApprover, id, h); code != 409 {
		t.Fatalf("una autorización fallida no se reintenta sola: %d", code)
	}
	if n := len(r.A.CallsOf("POST")); n != 1 {
		t.Fatalf("un único intento, hubo %d", n)
	}
	if ev, ok := r.findEvent("execute", "error"); !ok || ev.ErrorCode != "brevo_http_422" || ev.State != "failed" {
		t.Errorf("auditoría: %+v", ev)
	}
	r.noLeak(body)
	// fallo confirmado: el solicitante puede preparar de nuevo y un operador aprobar
	_, _, id2 := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	if code, _ = r.approve(uApprover, id2, r.hashOf(id2)); code != 200 {
		t.Fatalf("%d", code)
	}
}

func TestFalloDeLecturaRemotaEnActualizacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	old := "<html>base</html>"
	tid := r.A.Add("N", "S", false, old)
	_, _, id := r.prepare(uAgent, "tienda-a", updateBody(tid, "<html>nuevo</html>", hashHTML(old)))
	r.A.SetFail("GET", 500)
	code, body := r.approve(uApprover, id, r.hashOf(id))
	if code != 502 || jm(t, body)["errorCode"] != "brevo_http_500" || r.A.Writes() != 0 || r.state(id) != ops.Failed {
		t.Fatalf("%d %s", code, body)
	}
}

func TestCredencialAusenteOCuentaDeshabilitadaAlAprobar(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	if err := os.Remove(filepath.Join(r.creds, "brevo_a")); err != nil {
		t.Fatal(err)
	}
	code, body := r.approve(uApprover, id, h)
	if code != 502 || jm(t, body)["errorCode"] != "credential_missing" || r.fake.TotalCalls() != 0 {
		t.Fatalf("%d %s llamadas=%d", code, body, r.fake.TotalCalls())
	}
	// cuenta deshabilitada entre preparar y aprobar (cambio de catálogo + reinicio)
	r2 := newRig(t, rigOpts{})
	_, _, id2 := r2.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	cat := strings.Replace(catalogJSON(""), `"alias":"tienda-a","name":"Tienda A","enabled":true`, `"alias":"tienda-a","name":"Tienda A","enabled":false`, 1)
	if err := os.WriteFile(filepath.Join(r2.creds, "accounts.json"), []byte(cat), 0600); err != nil {
		t.Fatal(err)
	}
	r3 := r2.restart(rigOpts{})
	code, body = r3.approve(uApprover, id2, r3.hashOf(id2))
	if code != 502 || jm(t, body)["errorCode"] != "account_unavailable" || r3.A.Writes() != 0 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestFalloDelAuditorImpideLaEscrituraYLaPreparacion(t *testing.T) {
	// sin auditoría no se acepta ni se ejecuta: la preparación se descarta
	r := newRig(t, rigOpts{failAudit: &failingSink{after: -1}})
	code, body, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	if code != 500 || !strings.Contains(body, "audit_failure") {
		t.Fatalf("%d %s", code, body)
	}
	for _, rec := range r.store.List(nil, "") {
		if rec.State == ops.Pending {
			t.Fatalf("no debe quedar pendiente: %+v", rec)
		}
	}
	// falla justo al registrar la aprobación: Brevo no se toca
	r2 := newRig(t, rigOpts{failAudit: &failingSink{after: 1}})
	_, _, id := r2.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	if id == "" {
		t.Fatal("la preparación debía funcionar")
	}
	code, body = r2.approve(uApprover, id, r2.hashOf(id))
	if code != 500 || !strings.Contains(body, "audit_failure") || r2.fake.TotalCalls() != 0 || r2.state(id) != ops.Failed {
		t.Fatalf("%d %s llamadas=%d estado=%s", code, body, r2.fake.TotalCalls(), r2.state(id))
	}
}

func TestLimitesOperativos(t *testing.T) {
	pol := strings.Replace(stdPolicy, `"grants":[`, `"limits":{"max_pending_per_identity":2,"prepare_per_minute":5,"max_pending_total":3,"pending_ttl_seconds":120},"grants":[`, 1)
	r := newRig(t, rigOpts{policy: pol})
	for i := 0; i < 2; i++ {
		if code, b, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 202 {
			t.Fatalf("%d %s", code, b)
		}
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 429 || !strings.Contains(b, "limit_exceeded") {
		t.Fatalf("por identidad: %d %s", code, b)
	}
	// otra identidad no se ve afectada por el límite de la primera… hasta el total global
	if code, _, _ := r.prepare(uOther, "tienda-b", createBody("<html>hola</html>")); code != 202 {
		t.Fatalf("other: %d", code)
	}
	if code, b, _ := r.prepare(uOther, "tienda-b", createBody("<html>hola</html>")); code != 429 {
		t.Fatalf("total: %d %s", code, b)
	}
	if ev, ok := r.findEvent("prepare", "denied"); !ok || ev.ErrorCode != "limit_exceeded" {
		t.Errorf("auditoría del límite: %+v", ev)
	}
	// TTL configurable de la política
	rec := r.store.List(nil, ops.Pending)[0]
	if rec.ExpiresAt.Sub(rec.CreatedAt) != 120*time.Second {
		t.Errorf("TTL %v", rec.ExpiresAt.Sub(rec.CreatedAt))
	}
	r.clk.Advance(3 * time.Minute) // todo expira y libera cupo
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 202 {
		t.Fatalf("tras expirar: %d %s", code, b)
	}
}

func TestLimiteDeSolicitudesPorMinuto(t *testing.T) {
	pol := strings.Replace(stdPolicy, `"grants":[`, `"limits":{"prepare_per_minute":3,"max_pending_per_identity":50,"max_pending_total":500},"grants":[`, 1)
	r := newRig(t, rigOpts{policy: pol})
	for i := 0; i < 3; i++ {
		if code, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 202 {
			t.Fatalf("%d", code)
		} else if c, _ := r.do(uAgent, "POST", "/v1/operations/"+id+"/cancel", nil); c != 200 { // cancelar no devuelve el cupo
			t.Fatalf("cancel %d", c)
		}
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 429 {
		t.Fatalf("%d %s", code, b)
	}
	r.clk.Advance(61 * time.Second)
	if code, _, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>")); code != 202 {
		t.Fatalf("pasado el minuto: %d", code)
	}
}

func TestReinicioConservaPendientesYNuncaReintentaEjecuciones(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, pend := r.prepare(uAgent, "tienda-a", createBody("<html>pendiente</html>"))
	_, _, exec := r.prepare(uAgent, "tienda-a", createBody("<html>ejecutando</html>"))
	_, _, done := r.prepare(uAgent, "tienda-a", createBody("<html>hecha</html>"))
	if code, _ := r.approve(uApprover, done, r.hashOf(done)); code != 200 {
		t.Fatal(code)
	}
	// simula caída durante la ejecución: pending → executing y el proceso muere
	if _, err := r.store.Begin(exec, ops.Approver{Name: "op-admin", UID: uApprover}, r.hashOf(exec)); err != nil {
		t.Fatal(err)
	}
	writes := r.A.Writes()

	r2 := r.restart(rigOpts{})
	if r2.state(pend) != ops.Pending || r2.state(exec) != ops.Indeterminate || r2.state(done) != ops.Executed {
		t.Fatalf("estados tras reiniciar: %s %s %s", r2.state(pend), r2.state(exec), r2.state(done))
	}
	if code, b := r2.approve(uApprover, exec, "0000000000000000000000000000000000000000000000000000000000000000"); code != 409 {
		t.Fatalf("indeterminada no es aprobable: %d %s", code, b)
	}
	// la pendiente sigue siendo aprobable tras el reinicio
	if code, b := r2.approve(uApprover, pend, r2.hashOf(pend)); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	if r2.A.Writes() != writes+1 {
		t.Fatalf("solo la pendiente debía ejecutarse: %d → %d", writes, r2.A.Writes())
	}
	// la indeterminada bloquea una equivalente hasta que un operador la concilia
	if code, b, _ := r2.prepare(uAgent, "tienda-a", createBody("<html>tarde</html>")); code != 409 || !strings.Contains(b, "reconciliation_required") {
		t.Fatalf("equivalente a una indeterminada: %d %s", code, b)
	}
	if code, b := r2.adm(uApprover, "POST", "/admin/v1/operations/"+exec+"/reconcile", map[string]any{"resolution": "not_applied", "attest": true, "evidence": "la operación nunca llegó a Brevo (prueba)"}); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	// y expira durante una caída prolongada
	_, _, late := r2.prepare(uAgent, "tienda-a", createBody("<html>tarde</html>"))
	r2.clk.Advance(time.Hour)
	r3 := r2.restart(rigOpts{})
	if code, _ := r3.approve(uApprover, late, r3.hashOf(late)); code != 410 {
		t.Fatalf("expirada durante la caída: %d", code)
	}
}

func TestSolicitanteSinPermisoTrasReinicioRechazaLaOperacion(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
	h := r.hashOf(id)
	sinCreate := strings.Replace(stdPolicy, `,"templates.create","templates.update"`, ``, 1)
	r2 := r.restart(rigOpts{policy: sinCreate})
	code, b := r2.approve(uApprover, id, h)
	if code != 403 || !strings.Contains(b, "grant_revoked") || r2.A.Writes() != 0 || r2.state(id) != ops.Rejected {
		t.Fatalf("%d %s estado=%s", code, b, r2.state(id))
	}
}

func TestAprobadorSoloVeYApruebaLasCuentasConPermiso(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, idA := r.prepare(uAgent, "tienda-a", createBody("<html>de-A</html>"))
	_, _, idB := r.prepare(uOther, "tienda-b", createBody("<html>de-B</html>"))
	// op-admin-b solo tiene tienda-b
	if code, _ := r.adm(uApproverB, "GET", "/admin/v1/operations/"+idA, nil); code != 404 {
		t.Errorf("show de otra cuenta -> %d", code)
	}
	if code, _ := r.adm(uApproverB, "GET", "/admin/v1/operations/"+idA+"/content", nil); code != 404 {
		t.Errorf("content de otra cuenta -> %d", code)
	}
	if code, _ := r.approve(uApproverB, idA, r.hashOf(idA)); code != 404 {
		t.Errorf("approve de otra cuenta -> %d", code)
	}
	if code, _ := r.adm(uApproverB, "POST", "/admin/v1/operations/"+idA+"/reject", map[string]string{}); code != 404 {
		t.Errorf("reject de otra cuenta -> %d", code)
	}
	code, body := r.adm(uApproverB, "GET", "/admin/v1/operations", nil)
	if code != 200 || strings.Contains(body, idA) || !strings.Contains(body, idB) {
		t.Fatalf("listado de op-admin-b: %d %s", code, body)
	}
	if code, body = r.adm(uApprover, "GET", "/admin/v1/operations", nil); code != 200 || !strings.Contains(body, idA) || !strings.Contains(body, idB) {
		t.Fatalf("listado de op-admin: %d %s", code, body)
	}
	if r.state(idA) != ops.Pending {
		t.Fatal("la operación ajena no debe alterarse")
	}
	if code, b := r.approve(uApproverB, idB, r.hashOf(idB)); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
}

func TestVisibilidadEntreSolicitantes(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, mine := r.prepare(uAgent, "tienda-a", createBody("<html>mía</html>"))
	_, _, theirs := r.prepare(uOther, "tienda-b", createBody("<html>suya</html>"))
	if code, _ := r.do(uOther, "GET", "/v1/operations/"+mine, nil); code != 404 {
		t.Errorf("ver ajena -> %d", code)
	}
	if code, _ := r.do(uOther, "POST", "/v1/operations/"+mine+"/cancel", nil); code != 404 {
		t.Errorf("cancelar ajena -> %d", code)
	}
	if code, _ := r.do(uStranger, "GET", "/v1/operations/"+mine, nil); code != 403 {
		t.Errorf("desconocido -> %d", code)
	}
	code, body := r.do(uAgent, "GET", "/v1/operations", nil)
	if code != 200 || !strings.Contains(body, mine) || strings.Contains(body, theirs) {
		t.Fatalf("%d %s", code, body)
	}
	if r.state(mine) != ops.Pending {
		t.Fatal("la operación ajena no debe alterarse")
	}
	for _, bad := range []string{"..%2f..%2fetc%2fpasswd", "ZZZ", strings.Repeat("a", 33), "../x"} {
		if code, _ := r.do(uAgent, "GET", "/v1/operations/"+bad, nil); code != 404 {
			t.Errorf("id %q -> %d", bad, code)
		}
		if code, _ := r.adm(uApprover, "GET", "/admin/v1/operations/"+bad, nil); code != 404 {
			t.Errorf("admin id %q -> %d", bad, code)
		}
	}
}

func TestContenidoSoloVisibleEnCanalAdministrativo(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, pb, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	_, sb := r.do(uAgent, "GET", "/v1/operations/"+id, nil)
	_, lb := r.do(uAgent, "GET", "/v1/operations", nil)
	if strings.Contains(pb+sb+lb, "SECRETO-HTML") {
		t.Fatal("el agente no recibe el contenido almacenado")
	}
	code, cb := r.adm(uApprover, "GET", "/admin/v1/operations/"+id+"/content", nil)
	if code != 200 || jm(t, cb)["htmlContent"] != secretHTML || jm(t, cb)["htmlSHA256"] != hashHTML(secretHTML) {
		t.Fatalf("%d %s", code, cb)
	}
	code, sh := r.adm(uApprover, "GET", "/admin/v1/operations/"+id, nil)
	j := jm(t, sh)
	rq := j["requester"].(map[string]any)
	if code != 200 || strings.Contains(sh, "SECRETO-HTML") || rq["name"] != "claude-agent" || j["account"] != "tienda-a" || j["accountId"] != "acct-a" || j["kind"] != "create" ||
		j["target"].(map[string]any)["name"] != "Nueva" {
		t.Fatalf("%d %s", code, sh)
	}
	r.noLeak(pb, sb, lb, cb, sh)
	if strings.Contains(r.audBuf.String()+r.logs.String(), "SECRETO-HTML") {
		t.Fatal("HTML en auditoría o registros")
	}
	// terminada: el contenido ya no se conserva
	r.approve(uApprover, id, r.hashOf(id))
	if code, _ = r.adm(uApprover, "GET", "/admin/v1/operations/"+id+"/content", nil); code != 410 {
		t.Fatalf("contenido purgado -> %d", code)
	}
}

func TestEscriturasDeshabilitadasSinAlgunaPiezaDelCanal(t *testing.T) {
	sinAprobadores := `{"version":1,"identities":[{"name":"claude-agent","uid":2001,"role":"agent"}],
	 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get","templates.create","templates.update"]}]}`
	for name, o := range map[string]rigOpts{
		"sin almacén":     {noStore: true},
		"sin canal admin": {noAdmin: true},
		"sin aprobadores": {policy: sinAprobadores},
	} {
		r := newRig(t, o)
		r.A.Add("A1", "s", false, "<html>a</html>")
		code, b, _ := r.prepare(uAgent, "tienda-a", createBody("<html>hola</html>"))
		if code != 503 || !strings.Contains(b, "writes_disabled") {
			t.Errorf("%s: %d %s", name, code, b)
		}
		if c, _ := r.get("/v1/accounts/tienda-a/brevo/templates"); c != 200 {
			t.Errorf("%s: la lectura debe seguir funcionando (%d)", name, c)
		}
		if r.A.Writes() != 0 {
			t.Errorf("%s: hubo escritura", name)
		}
		if c, _ := r.do(uAgent, "GET", "/v1/operations", nil); c != 200 {
			t.Errorf("%s: listar operaciones %d", name, c)
		}
	}
}

func TestAuditoriaCompletaDeUnCiclo(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>a</html>")
	r.get("/v1/accounts")
	r.get("/v1/accounts/tienda-a/brevo/templates")
	r.get("/v1/accounts/tienda-a/brevo/templates/1")
	r.do(uStranger, "GET", "/v1/accounts", nil)
	r.do(uOther, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	r.approve(uApprover, id, r.hashOf(id))

	seen := map[string]bool{}
	for _, e := range r.events() {
		seen[e.Event+"/"+e.Outcome] = true
		if e.Time.IsZero() || e.Event == "" || e.Outcome == "" {
			t.Errorf("evento incompleto: %+v", e)
		}
		if e.Outcome != "ok" && e.ErrorCode == "" {
			t.Errorf("evento de error sin código: %+v", e)
		}
	}
	for _, k := range []string{"accounts.list/ok", "read/ok", "read/denied", "accounts.list/denied", "prepare/ok", "approve/ok", "execute/ok"} {
		if !seen[k] {
			t.Errorf("falta el evento %s (hay %v)", k, seen)
		}
	}
	if ev, _ := r.findEvent("read", "denied"); ev.RequesterName != "other-agent" || ev.ErrorCode != "not_authorized" || ev.AccountAlias != "tienda-a" || ev.Operation != "templates.list" {
		t.Errorf("lectura denegada: %+v", ev)
	}
	if ev, _ := r.findEvent("accounts.list", "denied"); ev.ErrorCode != "identity_unknown" || ev.RequesterUID == nil || *ev.RequesterUID != uStranger {
		t.Errorf("desconocido: %+v", ev)
	}
	if ev, _ := r.findEvent("read", "ok"); ev.TemplateID != 1 && ev.Operation == "templates.get" {
		t.Errorf("template id: %+v", ev)
	}
	for _, line := range strings.Split(strings.TrimSpace(r.audBuf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("no es JSON: %q", line)
		}
		for k := range m {
			if strings.Contains(strings.ToLower(k), "html") && k != "html_bytes" {
				t.Errorf("campo con contenido HTML en auditoría: %s", k)
			}
		}
	}
	r.noLeak()
}

// La identidad sale SOLO de SO_PEERCRED: cabeceras, parámetros o cuerpo no la cambian.
func TestIdentidadNoSeTomaDeCabecerasNiParametros(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.A.Add("A1", "s", false, "<html>a</html>")
	spoofs := []map[string]string{{"X-Uid": "2001"}, {"X-Forwarded-User": "claude-agent"}, {"Remote-User": "claude-agent"}, {"X-Identity": "claude-agent"}, {"Authorization": "Bearer claude-agent"}}
	stranger := r.base(r.agentS, uStranger, false)
	for _, h := range spoofs {
		for _, p := range []string{"/v1/accounts", "/v1/accounts/tienda-a/brevo/templates", "/v1/accounts/tienda-a/brevo/templates/1", "/v1/operations"} {
			if code := newReq(t, stranger, "GET", p+"?uid=2001&identity=claude-agent&user=claude-agent", "", h); code != 403 {
				t.Errorf("suplantación %v en %s -> %d", h, p, code)
			}
		}
		if code := newReq(t, stranger, "POST", "/v1/accounts/tienda-a/operations?uid=2001", `{"kind":"create","uid":2001}`, h); code != 403 && code != 400 {
			t.Errorf("suplantación al preparar %v -> %d", h, code)
		}
	}
	// y al revés: un agente legítimo no gana ni pierde permisos por declarar otra identidad
	if code := newReq(t, r.base(r.agentS, uAgent, false), "GET", "/v1/accounts", "", map[string]string{"X-Uid": "9999"}); code != 200 {
		t.Errorf("la cabecera no debe degradar la identidad real: %d", code)
	}
	if r.A.Writes() != 0 || len(r.store.List(nil, "")) != 0 {
		t.Fatal("la suplantación no debe crear operaciones")
	}
}

// Una operación se ata al ID estable de la cuenta: si los alias se intercambian entre
// preparar y aprobar, NO se ejecuta contra la otra cuenta.
func TestOperacionAtadaAlIDDeCuentaNoAlAlias(t *testing.T) {
	r := newRig(t, rigOpts{})
	_, _, id := r.prepare(uAgent, "tienda-a", createBody("<html>para la cuenta A</html>"))
	h := r.hashOf(id)
	swapped := strings.NewReplacer(`"id":"acct-a","alias":"tienda-a"`, `"id":"acct-a","alias":"tienda-zz"`, `"id":"acct-b","alias":"tienda-b"`, `"id":"acct-b","alias":"tienda-a"`).Replace(catalogJSON(""))
	swapped = strings.Replace(swapped, `"alias":"tienda-zz"`, `"alias":"tienda-b"`, 1)
	if err := os.WriteFile(filepath.Join(r.creds, "accounts.json"), []byte(swapped), 0600); err != nil {
		t.Fatal(err)
	}
	r2 := r.restart(rigOpts{})
	code, body := r2.approve(uApprover, id, h)
	// el alias «tienda-a» ahora apunta a acct-b; la operación pertenece a acct-a
	if code == 200 && r2.B.Writes() != 0 {
		t.Fatalf("SE ESCRIBIÓ EN LA CUENTA EQUIVOCADA: %s", body)
	}
	if r2.B.Writes() != 0 || len(r2.B.Calls()) != 0 {
		t.Fatalf("la cuenta B no debe recibir nada (%d llamadas)", len(r2.B.Calls()))
	}
	if code != 200 || r2.A.Writes() != 1 || r2.A.CallsOf("POST")[0].APIKey != kA {
		t.Fatalf("debía ejecutarse en acct-a con su clave: %d %s", code, body)
	}
}
