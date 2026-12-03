package server

// REGRESIÓN DE SEGURIDAD DEL NÚCLEO (F1 v0.3.0).
//
// Verifica que las garantías del núcleo no dependen del conector: se sustituye el conector por
// un ESPÍA que cuenta y registra lo que recibe, y se comprueba que el núcleo solo lo invoca
// cuando corresponde y con exactamente lo aprobado.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/ops"
)

type spy struct {
	connector.Connector // el adaptador real de Brevo
	mu                  sync.Mutex
	reads, prepares     int
	executes            int
	approved            []connector.Approved
	targets             []connector.Target
	readFn              func(connector.Secret) (connector.ReadResult, *connector.Failure)
	prepFn              func(connector.Secret) (connector.Prepared, *connector.Failure)
	execFn              func(connector.Approved) connector.Outcome
}

func (s *spy) Read(ctx context.Context, t connector.Target, k connector.Secret, rq connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	s.mu.Lock()
	s.reads++
	fn := s.readFn
	s.mu.Unlock()
	if fn != nil {
		return fn(k)
	}
	return s.Connector.Read(ctx, t, k, rq)
}

func (s *spy) Prepare(ctx context.Context, t connector.Target, k connector.Secret, raw []byte) (connector.Prepared, *connector.Failure) {
	s.mu.Lock()
	s.prepares++
	fn := s.prepFn
	s.mu.Unlock()
	if fn != nil {
		return fn(k)
	}
	return s.Connector.Prepare(ctx, t, k, raw)
}

func (s *spy) Execute(ctx context.Context, t connector.Target, k connector.Secret, a connector.Approved) connector.Outcome {
	s.mu.Lock()
	s.executes++
	s.approved = append(s.approved, a)
	s.targets = append(s.targets, t)
	fn := s.execFn
	s.mu.Unlock()
	if fn != nil {
		return fn(a)
	}
	return s.Connector.Execute(ctx, t, k, a)
}

func (s *spy) n() (reads, prepares, executes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads, s.prepares, s.executes
}

func withSpy(r *rig) (*rig, *spy) {
	sp := &spy{Connector: r.srv.conn}
	r.srv.conn = sp
	return r, sp
}

func sum(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }

func TestNucleoEntregaAlConectorExactamenteLoAprobado(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{}))
	r.A.Add("A1", "s", false, "<html>base</html>")
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	if _, _, ex := sp.n(); ex != 0 {
		t.Fatal("preparar no debe ejecutar")
	}
	if code, _ := r.approve(uApprover, id, r.hashOf(id)); code != 200 {
		t.Fatal(code)
	}
	if _, _, ex := sp.n(); ex != 1 {
		t.Fatalf("Execute debe llamarse exactamente una vez: %d", ex)
	}
	a, tg := sp.approved[0], sp.targets[0]
	if sum(a.Body) != r.hashOf(id) {
		t.Fatal("el conector recibió bytes cuyo hash no es el aprobado")
	}
	if a.OpID != id || a.Kind != "create" || a.ResourceID != 0 {
		t.Fatalf("%+v", a)
	}
	if tg.ID != "acct-a" || tg.Alias != "tienda-a" {
		t.Fatalf("el destino debe ser el resuelto por ID estable: %+v", tg)
	}
	// el contenido hacia Brevo es el preparado
	if posts := r.A.CallsOf("POST"); len(posts) != 1 || !strings.Contains(string(posts[0].Body), "SECRETO") {
		t.Fatalf("%v", posts)
	}
}

func TestNucleoNoInvocaExecuteSinAprobacionValida(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{}))
	r.A.Add("A1", "s", false, "<html>base</html>")
	newOp := func(html string) string { _, _, id := r.prepare(uAgent, "tienda-a", createBody(html)); return id }
	exec := func() int { _, _, e := sp.n(); return e }

	id := newOp("<html>hash incorrecto</html>")
	if code, _ := r.approve(uApprover, id, strings.Repeat("0", 64)); code != 409 {
		t.Fatalf("hash distinto: %d", code)
	}
	if code, _ := r.approve(uApprover, id, "no-es-hex"); code != 400 {
		t.Fatalf("hash mal formado: %d", code)
	}
	// identidades que no pueden aprobar
	if code, _ := r.approve(uAgent, id, r.hashOf(id)); code != 403 {
		t.Fatalf("el agente no es aprobador: %d", code)
	}
	if code, _ := r.approve(uStranger, id, r.hashOf(id)); code != 403 {
		t.Fatalf("identidad desconocida: %d", code)
	}
	if code, _ := r.approve(uApproverB, id, r.hashOf(id)); code != 403 && code != 404 {
		t.Fatalf("aprobador sin permiso en la cuenta: %d", code)
	}
	// canal del agente: no existe la ruta de aprobación
	if code, _ := r.do(uApprover, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": r.hashOf(id)}); code != 404 && code != 403 && code != 405 {
		t.Fatalf("el canal del agente no debe aprobar: %d", code)
	}
	// cancelada, rechazada y expirada
	idC := newOp("<html>cancelada</html>")
	r.do(uAgent, "POST", "/v1/operations/"+idC+"/cancel", nil)
	if code, _ := r.approve(uApprover, idC, r.hashOf(idC)); code != 409 {
		t.Fatalf("cancelada: %d", code)
	}
	idR := newOp("<html>rechazada</html>")
	r.adm(uApprover, "POST", "/admin/v1/operations/"+idR+"/reject", nil)
	if code, _ := r.approve(uApprover, idR, r.hashOf(idR)); code != 409 {
		t.Fatalf("rechazada: %d", code)
	}
	idE := newOp("<html>expira</html>")
	hE := r.hashOf(idE)
	r.clk.Advance(16 * time.Minute)
	if code, _ := r.approve(uApprover, idE, hE); code != 410 {
		t.Fatalf("expirada: %d", code)
	}
	if exec() != 0 {
		t.Fatalf("Execute no debía invocarse en ningún caso anterior: %d", exec())
	}
	if r.A.Writes() != 0 {
		t.Fatal("no debe haber escrituras en Brevo")
	}
}

func TestNucleoExigeAuditoriaEstrictaAntesDeEjecutar(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{failAudit: &failingSink{after: 1}})) // el 1.º evento (prepare) se acepta; el siguiente falla
	r.A.Add("A1", "s", false, "<html>base</html>")
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	if id == "" {
		t.Fatal("la preparación (1.er evento) debía aceptarse")
	}
	code, _ := r.approve(uApprover, id, r.hashOf(id))
	if code != 500 {
		t.Fatalf("sin auditoría no se ejecuta: %d", code)
	}
	if _, _, ex := sp.n(); ex != 0 || r.A.Writes() != 0 {
		t.Fatal("no debe ejecutarse nada si la auditoría falla")
	}
	if st := r.state(id); st != ops.Failed {
		t.Fatalf("la operación debe quedar cerrada (failed), no pendiente de reintento: %s", st)
	}
}

func TestNucleoNuncaReintentaUnaOperacionIndeterminada(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{}))
	sp.execFn = func(a connector.Approved) connector.Outcome {
		return connector.Outcome{Result: connector.Indeterminate, Code: "x_uncertain_http_502", RemoteHTTP: 502, ResultID: 0}
	}
	_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
	h := r.hashOf(id)
	if code, body := r.approve(uApprover, id, h); code != 502 || !strings.Contains(body, "INDETERMINADO") {
		t.Fatalf("%d %s", code, body)
	}
	if st := r.state(id); st != ops.Indeterminate {
		t.Fatal(st)
	}
	if code, _ := r.approve(uApprover, id, h); code != 409 {
		t.Fatalf("no se puede aprobar de nuevo: %d", code)
	}
	if code, b, _ := r.prepare(uAgent, "tienda-a", createBody(secretHTML)); code != 409 || !strings.Contains(b, "reconciliation_required") {
		t.Fatalf("operación equivalente bloqueada: %d %s", code, b)
	}
	// tras un reinicio sigue sin reintentarse
	r2, sp2 := withSpy(r.restart(rigOpts{}))
	if code, _ := r2.approve(uApprover, id, h); code != 409 {
		t.Fatalf("tras reinicio: %d", code)
	}
	if _, _, ex := sp.n(); ex != 1 {
		t.Fatalf("Execute solo una vez: %d", ex)
	}
	if _, _, ex := sp2.n(); ex != 0 {
		t.Fatal("el servidor reiniciado no debe reejecutar")
	}
}

func TestNucleoTraduceResultadosDelConectorAEstados(t *testing.T) {
	cases := []struct {
		name string
		out  connector.Outcome
		code int
		st   ops.State
	}{
		{"ejecutada", connector.Outcome{Result: connector.Executed, ResultID: 42}, 200, ops.Executed},
		{"fallo confirmado", connector.Outcome{Result: connector.Failed, Code: "brevo_http_400"}, 502, ops.Failed},
		{"base remota cambiada", connector.Outcome{Result: connector.Stale, Code: "remote_changed"}, 409, ops.Stale},
		{"incierta", connector.Outcome{Result: connector.Indeterminate, Code: "x", RemoteHTTP: 500}, 502, ops.Indeterminate},
	}
	for _, c := range cases {
		r, sp := withSpy(newRig(t, rigOpts{}))
		out := c.out
		sp.execFn = func(connector.Approved) connector.Outcome { return out }
		_, _, id := r.prepare(uAgent, "tienda-a", createBody(secretHTML))
		if code, _ := r.approve(uApprover, id, r.hashOf(id)); code != c.code {
			t.Errorf("%s: código %d", c.name, code)
		}
		if st := r.state(id); st != c.st {
			t.Errorf("%s: estado %s", c.name, st)
		}
		rec, _ := r.store.Get(id)
		if c.st == ops.Executed && rec.ResultID != 42 {
			t.Errorf("%s: resultado %d", c.name, rec.ResultID)
		}
		if c.st == ops.Indeterminate && (rec.RemoteHTTP != 500 || rec.ErrorCode != "x") {
			t.Errorf("%s: evidencia %+v", c.name, rec)
		}
	}
}

func TestNucleoNoInvocaAlConectorSinPermisoNiCuentaValida(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{}))
	r.A.Add("A1", "s", false, "<html>base</html>")
	r.do(uStranger, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)                          // sin identidad
	r.do(uOther, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)                             // sin permiso en a
	r.do(uAgent, "GET", "/v1/accounts/tienda-c/brevo/templates/1", nil)                           // sin permiso (get) y deshabilitada
	r.do(uAgent, "GET", "/v1/accounts/nadie/brevo/templates", nil)                                // inexistente
	r.do(uApprover, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)                          // aprobador en el canal del agente
	r.do(uOther, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>x</html>"))        // preparar sin permiso
	r.do(uAgent, "POST", "/v1/accounts/tienda-b/operations", createBody("<html>x</html>"))        // sin permiso de crear en b
	r.do(uAgent, "POST", "/v1/accounts/tienda-a/operations", map[string]string{"kind": "delete"}) // kind inválido
	if rd, pr, ex := sp.n(); rd != 0 || pr != 0 || ex != 0 {
		t.Fatalf("el conector no debe invocarse sin identidad/permiso/cuenta: reads=%d prepares=%d executes=%d", rd, pr, ex)
	}
	// con permiso sí
	if code, _ := r.get("/v1/accounts/tienda-a/brevo/templates"); code != 200 {
		t.Fatal(code)
	}
	if rd, _, _ := sp.n(); rd != 1 {
		t.Fatal(rd)
	}
}

func TestNucleoDepuraSecretosDeLosFallosDelConector(t *testing.T) {
	r, sp := withSpy(newRig(t, rigOpts{}))
	var leaked string
	sp.readFn = func(k connector.Secret) (connector.ReadResult, *connector.Failure) {
		key, err := k()
		if err != nil {
			t.Fatal(err)
		}
		leaked = key
		return connector.ReadResult{}, &connector.Failure{Status: 502, Msg: "fallo con " + key + " dentro"}
	}
	code, body := r.get("/v1/accounts/tienda-a/brevo/templates")
	if !r.srv.red.Registered(leaked) {
		t.Fatal("la credencial entregada al conector debe quedar registrada en el depurador")
	}
	if code != 502 || strings.Contains(body, leaked) || strings.Contains(body, "xkeysib-") || !strings.Contains(body, "[redactado]") {
		t.Fatalf("la respuesta debe salir depurada: %d %q", code, body)
	}
	sp.prepFn = func(k connector.Secret) (connector.Prepared, *connector.Failure) {
		key, _ := k()
		return connector.Prepared{}, &connector.Failure{Status: 409, Tag: "stale_base", Msg: "x " + key, Audit: true}
	}
	code, body, _ = r.prepare(uAgent, "tienda-a", createBody("<html>contenido</html>"))
	if code != 409 || strings.Contains(body, leaked) || strings.Contains(body, "xkeysib-") {
		t.Fatalf("%d %q", code, body)
	}
	r.noLeak(body)
	// el sumidero de auditoría rechaza (fail-closed) un evento con el secreto, con o sin prefijo
	if err := r.srv.aud.Write(audit.Event{Event: "x", Outcome: "ok", Operation: "op-" + leaked}); err == nil {
		t.Fatal("la auditoría debe rechazar eventos con el secreto cargado")
	}
	r.srv.red.Add("literal-sin-prefijo-conocido")
	if err := r.srv.aud.Write(audit.Event{Event: "x", Outcome: "ok", Operation: "literal-sin-prefijo-conocido"}); err == nil {
		t.Fatal("la auditoría debe rechazar secretos registrados aunque no tengan prefijo conocido")
	}
	if err := r.srv.aud.Write(audit.Event{Event: "x", Outcome: "ok", Operation: "templates.list"}); err != nil {
		t.Fatalf("un evento normal debe aceptarse: %v", err)
	}
}
