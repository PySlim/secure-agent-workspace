package brevoconn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/ops"
)

const key = "xkeysib-FAKE-ADAPTER-00000000000001"

var tg = connector.Target{ID: "acct-a", Alias: "tienda-a"}

func setup(t *testing.T) (*Connector, *brevotest.Store, *[]string) {
	t.Helper()
	f := brevotest.New(t)
	var logs []string
	c := New(f.Client(), func(format string, a ...any) { logs = append(logs, fmt.Sprintf(format, a...)) })
	return c, f.Store(key), &logs
}

func okKey() (string, error)      { return key, nil }
func missingKey() (string, error) { return "", fmt.Errorf("%w", accounts.ErrCredentialMissing) }

func TestDescriptorCoincideConLasOperacionesDeLaPolitica(t *testing.T) {
	d := New(nil, nil).Descriptor()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	r := connector.NewRegistry()
	if err := r.Register(New(nil, nil)); err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, o := range d.Ops() {
		ops = append(ops, `"`+string(o)+`"`)
	}
	pol := `{"version":1,"identities":[{"name":"ag","uid":1,"role":"agent"}],"grants":[{"identity":"ag","account":"tienda-a","operations":[` + strings.Join(ops, ",") + `]}]}`
	p, err := auth.Parse([]byte(pol))
	if err != nil {
		t.Fatalf("la política debe admitir exactamente las operaciones del conector: %v", err)
	}
	for _, o := range d.Ops() {
		if !p.Allowed(1, "tienda-a", string(o)) {
			t.Errorf("%s no permitida", o)
		}
	}
	// lo que la política NO admite para un agente no está declarado como operación del conector
	for _, o := range []string{auth.OpApprove, "templates.delete"} {
		if _, ok := r.OwnerOf(connector.Op(o)); ok {
			t.Errorf("%s no debe pertenecer al conector", o)
		}
	}
	if !d.IsWrite(auth.OpCreate) || !d.IsWrite(auth.OpUpdate) || d.IsWrite(auth.OpList) || d.IsWrite(auth.OpGet) {
		t.Fatal("clasificación lectura/escritura")
	}
}

func TestLectura(t *testing.T) {
	c, st, _ := setup(t)
	st.Add("P1", "A1", false, "<html>uno</html>")
	res, f := c.Read(context.Background(), tg, okKey, connector.ReadRequest{Op: auth.OpGet, Params: map[string]string{"id": "1"}})
	if f != nil {
		t.Fatal(f)
	}
	m := res.Body.(map[string]any)
	if m["sha256"] != HashHTML("<html>uno</html>") || m["name"] != "P1" {
		t.Fatalf("%v", m)
	}
	res, f = c.Read(context.Background(), tg, okKey, connector.ReadRequest{Op: auth.OpList})
	if f != nil || res.Body.(map[string]any)["count"] != 1 {
		t.Fatalf("%v %v", res, f)
	}
	for _, id := range []string{"", "abc", "0", "-3"} {
		if _, f := c.Read(context.Background(), tg, okKey, connector.ReadRequest{Op: auth.OpGet, Params: map[string]string{"id": id}}); f == nil || f.Status != 400 || f.Text() != "ID inválido" {
			t.Errorf("id %q: %v", id, f)
		}
	}
	if _, f := c.Read(context.Background(), tg, okKey, connector.ReadRequest{Op: "templates.delete"}); f == nil || f.Status != 500 {
		t.Fatal("operación no soportada")
	}
	// credencial ausente: 503 en v0.2, 502 genérico en rutas v0.1
	_, f = c.Read(context.Background(), tg, missingKey, connector.ReadRequest{Op: auth.OpList})
	if f == nil || f.Status != 503 || !strings.HasPrefix(f.Text(), "credential_missing:") {
		t.Fatalf("%v", f)
	}
	_, f = c.Read(context.Background(), tg, missingKey, connector.ReadRequest{Op: auth.OpList, Legacy: true})
	if f == nil || f.Status != 502 || f.Text() != "No se pudieron consultar plantillas" {
		t.Fatalf("%v", f)
	}
	st.SetFail("GET", 500)
	if _, f = c.Read(context.Background(), tg, okKey, connector.ReadRequest{Op: auth.OpGet, Params: map[string]string{"id": "1"}}); f == nil || f.Status != 502 || f.Text() != "No se pudo consultar la plantilla" {
		t.Fatalf("%v", f)
	}
}

func req(m map[string]any) []byte { b, _ := json.Marshal(m); return b }

func TestClassify(t *testing.T) {
	c := New(nil, nil)
	if op, f := c.Classify(req(map[string]any{"kind": "create"})); f != nil || op != auth.OpCreate {
		t.Fatal(op, f)
	}
	if op, f := c.Classify(req(map[string]any{"kind": "update"})); f != nil || op != auth.OpUpdate {
		t.Fatal(op, f)
	}
	if _, f := c.Classify(req(map[string]any{"kind": "delete"})); f == nil || f.Text() != "invalid_request: kind debe ser create o update" {
		t.Fatal(f)
	}
	for _, raw := range []string{"", "no json", `{"kind":"create","zzz":1}`, `[1]`} {
		if _, f := c.Classify([]byte(raw)); f == nil || f.Status != 400 || f.Text() != "invalid_request: JSON inválido" {
			t.Errorf("%q: %v", raw, f)
		}
	}
}

func createReq(html string) []byte {
	return req(map[string]any{"kind": "create", "name": "Nueva", "subject": "S", "senderEmail": "a@b.test", "senderName": "R", "htmlContent": html})
}

func TestPrepararCreateYValidaciones(t *testing.T) {
	c, _, _ := setup(t)
	p, f := c.Prepare(context.Background(), tg, okKey, createReq("<html>nuevo</html>"))
	if f != nil {
		t.Fatal(f)
	}
	want := ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "Nueva", Subject: "S", SenderEmail: "a@b.test", SenderName: "R", HTML: "<html>nuevo</html>"}
	if string(p.Body) != string(want.Canonical()) || p.Kind != "create" || p.EquivName != "Nueva" || p.EquivID != 0 {
		t.Fatalf("el cuerpo preparado debe ser el payload canónico de v0.2.0: %s", p.Body)
	}
	bad := map[string][]byte{
		"HTML corto":      createReq("<p>x</p>"),
		"HTML enorme":     createReq(strings.Repeat("x", MaxHTML+1)),
		"sin nombre":      req(map[string]any{"kind": "create", "subject": "S", "senderEmail": "a@b.test", "htmlContent": "<html>nuevo</html>"}),
		"con templateId":  req(map[string]any{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "templateId": 3, "htmlContent": "<html>nuevo</html>"}),
		"con expectedSHA": req(map[string]any{"kind": "create", "name": "N", "subject": "S", "senderEmail": "a@b.test", "expectedSHA256": strings.Repeat("a", 64), "htmlContent": "<html>nuevo</html>"}),
	}
	for name, raw := range bad {
		if _, f := c.Prepare(context.Background(), tg, okKey, raw); f == nil || f.Status != 400 || f.Audit {
			t.Errorf("%s: %v", name, f)
		}
	}
}

func TestPrepararUpdate(t *testing.T) {
	c, st, _ := setup(t)
	id := st.Add("P", "A", false, "<html>base</html>")
	act := st.Add("Act", "A", true, "<html>activa</html>")
	up := func(tid int, base string) []byte {
		return req(map[string]any{"kind": "update", "templateId": tid, "htmlContent": "<html>nuevo</html>", "expectedSHA256": base})
	}
	p, f := c.Prepare(context.Background(), tg, okKey, up(id, HashHTML("<html>base</html>")))
	if f != nil || p.EquivID != id || p.EquivName != "P" {
		t.Fatalf("%v %+v", f, p)
	}
	pl, _ := ops.PayloadFromBody(p.Body)
	if pl.Name != "P" || pl.Subject != "A" || pl.BaseSHA256 != HashHTML("<html>base</html>") || pl.TemplateID != id {
		t.Fatalf("%+v", pl)
	}
	if _, f = c.Prepare(context.Background(), tg, okKey, up(id, strings.Repeat("0", 64))); f == nil || f.Status != 409 || f.Tag != "stale_base" || !f.Audit {
		t.Fatalf("base obsoleta: %v", f)
	}
	if _, f = c.Prepare(context.Background(), tg, okKey, up(act, HashHTML("<html>activa</html>"))); f == nil || f.Status != 403 || f.Tag != "template_active" || !f.Audit {
		t.Fatalf("activa: %v", f)
	}
	if _, f = c.Prepare(context.Background(), tg, okKey, up(99, HashHTML("x"))); f == nil || f.Status != 502 || f.Text() != "No se pudo verificar la plantilla existente" {
		t.Fatalf("remota: %v", f)
	}
	if _, f = c.Prepare(context.Background(), tg, missingKey, up(id, HashHTML("<html>base</html>"))); f == nil || f.Status != 503 {
		t.Fatalf("sin credencial: %v", f)
	}
	for name, raw := range map[string][]byte{
		"sin id":      req(map[string]any{"kind": "update", "htmlContent": "<html>nuevo</html>", "expectedSHA256": HashHTML("x")}),
		"hash no hex": up(id, "xyz"),
		"con nombre":  req(map[string]any{"kind": "update", "templateId": id, "name": "N", "htmlContent": "<html>nuevo</html>", "expectedSHA256": HashHTML("x")}),
	} {
		if _, f := c.Prepare(context.Background(), tg, okKey, raw); f == nil || f.Status != 400 {
			t.Errorf("%s: %v", name, f)
		}
	}
}

func approved(p ops.Payload, rid int) connector.Approved {
	return connector.Approved{OpID: "op1", Kind: string(p.Kind), Body: p.Canonical(), ResourceID: rid}
}

func TestEjecutarCreate(t *testing.T) {
	c, st, logs := setup(t)
	p := ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "Nueva", Subject: "S", SenderEmail: "a@b.test", SenderName: "R", HTML: "<html>nuevo</html>"}
	out := c.Execute(context.Background(), tg, okKey, approved(p, 0))
	if out.Result != connector.Executed || out.ResultID <= 0 || out.Code != "" {
		t.Fatalf("%+v", out)
	}
	if st.Tpl(out.ResultID).Active || st.Tpl(out.ResultID).HTML != "<html>nuevo</html>" {
		t.Fatal("la plantilla creada debe quedar inactiva con el HTML aprobado")
	}
	if len(*logs) != 1 || !strings.HasPrefix((*logs)[0], "Brevo CREATE plantilla id=") || !strings.HasSuffix((*logs)[0], "cuenta=tienda-a op=op1") {
		t.Fatalf("%v", *logs)
	}
	// fallo confirmado
	st.SetFail("POST", 400)
	if out = c.Execute(context.Background(), tg, okKey, approved(p, 0)); out.Result != connector.Failed || out.Code != "brevo_http_400" {
		t.Fatalf("%+v", out)
	}
	st.SetFail("POST", 0)
	// sin credencial: nada se envió
	if out = c.Execute(context.Background(), tg, missingKey, approved(p, 0)); out.Result != connector.Failed || out.Code != "credential_missing" {
		t.Fatalf("%+v", out)
	}
	// respuestas inciertas
	before := len(st.CallsOf("POST"))
	for _, m := range []string{brevotest.Lose502, brevotest.Lose500, brevotest.LoseDrop, brevotest.LoseGarble, brevotest.LoseNoID, brevotest.LoseBody} {
		st.SetLose("POST", m)
		out = c.Execute(context.Background(), tg, okKey, approved(p, 0))
		if out.Result != connector.Indeterminate || out.Code == "" {
			t.Errorf("%s: debe ser indeterminado: %+v", m, out)
		}
	}
	if got := len(st.CallsOf("POST")) - before; got != 6 {
		t.Errorf("una llamada por ejecución, sin reintentos internos: %d", got)
	}
}

func TestEjecutarUpdate(t *testing.T) {
	c, st, _ := setup(t)
	id := st.Add("P", "A", false, "<html>base</html>")
	p := ops.Payload{V: 1, Kind: ops.Update, AccountID: "acct-a", Alias: "tienda-a", TemplateID: id, Name: "P", Subject: "A", HTML: "<html>nuevo</html>", BaseSHA256: HashHTML("<html>base</html>")}
	out := c.Execute(context.Background(), tg, okKey, approved(p, id))
	if out.Result != connector.Executed || out.ResultID != id || st.Tpl(id).HTML != "<html>nuevo</html>" {
		t.Fatalf("%+v", out)
	}
	puts := st.CallsOf("PUT")
	if len(puts) != 1 || string(puts[0].Body) != string(req(map[string]any{"htmlContent": "<html>nuevo</html>"})) {
		t.Fatalf("solo debe enviarse htmlContent (%d PUT): %q", len(puts), puts[0].Body)
	}
	// la base remota cambió → stale, sin PUT
	st.SetHTML(id, "<html>editado por otro</html>")
	n := len(st.CallsOf("PUT"))
	if out = c.Execute(context.Background(), tg, okKey, approved(p, id)); out.Result != connector.Stale || out.Code != "remote_changed" || len(st.CallsOf("PUT")) != n {
		t.Fatalf("%+v", out)
	}
	// activa → falla sin escribir
	st.SetHTML(id, "<html>base</html>")
	st.SetActive(id, true)
	if out = c.Execute(context.Background(), tg, okKey, approved(p, id)); out.Result != connector.Failed || out.Code != "template_active" || len(st.CallsOf("PUT")) != n {
		t.Fatalf("%+v", out)
	}
	st.SetActive(id, false)
	// PUT con respuesta perdida → indeterminado, conserva el id
	st.SetLose("PUT", brevotest.Lose502)
	if out = c.Execute(context.Background(), tg, okKey, approved(p, id)); out.Result != connector.Indeterminate || out.ResultID != id || out.RemoteHTTP != 502 || out.Code != "brevo_uncertain_http_502" {
		t.Fatalf("%+v", out)
	}
	st.SetLose("PUT", "")
	// lectura previa fallida → fallo confirmado (no se escribió)
	st.SetFail("GET", 500)
	if out = c.Execute(context.Background(), tg, okKey, approved(p, id)); out.Result != connector.Failed || out.Code != "brevo_http_500" {
		t.Fatalf("%+v", out)
	}
	// payload ilegible
	if out = c.Execute(context.Background(), tg, okKey, connector.Approved{Kind: "create", Body: []byte("x")}); out.Result != connector.Failed || out.Code != "invalid_payload" {
		t.Fatalf("%+v", out)
	}
}

func TestVerificar(t *testing.T) {
	c, st, _ := setup(t)
	base, neu := "<html>base</html>", "<html>nuevo</html>"
	id := st.Add("P", "A", false, base)
	ev := connector.Evidence{Kind: "update", ResourceID: id, ContentSHA256: HashHTML(neu), BaseSHA256: HashHTML(base)}
	chk := func(e connector.Evidence, want string) connector.Proof {
		t.Helper()
		p, err := c.Verify(context.Background(), tg, okKey, e)
		if err != nil || p.State != want {
			t.Fatalf("esperado %s: %+v %v", want, p, err)
		}
		return p
	}
	chk(ev, connector.ProofNotApplied)
	st.SetHTML(id, neu)
	if p := chk(ev, connector.ProofApplied); len(p.IDs) != 1 || p.IDs[0] != id {
		t.Fatal(p)
	}
	st.SetHTML(id, "<html>otro</html>")
	chk(ev, connector.ProofInconclusive)

	cr := connector.Evidence{Kind: "create", ContentSHA256: HashHTML(neu), TargetName: " nueva "}
	chk(cr, connector.ProofNotApplied) // ninguna plantilla se llama «nueva»
	st.Add("NUEVA", "S", false, "<html>distinto</html>")
	chk(cr, connector.ProofInconclusive) // mismo nombre (sin distinguir mayúsculas), otro HTML
	nid := st.Add("Nueva", "S", false, neu)
	if p := chk(cr, connector.ProofApplied); len(p.IDs) != 1 || p.IDs[0] != nid {
		t.Fatal(p)
	}
	if _, err := c.Verify(context.Background(), tg, okKey, connector.Evidence{Kind: "create", ContentSHA256: "x"}); err == nil {
		t.Fatal("sin destino registrado")
	}
	if _, err := c.Verify(context.Background(), tg, missingKey, ev); !errors.Is(err, accounts.ErrCredentialMissing) {
		t.Fatalf("%v", err)
	}
}
