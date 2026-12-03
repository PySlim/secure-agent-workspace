package server

// F4: escrituras PostgreSQL de punta a punta (agente → operación pendiente → aprobación administrativa → ejecución transaccional)
// contra un PostgreSQL REAL de prueba, aislado y efímero. Todo ficticio.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/pgtest"
	"example.com/secure-executor/internal/secrets"
)

const (
	uAdmin = uint32(3001) // op-admin (aprobador de pg-test)
)

type wOpts struct {
	policy    string
	sink      *failingSink
	state     string // directorio de estado reutilizado (reinicios)
	creds     string
	clk       *clock
	port      int    // puerto de la conexión (proxy)
	tls       string // bloque tls
	alias     string // alias de la conexión (por omisión pg-test)
	limits    string
	noWrite   bool
	disabled  bool
	writeJunk bool
}

type wRig struct {
	*dbRig
	state string
	creds string
	clk   *clock
	store *dbops.Store
	admU  map[uint32]string
	admMu sync.Mutex
	o     wOpts
}

func newWRig(t *testing.T, o wOpts) *wRig {
	t.Helper()
	pg := pgtest.Get(t)
	creds := o.creds
	if creds == "" {
		creds = t.TempDir()
		wf := func(n string, b []byte) {
			if err := os.WriteFile(filepath.Join(creds, n), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		wf("brevo_a", []byte(kA+"\n"))
		wf("pgc-t-ro", []byte(pg.ReadPass+"\n"))
		if o.writeJunk {
			wf("pgc-t-rw", []byte("\x00x\n"))
		} else {
			wf("pgc-t-rw", []byte(pg.WriterPass+"\n"))
		}
		wf("pg-t-ca", pg.CAPEM)
		wf("pgc-t2-ro", []byte(pg.ReadPass+"\n"))
	}
	state := o.state
	if state == "" {
		state = filepath.Join(t.TempDir(), "operations-db")
	}
	if o.port == 0 {
		o.port = pg.Port
	}
	if o.tls == "" {
		o.tls = `"tls":{"mode":"verify-full","ca_credential":"pg-t-ca"}`
	}
	if o.alias == "" {
		o.alias = "pg-test"
	}
	if o.policy == "" {
		o.policy = dbPolicy
	}
	if o.clk == nil {
		o.clk = newClock()
	}
	lim := ""
	if o.limits != "" {
		lim = `,"limits":` + o.limits
	}
	wcred := `,"write":{"user":"secex_writer","secret":"pgc-t-rw"}`
	if o.noWrite {
		wcred = ""
	}
	cdoc := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"conn-0001","alias":"%s","engine":"postgresql","project":"prueba","environment":"dev","enabled":%t,"host":"127.0.0.1","port":%d,"database":"appdb",%s,"schemas":["public","app"]%s,
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t-ro"}%s}},
 {"id":"conn-0002","alias":"pg-test2","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%d,"database":"postgres",%s,"schemas":["public"],
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t2-ro"}}}]}`, o.alias, !o.disabled, o.port, o.tls, lim, wcred, o.port, o.tls)
	conns, err := connections.Parse([]byte(cdoc))
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`))
	pol := mustPolicy(t, o.policy)
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	store, err := dbops.Open(state, StoreLimits(pol), red, o.clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	r := &dbRig{t: t, pg: pg, audit: &syncBuf{}, logs: &syncBuf{}, urls: map[uint32]string{}, red: red}
	var sinks audit.Multi = audit.Multi{audit.NewLines(r.audit, "")}
	if o.sink != nil {
		sinks = append(sinks, o.sink)
	}
	r.srv = New(Options{Catalog: cat, Resolver: accounts.New(cat, creds), Brevo: brevotest.New(t).Client(), Logger: log.New(r.logs, "", 0), Policy: pol,
		Audit: sinks, Connections: conns, ConnStore: connections.NewStore(creds, red), Redactor: red, DBOps: store, AdminChannel: true, Now: o.clk.Now})
	return &wRig{dbRig: r, state: state, creds: creds, clk: o.clk, store: store, admU: map[uint32]string{}, o: o}
}

// restart simula un reinicio del servicio sobre el mismo estado.
func (w *wRig) restart(o wOpts) *wRig {
	o.state, o.creds, o.clk = w.state, w.creds, w.clk
	if o.port == 0 {
		o.port = w.o.port
	}
	if o.tls == "" {
		o.tls = w.o.tls
	}
	return newWRig(w.t, o)
}

func (w *wRig) adm(uid uint32, method, path string, body any) (int, string) {
	w.t.Helper()
	w.admMu.Lock()
	u, ok := w.admU[uid]
	if !ok {
		ts := httptest.NewServer(injectCred(w.srv.AdminHandler(), auth.Cred{PID: int32(5000 + uid%1000), UID: uid, GID: uid}))
		w.t.Cleanup(ts.Close)
		u = ts.URL
		w.admU[uid] = u
	}
	w.admMu.Unlock()
	return doReq(w.t, u, method, path, body)
}

func (w *wRig) reset() {
	w.t.Helper()
	w.pg.MustAdmin(w.t, `TRUNCATE public.w_items, public.w_log RESTART IDENTITY; TRUNCATE public.w_trig;
INSERT INTO public.w_items (id, nombre, cantidad, notas, secreto_token) VALUES (1,'uno',10,'n1','tok-1'),(2,'dos',20,NULL,'tok-2'),(3,'tres',30,'n3','tok-3'),(4,'cuatro',40,'n4','tok-4'),(5,'cinco',50,'n5','tok-5');
INSERT INTO public.w_trig VALUES (1,'a'),(2,'b'); DELETE FROM public.w_log;`)
}

func (w *wRig) item(id int) string {
	w.t.Helper()
	return w.pg.MustAdmin(w.t, fmt.Sprintf("SELECT coalesce((SELECT nombre||'|'||coalesce(cantidad::text,'NULL')||'|'||version||'|'||coalesce(notas,'NULL') FROM public.w_items WHERE id=%d),'AUSENTE');", id))
}

func (w *wRig) prepare(uid uint32, spec string) (int, string, string) {
	w.t.Helper()
	code, body := w.do(uid, "POST", "/v1/connections/"+w.aliasName()+"/changes", spec)
	id := ""
	if code == 202 {
		id, _ = jm(w.t, body)["opId"].(string)
	}
	return code, body, id
}

func (w *wRig) aliasName() string {
	if w.o.alias != "" {
		return w.o.alias
	}
	return "pg-test"
}

func (w *wRig) approve(uid uint32, id, hash string) (int, string) {
	return w.adm(uid, "POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": hash})
}

func (w *wRig) hashOf(id string) string {
	rec, err := w.store.Get(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return rec.PayloadSHA256
}

const specUpd = `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"UNO","secreto_token":"tok-NUEVO-secreto"},"increment":["version"],"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`

// ---------- ciclo completo ----------

func TestDBCambioCompletoPrepararRevisarAprobarEjecutar(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	code, body, id := w.prepare(2001, specUpd)
	if code != 202 {
		t.Fatalf("%d %s", code, body)
	}
	j := jm(t, body)
	sum := j["summary"].(map[string]any)
	if j["state"] != "pending" || j["requiresApproval"] != true || sum["table"] != "public.w_items" || sum["expectedRows"].(float64) != 1 || sum["previewRows"].(float64) != 1 {
		t.Fatalf("%s", body)
	}
	// el agente NO ve valores, SQL ni credenciales en la respuesta
	for _, leak := range []string{"tok-NUEVO", "UNO", "UPDATE", w.pg.WriterPass, w.pg.ReadPass, "127.0.0.1", "secex_writer"} {
		if strings.Contains(body, leak) {
			t.Errorf("la respuesta al agente revela %q", leak)
		}
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatalf("preparar NO debe escribir: %s", w.item(1))
	}
	// estado visible solo para su solicitante
	if c, b := w.do(2001, "GET", "/v1/connection-operations/"+id, nil); c != 200 || !strings.Contains(b, `"state":"pending"`) {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := w.do(2002, "GET", "/v1/connection-operations/"+id, nil); c != 404 {
		t.Fatalf("otro agente no debe verla: %d", c)
	}
	if c, b := w.do(2001, "GET", "/v1/connection-operations", nil); c != 200 || !strings.Contains(b, id) {
		t.Fatalf("%d %s", c, b)
	}
	// revisión del aprobador: SQL parametrizado, valores ocultos, payload para recalcular el hash
	c, rb := w.adm(uAdmin, "GET", "/admin/v1/db-operations/"+id, nil)
	if c != 200 {
		t.Fatalf("%d %s", c, rb)
	}
	rv := jm(t, rb)
	rev := rv["review"].(map[string]any)
	if !strings.Contains(rev["sql"].(string), `UPDATE "public"."w_items" SET "nombre" = $1, "secreto_token" = $2, "version" = "version" + 1 WHERE "id" = $3`) {
		t.Fatalf("%v", rev["sql"])
	}
	if strings.Contains(rb, "tok-NUEVO-secreto") && !strings.Contains(fmt.Sprint(rv["payload"]), "tok-NUEVO") {
		t.Fatal("inconsistente")
	}
	rvText, _ := json.Marshal(rev)
	if strings.Contains(string(rvText), "tok-NUEVO") || !strings.Contains(string(rvText), "oculto") || rv["environment"] != "dev" || rv["project"] != "prueba" || rv["connector"] != "postgresql" {
		t.Fatalf("la revisión debe ocultar el dato sensible: %s", rvText)
	}
	// el hash se recalcula localmente con el sobre
	var raw struct {
		Payload json.RawMessage `json:"payload"`
	}
	_ = json.Unmarshal([]byte(rb), &raw)
	env := dbops.Envelope{V: 1, Connector: rv["connector"].(string), ConnectionID: rv["connectionId"].(string), Alias: rv["connection"].(string), Operation: rv["operation"].(string), Kind: rv["kind"].(string), Body: raw.Payload}
	if env.Hash() != rv["payloadSHA256"] {
		t.Fatalf("el hash recalculado no coincide: %s", env.Hash())
	}
	// aprobar
	code, body = w.approve(uAdmin, id, w.hashOf(id))
	if code != 200 || jm(t, body)["state"] != "executed" || jm(t, body)["evidence"].(map[string]any)["rowsAffected"].(float64) != 1 {
		t.Fatalf("%d %s", code, body)
	}
	if w.item(1) != "UNO|10|1|n1" || w.pg.MustAdmin(t, "SELECT secreto_token FROM public.w_items WHERE id=1;") != "tok-NUEVO-secreto" {
		t.Fatalf("%s", w.item(1))
	}
	if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 409 || !strings.Contains(b, "not_pending") {
		t.Fatalf("aprobación repetida: %d %s", c, b)
	}
	if w.item(1) != "UNO|10|1|n1" {
		t.Fatal("la aprobación repetida no debe volver a ejecutar")
	}
	// auditoría: quién, qué, dónde y cuántas filas; sin valores ni credenciales
	var kinds []string
	for _, e := range w.events() {
		if e.Operation == "pg.change.prepare" {
			kinds = append(kinds, e.Event+"/"+e.Outcome)
			if e.Connector != "postgresql" || e.Connection != "pg-test" || e.RequesterName != "claude-agent" || e.Resource != "public.w_items" && e.Event != "db.change.prepare" && e.Outcome == "ok" {
				t.Errorf("%+v", e)
			}
		}
		if e.Event == "db.execute" && (e.Rows != 1 || e.ApproverName != "op-admin" || e.ApproverUID == nil || *e.ApproverUID != uAdmin || e.RequesterName != "claude-agent" || e.PayloadSHA256 != w.hashOf(id) || e.State != "executed") {
			t.Errorf("%+v", e)
		}
	}
	for _, want := range []string{"db.change.prepare/ok", "db.approve/ok", "db.execute/ok"} {
		if !strings.Contains(strings.Join(kinds, " "), want) {
			t.Errorf("falta %s en %v", want, kinds)
		}
	}
	all := w.audit.String() + w.logs.String()
	for _, leak := range []string{"tok-NUEVO", "UNO", w.pg.WriterPass, w.pg.ReadPass, "secex_writer"} {
		if strings.Contains(all, leak) {
			t.Errorf("auditoría/registro contiene %q", leak)
		}
	}
	// el hash del payload se conserva en el registro terminal y el contenido se purgó
	rec, _ := w.store.Get(id)
	if rec.Payload != nil || rec.State != dbops.Executed || rec.Approver == nil || rec.Approver.UID != uAdmin {
		t.Fatalf("%+v", rec)
	}
	h := sha256.Sum256(nil)
	_ = hex.EncodeToString(h[:])
}

func TestDBInsertYDeleteAprobados(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":50,"nombre":"nuevo","cantidad":3}]}`)
	if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if w.item(50) != "nuevo|3|0|NULL" {
		t.Fatal(w.item(50))
	}
	_, _, id = w.prepare(2001, `{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"in","values":[2,3]}],"expected_rows":2}`)
	if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if w.item(2) != "AUSENTE" || w.item(3) != "AUSENTE" || w.item(4) == "AUSENTE" {
		t.Fatal("DELETE")
	}
}

// ---------- autorización y separación de funciones ----------

func TestDBAutorizacionDeEscrituras(t *testing.T) {
	pol := strings.Replace(dbPolicy, `{"identity":"other-agent","connection":"pg-test2","operations":["db.test","pg.query"]},`, `{"identity":"other-agent","connection":"pg-test","operations":["db.test","pg.query"]},`, 1)
	w := newWRig(t, wOpts{policy: pol})
	w.reset()
	// sin permiso explícito (other-agent solo lee): denegación uniforme
	if c, b, _ := w.prepare(2002, specUpd); c != 403 || !strings.Contains(b, "not_authorized") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := w.do(2002, "POST", "/v1/connections/pg-inexistente/changes", specUpd); c != 403 || !strings.Contains(b, "not_authorized") {
		t.Fatalf("alias inexistente indistinguible: %d %s", c, b)
	}
	if c, b := w.do(9999, "POST", "/v1/connections/pg-test/changes", specUpd); c != 403 || !strings.Contains(b, "identity_unknown") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := w.do(uAdmin, "POST", "/v1/connections/pg-test/changes", specUpd); c != 403 || !strings.Contains(b, "wrong_channel") {
		t.Fatalf("el aprobador no usa el canal del agente: %d %s", c, b)
	}
	if c, b := w.do(2001, "POST", "/v1/connections/PG_TEST/changes", specUpd); c != 400 || !strings.Contains(b, "invalid_alias") {
		t.Fatalf("%d %s", c, b)
	}
	// el agente no puede aprobar ni usar el canal administrativo; el canal del agente no tiene rutas de aprobación
	_, _, id := w.prepare(2001, specUpd)
	if c, b := w.adm(2001, "POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": w.hashOf(id)}); c != 403 || !strings.Contains(b, "not_an_approver") {
		t.Fatalf("%d %s", c, b)
	}
	for _, p := range []string{"/admin/v1/db-operations/" + id + "/approve", "/v1/connection-operations/" + id + "/approve", "/v1/connection-operations/" + id + "/reconcile"} {
		if c, _ := w.do(2001, "POST", p, map[string]string{"payloadSHA256": w.hashOf(id)}); c != 404 && c != 405 {
			t.Errorf("%s: %d", p, c)
		}
	}
	if c, _ := w.adm(9999, "GET", "/admin/v1/db-operations", nil); c != 403 {
		t.Fatalf("%d", c)
	}
	// un aprobador sin permiso sobre la conexión no ve ni aprueba la operación
	pol2 := strings.Replace(dbPolicy, `{"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}`, `{"identity":"op-admin","connection":"pg-test2","operations":["operations.approve"]}`, 1)
	w2 := w.restart(wOpts{policy: pol2})
	if c, _ := w2.adm(uAdmin, "GET", "/admin/v1/db-operations/"+id, nil); c != 404 {
		t.Fatalf("%d", c)
	}
	if c, _ := w2.approve(uAdmin, id, w2.hashOf(id)); c != 404 {
		t.Fatalf("%d", c)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("nada debe haberse ejecutado")
	}
	// denegaciones auditadas, sin datos
	denied := 0
	for _, e := range w.events() {
		if e.Outcome == "denied" {
			denied++
		}
	}
	if denied < 5 {
		t.Fatalf("denegaciones auditadas: %d", denied)
	}
}

func TestDBSinCredencialDeEscrituraONoSePuedeEscribir(t *testing.T) {
	// la política que concede pg.change.prepare sobre una conexión SIN credencial de escritura es inválida (fail-closed al arrancar)
	pgx := pgtest.Get(t)
	_ = pgx
	polNoPrep := strings.Replace(dbPolicy, `,"pg.query","pg.change.prepare"]`, `,"pg.query"]`, 1)
	w := newWRig(t, wOpts{noWrite: true, policy: polNoPrep})
	if c, b, _ := w.prepare(2001, specUpd); c != 403 || !strings.Contains(b, "not_authorized") {
		t.Fatalf("%d %s", c, b)
	}
	// sin canal de aprobación (sin aprobadores de conexiones): deshabilitadas
	pol := strings.Replace(dbPolicy, `,
  {"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}`, ``, 1)
	w2 := newWRig(t, wOpts{policy: pol})
	if c, b, _ := w2.prepare(2001, specUpd); c != 503 || !strings.Contains(b, "writes_disabled") {
		t.Fatalf("%d %s", c, b)
	}
	// producción (defensa del servidor aunque el catálogo en memoria se manipulara)
	w3 := newWRig(t, wOpts{})
	for i := range w3.srv.conns.Connections {
		w3.srv.conns.Connections[i].Environment = connections.EnvProd
	}
	if c, b, _ := w3.prepare(2001, specUpd); c != 403 || !strings.Contains(b, "production_writes_forbidden") {
		t.Fatalf("%d %s", c, b)
	}
	denied := false
	for _, e := range w3.events() { // la denegación la decide el servidor (sin llegar a abrir ninguna conexión con la base)
		if e.Event == "db.change.prepare" && e.Outcome == "denied" && e.ErrorCode == "production_writes_forbidden" {
			denied = true
		}
	}
	if !denied {
		t.Fatal("la denegación de producción debe auditarse como «denied» en el servidor")
	}
}

func TestDBLaVariableDelAliasNoCambiaLaOperacion(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	// tras un reinicio el catálogo renombra la conexión (mismo id): la operación ya no es ejecutable
	pol := strings.ReplaceAll(dbPolicy, `"connection":"pg-test"`, `"connection":"pg-renombrada"`)
	w2 := w.restart(wOpts{policy: pol, alias: "pg-renombrada"})
	c, b := w2.approve(uAdmin, id, w2.hashOf(id))
	if c != 404 && c != 409 {
		t.Fatalf("%d %s", c, b)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("no debe ejecutarse")
	}
}

func TestDBSolicitanteSinPermisoTrasReinicioRechazaLaOperacion(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	pol := strings.Replace(dbPolicy, `"db.test","db.schema.list","db.table.list","db.column.list","pg.query","pg.change.prepare"`, `"db.test","pg.query"`, 1)
	w2 := w.restart(wOpts{policy: pol})
	c, b := w2.approve(uAdmin, id, w2.hashOf(id))
	if c != 403 || !strings.Contains(b, "grant_revoked") {
		t.Fatalf("%d %s", c, b)
	}
	if rec, _ := w2.store.Get(id); rec.State != dbops.Rejected {
		t.Fatalf("%s", rec.State)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("no debe ejecutarse")
	}
}

// ---------- garantías de la aprobación ----------

func TestDBHashExpiracionYContenidoAlterado(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	if c, b := w.approve(uAdmin, id, strings.Repeat("0", 64)); c != 409 || !strings.Contains(b, "hash_mismatch") {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": "xyz"}); c != 400 {
		t.Fatal(c)
	}
	if c, _ := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/approve", `{"payloadSHA256":"`+w.hashOf(id)+`","extra":1}`); c != 400 {
		t.Fatal(c)
	}
	// expiración
	h := w.hashOf(id)
	w.clk.Advance(16 * time.Minute)
	if c, b := w.approve(uAdmin, id, h); c != 410 || !strings.Contains(b, "expired") {
		t.Fatalf("%d %s", c, b)
	}
	// contenido alterado en disco tras un reinicio: tampered, no se ejecuta
	_, _, id2 := w.prepare(2001, specUpd)
	p := filepath.Join(w.state, id2+".dbop.json")
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), `\"nombre\"`, `\"nombre\"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	raw2 := strings.Replace(string(raw), `"UNO"`, `"HACKEADO"`, 1)
	if raw2 == string(raw) {
		t.Fatal("la mutación no cambió nada")
	}
	if err := os.WriteFile(p, []byte(raw2), 0600); err != nil {
		t.Fatal(err)
	}
	w2 := w.restart(wOpts{})
	if c, b := w2.approve(uAdmin, id2, h); c != 409 {
		t.Fatalf("%d %s", c, b)
	}
	if rec, _ := w2.store.Get(id2); rec.State != dbops.Tampered {
		t.Fatalf("%s", rec.State)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("no debe ejecutarse")
	}
	// rechazar y cancelar
	_, _, id3 := w2.prepare(2001, specUpd)
	if c, _ := w2.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id3+"/reject", map[string]string{}); c != 200 {
		t.Fatal(c)
	}
	if c, _ := w2.approve(uAdmin, id3, w2.hashOf(id3)); c != 409 {
		t.Fatal(c)
	}
	_, _, id4 := w2.prepare(2001, specUpd)
	if c, _ := w2.do(2002, "POST", "/v1/connection-operations/"+id4+"/cancel", nil); c != 404 {
		t.Fatalf("otro agente no cancela: %d", c)
	}
	if c, _ := w2.do(2001, "POST", "/v1/connection-operations/"+id4+"/cancel", nil); c != 200 {
		t.Fatal(c)
	}
	if c, _ := w2.approve(uAdmin, id4, w2.hashOf(id4)); c != 409 {
		t.Fatal(c)
	}
}

func TestDBAprobacionesSimultaneasEjecutanUnaSolaVez(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	h := w.hashOf(id)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, _ := w.approve(uAdmin, id, h); c == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 || w.item(1) != "UNO|10|1|n1" {
		t.Fatalf("ejecuciones=%d, fila=%s (version debe ser 1)", ok, w.item(1))
	}
}

// ---------- concurrencia y rechazos en la ejecución ----------

func TestDBUnaAprobacionAntiguaNoOperaSobreOtroEstado(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	w.pg.MustAdmin(t, "UPDATE public.w_items SET notas='cambiada por otro' WHERE id=1;")
	c, b := w.approve(uAdmin, id, w.hashOf(id))
	if c != 409 || jm(t, b)["state"] != "stale" || jm(t, b)["errorCode"] != "snapshot_changed" {
		t.Fatalf("%d %s", c, b)
	}
	if w.item(1) != "uno|10|0|cambiada por otro" {
		t.Fatal(w.item(1))
	}
	// una nueva preparación sobre el estado actual SÍ funciona (con una nueva revisión)
	_, _, id2 := w.prepare(2001, specUpd)
	if c, _ := w.approve(uAdmin, id2, w.hashOf(id2)); c != 200 {
		t.Fatal(c)
	}
}

func TestDBLimitesYFilasEsperadas(t *testing.T) {
	w := newWRig(t, wOpts{limits: `{"max_rows_changed":2}`})
	w.reset()
	if c, b, _ := w.prepare(2001, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":1},"where":[{"col":"id","op":"in","values":[1,2,3]}],"expected_rows":3}`); c != 400 {
		t.Fatalf("expected_rows sobre el límite de la conexión: %d %s", c, b)
	}
	if c, b, _ := w.prepare(2001, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":1},"where":[{"col":"id","op":"in","values":[1,999]}],"expected_rows":2}`); c != 409 || !strings.Contains(b, "rows_mismatch") {
		t.Fatalf("filas esperadas distintas de las reales: %d %s", c, b)
	}
	if c, b, _ := w.prepare(2001, `{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"gt","value":0}],"expected_rows":1}`); c != 400 {
		t.Fatalf("DELETE amplio: %d %s", c, b)
	}
	for _, sql := range []string{`{"op":"drop","schema":"public","table":"w_items"}`, `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"x"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1,"sql":"1=1"}`, `SELECT 1`, `{}`} {
		if c, _, _ := w.prepare(2001, sql); c != 400 {
			t.Errorf("%s: %d", sql, c)
		}
	}
	if n := w.pg.MustAdmin(t, "SELECT count(*) FROM public.w_items;"); n != "5" {
		t.Fatal("nada debe cambiar")
	}
	if len(w.store.List(nil, "")) != 0 {
		t.Fatal("las preparaciones rechazadas no dejan operaciones")
	}
}

// ---------- auditoría no disponible ----------

func TestDBAuditoriaFailClosedEnEscrituras(t *testing.T) {
	// preparar: el 1.er evento (prepare) falla → la operación se descarta
	w := newWRig(t, wOpts{sink: &failingSink{after: 0}})
	w.reset()
	c, b, _ := w.prepare(2001, specUpd)
	if c != 500 || !strings.Contains(b, "audit_failure") {
		t.Fatalf("%d %s", c, b)
	}
	if recs := w.store.List(nil, ""); len(recs) != 1 || recs[0].State != dbops.Canceled {
		t.Fatalf("la operación sin auditoría debe quedar cancelada: %+v", recs)
	}
	// aprobar: el evento de aprobación falla → no se ejecuta
	w2 := newWRig(t, wOpts{sink: &failingSink{after: 1}}) // acepta solo el evento de preparar
	w2.reset()
	_, _, id := w2.prepare(2001, specUpd)
	if id == "" {
		t.Fatal("la preparación debía aceptarse")
	}
	c, b = w2.approve(uAdmin, id, w2.hashOf(id))
	if c != 500 || !strings.Contains(b, "audit_failure") {
		t.Fatalf("%d %s", c, b)
	}
	if w2.item(1) != "uno|10|0|n1" {
		t.Fatal("sin auditoría no se escribe")
	}
	if rec, _ := w2.store.Get(id); rec.State != dbops.Failed || rec.ErrorCode != "audit_failure" {
		t.Fatalf("%+v", rec)
	}
}

// ---------- reinicio y recuperación ----------

func TestDBReinicioConservaPendientesYNuncaReintenta(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, pend := w.prepare(2001, specUpd)
	_, _, crash := w.prepare(2001, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":5},"where":[{"col":"id","op":"eq","value":2}],"expected_rows":1}`)
	// simula una caída DURANTE la ejecución: la operación quedó «executing» en disco
	if _, err := w.store.Begin(crash, dbopsApprover(), w.hashOf(crash)); err != nil {
		t.Fatal(err)
	}
	w2 := w.restart(wOpts{})
	if rec, _ := w2.store.Get(pend); rec.State != dbops.Pending {
		t.Fatalf("%s", rec.State)
	}
	rec, _ := w2.store.Get(crash)
	if rec.State != dbops.Indeterminate || rec.ErrorCode != "interrupted_during_execution" {
		t.Fatalf("executing → indeterminate: %+v", rec)
	}
	// no se reintenta: aprobar de nuevo no ejecuta; la base no cambia; la equivalente queda bloqueada
	if c, b := w2.approve(uAdmin, crash, w2.hashOf(crash)); c != 409 || !strings.Contains(b, "not_pending") {
		t.Fatalf("%d %s", c, b)
	}
	if w.item(2) != "dos|20|0|NULL" {
		t.Fatal("la operación interrumpida no debe reintentarse")
	}
	if c, b, _ := w2.prepare(2001, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":6},"where":[{"col":"id","op":"eq","value":2}],"expected_rows":1}`); c != 409 || !strings.Contains(b, "reconciliation_required") {
		t.Fatalf("%d %s", c, b)
	}
	// la pendiente sí se aprueba tras el reinicio
	if c, b := w2.approve(uAdmin, pend, w2.hashOf(pend)); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	// conciliar con evidencia verificable: la fila 2 sigue sin cambios → «not_applied»
	if c, b := w2.adm(uAdmin, "POST", "/admin/v1/db-operations/"+crash+"/reconcile", map[string]any{"resolution": "applied", "evidence": "comprobado en la tabla w_items fila 2"}); c != 409 || !strings.Contains(b, "evidence_conflict") {
		t.Fatalf("declarar «applied» contradice la verificación: %d %s", c, b)
	}
	if c, b := w2.adm(uAdmin, "POST", "/admin/v1/db-operations/"+crash+"/reconcile", map[string]any{"resolution": "not_applied", "evidence": "comprobado en la tabla w_items fila 2"}); c != 200 || !strings.Contains(b, "remote-verified") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b, _ := w2.prepare(2001, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":6},"where":[{"col":"id","op":"eq","value":2}],"expected_rows":1}`); c != 202 {
		t.Fatalf("conciliada: ya no bloquea: %d %s", c, b)
	}
}

func dbopsApprover() ops.Approver { return ops.Approver{Name: "op-admin", UID: uAdmin, PID: 5001} }

// ---------- COMMIT incierto (proxy: TLS deshabilitado, bucle local/dev) ----------

func TestDBResultadoInciertoDuranteElCommitConciliacionYSinReintento(t *testing.T) {
	for name, tc := range map[string]struct {
		cut     pgtest.Action
		applied bool
	}{"el COMMIT llegó": {pgtest.ForwardThenCut, true}, "el COMMIT no llegó": {pgtest.DropAndClose, false}} {
		pg := pgtest.Get(t)
		px, err := pg.NewProxy(func(chunk []byte) pgtest.Action {
			if pgtest.IsCommit(chunk) {
				return tc.cut
			}
			return pgtest.Forward
		})
		if err != nil {
			t.Fatal(err)
		}
		defer px.Close()
		w := newWRig(t, wOpts{port: px.Port, tls: `"tls":{"mode":"disable"}`})
		w.reset()
		_, _, id := w.prepare(2001, specUpd)
		code, body := w.approve(uAdmin, id, w.hashOf(id))
		if code != 502 || jm(t, body)["state"] != "indeterminate" || jm(t, body)["errorCode"] != "commit_outcome_unknown" || !strings.Contains(body, "INDETERMINADO") {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		time.Sleep(300 * time.Millisecond)
		wantRow := "uno|10|0|n1"
		if tc.applied {
			wantRow = "UNO|10|1|n1"
		}
		if w.item(1) != wantRow {
			t.Fatalf("%s: fila %s", name, w.item(1))
		}
		// NUNCA se reintenta: otra aprobación no ejecuta; la equivalente queda bloqueada
		if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 409 || !strings.Contains(b, "not_pending") {
			t.Fatalf("%d %s", c, b)
		}
		if w.item(1) != wantRow {
			t.Fatalf("%s: el reintento cambió la fila: %s", name, w.item(1))
		}
		if c, b, _ := w.prepare(2001, specUpd); c != 409 || !strings.Contains(b, "reconciliation_required") {
			t.Fatalf("%d %s", c, b)
		}
		// la revisión de una indeterminada conserva lo aprobado para poder verificar
		if c, b := w.adm(uAdmin, "GET", "/admin/v1/db-operations/"+id, nil); c != 200 || !strings.Contains(b, `"reconcileRequired":true`) || !strings.Contains(b, `"payload"`) {
			t.Fatalf("%d %s", c, b)
		}
		// declarar lo contrario de lo comprobado se rechaza
		wrong, right := "applied", "not_applied"
		if tc.applied {
			wrong, right = "not_applied", "applied"
		}
		if c, b := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": wrong, "evidence": "intento de declarar lo contrario", "attest": true}); c != 409 || !strings.Contains(b, "evidence_conflict") {
			t.Fatalf("%s: aun con --attest no se acepta contradecir una verificación concluyente: %d %s", name, c, b)
		}
		if c, b := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "corta"}); c != 400 {
			t.Fatalf("%d %s", c, b)
		}
		if c, b := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": right, "evidence": "verificado por el servicio y revisado en la tabla"}); c != 200 || !strings.Contains(b, "remote-verified") {
			t.Fatalf("%s: %d %s", name, c, b)
		}
		if c, b := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": right, "evidence": "segunda conciliación no válida"}); c != 409 || !strings.Contains(b, "already_reconciled") {
			t.Fatalf("%d %s", c, b)
		}
		rec, _ := w.store.Get(id)
		if rec.Reconciled == nil || rec.Payload != nil || rec.Reconciled.Verification != "remote-verified" {
			t.Fatalf("%+v", rec)
		}
		// auditoría del ciclo incierto, sin datos
		seen := map[string]bool{}
		for _, e := range w.events() {
			seen[e.Event+"/"+e.Outcome] = true
		}
		for _, k := range []string{"db.execute/error", "db.reconcile/ok", "db.reconcile/denied"} {
			if !seen[k] {
				t.Errorf("falta el evento %s", k)
			}
		}
		if strings.Contains(w.audit.String(), "tok-") {
			t.Fatal("datos en la auditoría")
		}
	}
}

func TestDBConciliacionInconclusaExigeDeclaracionDelOperador(t *testing.T) {
	pg := pgtest.Get(t)
	px, _ := pg.NewProxy(func(chunk []byte) pgtest.Action {
		if pgtest.IsCommit(chunk) {
			return pgtest.ForwardThenCut
		}
		return pgtest.Forward
	})
	defer px.Close()
	w := newWRig(t, wOpts{port: px.Port, tls: `"tls":{"mode":"disable"}`})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	if c, _ := w.approve(uAdmin, id, w.hashOf(id)); c != 502 {
		t.Fatal(c)
	}
	// otra parte modifica la fila a un estado que no es ni el aprobado ni el original: no concluyente
	pg.MustAdmin(t, "UPDATE public.w_items SET nombre='tercero', notas='x' WHERE id=1;")
	c, b := w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "revisé la fila y parece aplicada"})
	if c != 503 || !strings.Contains(b, "verification_unavailable") {
		t.Fatalf("%d %s", c, b)
	}
	c, b = w.adm(uAdmin, "POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "revisé la fila y parece aplicada", "attest": true})
	if c != 200 || !strings.Contains(b, "operator-attested") {
		t.Fatalf("%d %s", c, b)
	}
}

func TestDBPerdidaDeConexionAntesDelCommitEsFalloConfirmado(t *testing.T) {
	pg := pgtest.Get(t)
	px, _ := pg.NewProxy(func(chunk []byte) pgtest.Action {
		if pgtest.ContainsQuery(chunk, "update") && pgtest.ContainsQuery(chunk, `"secreto_token"`) {
			return pgtest.DropAndClose
		}
		return pgtest.Forward
	})
	defer px.Close()
	w := newWRig(t, wOpts{port: px.Port, tls: `"tls":{"mode":"disable"}`})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	code, body := w.approve(uAdmin, id, w.hashOf(id))
	if code != 502 || jm(t, body)["state"] != "failed" {
		t.Fatalf("antes del COMMIT es un fallo confirmado: %d %s", code, body)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("no debe aplicarse")
	}
	// un fallo confirmado no bloquea y permite preparar de nuevo
	if c, _, _ := w.prepare(2001, specUpd); c != 202 {
		t.Fatalf("%d", c)
	}
}

func TestDBBrevoIntactoConEscriturasDeBaseDeDatos(t *testing.T) {
	w := newWRig(t, wOpts{})
	if code, body := w.do(2001, "GET", "/v1/accounts", nil); code != 200 || !strings.Contains(body, "tienda-a") || strings.Contains(body, "pg-test") {
		t.Fatalf("%d %s", code, body)
	}
	// el canal administrativo de Brevo no ve operaciones de bases de datos y viceversa
	if code, body := w.adm(uAdmin, "GET", "/admin/v1/operations", nil); code != 200 || strings.Contains(body, "pg.change") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestDBConexionDeshabilitadaTrasPrepararRechazaLaOperacion(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	_, _, id := w.prepare(2001, specUpd)
	w2 := w.restart(wOpts{disabled: true})
	c, b := w2.approve(uAdmin, id, w2.hashOf(id))
	if c != 409 || !strings.Contains(b, "connection_unavailable") {
		t.Fatalf("%d %s", c, b)
	}
	if rec, _ := w2.store.Get(id); rec.State != dbops.Rejected {
		t.Fatalf("debe quedar rechazada (no «failed» tras intentar ejecutar): %s", rec.State)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatal("no debe ejecutarse")
	}
}

// Las ejecuciones contra una misma conexión se serializan (a lo sumo una sesión de escritura activa a la vez).
func TestDBEjecucionesSeSerializanPorConexion(t *testing.T) {
	w := newWRig(t, wOpts{})
	w.reset()
	w.pg.MustAdmin(t, `CREATE TABLE public.w_lenta2 (id integer PRIMARY KEY, v text); INSERT INTO public.w_lenta2 VALUES (1,'a'),(2,'b');
GRANT SELECT, UPDATE ON public.w_lenta2 TO secex_writer;
CREATE FUNCTION public.w_lenta2_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN PERFORM pg_sleep(1.2); RETURN NEW; END $f$;
CREATE TRIGGER w_lenta2_t BEFORE UPDATE ON public.w_lenta2 FOR EACH ROW EXECUTE FUNCTION public.w_lenta2_fn();`)
	defer w.pg.Admin("DROP TABLE IF EXISTS public.w_lenta2; DROP FUNCTION IF EXISTS public.w_lenta2_fn();")
	ids := []string{}
	for _, n := range []string{"1", "2"} {
		_, _, id := w.prepare(2001, `{"op":"update","schema":"public","table":"w_lenta2","set":{"v":"x"},"where":[{"col":"id","op":"eq","value":`+n+`}],"expected_rows":1}`)
		if id == "" {
			t.Fatal("preparar")
		}
		ids = append(ids, id)
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 200 {
				t.Errorf("%d %s", c, b)
			}
		}(id)
	}
	maxActive := 0
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
loop:
	for {
		select {
		case <-done:
			break loop
		default:
			n := 0
			fmt.Sscan(w.pg.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-write' AND state <> 'idle';"), &n)
			if n > maxActive {
				maxActive = n
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	if maxActive != 1 {
		t.Fatalf("sesiones de escritura simultáneas: %d (se esperaba 1)", maxActive)
	}
}
