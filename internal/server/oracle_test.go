package server

// F5-D: rutas de LECTURA de Oracle de punta a punta (núcleo + conector + Oracle Free REAL del laboratorio local FICTICIO).
// Se omiten si el laboratorio no está disponible (SECEX_ORA_TCPS_PORT, SECEX_ORA_PORT, SECEX_D_WORK).

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/secrets"
)

const (
	oraPwRd   = "Rd-Ficticia1"
	oraPolicy = `{"version":2,
 "identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"other-agent","uid":2002,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"ora-lab","operations":["db.test","db.schema.list","db.table.list","db.column.list","ora.query"]},
  {"identity":"other-agent","connection":"ora-lab2","operations":["db.test","ora.query"]},
  {"identity":"op-admin","connection":"ora-lab","operations":["operations.approve"]}]}`
)

type oraRig struct {
	t     *testing.T
	srv   *Server
	audit *syncBuf
	logs  *syncBuf
	urls  map[uint32]string
}

func newOraRig(t *testing.T, sink *failingSink) *oraRig {
	t.Helper()
	tport, port := os.Getenv("SECEX_ORA_TCPS_PORT"), os.Getenv("SECEX_ORA_PORT")
	work := os.Getenv("SECEX_D_WORK")
	if work == "" {
		work = "/tmp/x/f5d"
	}
	if tport == "" || port == "" {
		t.Skip("laboratorio Oracle no disponible")
	}
	dir := t.TempDir()
	wf := func(n string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := os.ReadFile(filepath.Join(work, "pki", "ca-a.pem"))
	if err != nil {
		t.Fatal(err)
	}
	wf("brevo_a", []byte(kA+"\n"))
	wf("ora-ca", ca)
	wf("orac-lab-ro", []byte(oraPwRd+"\n"))
	wf("orac-lab2-ro", []byte(oraPwRd+"\n"))
	wf("orac-prod-ro", []byte(oraPwRd+"\n"))
	cat, err := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tp, _ := strconv.Atoi(tport)
	cdoc := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"ora-0001","alias":"ora-lab","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%[1]d,"service_name":"FREEPDB1","schemas":["SECEX_OWNER"],
  "tls":{"ca_credential":"ora-ca"},"identity_pin":{"pdb":"FREEPDB1"},"limits":{"statement_timeout_ms":3000},"credentials":{"read":{"user":"secex_rd","secret":"orac-lab-ro"}}},
 {"id":"ora-0002","alias":"ora-lab2","engine":"oracle","project":"prueba","environment":"qa","enabled":true,"host":"localhost","port":%[1]d,"service_name":"FREEPDB1","schemas":["SECEX_OWNER"],
  "tls":{"ca_credential":"ora-ca"},"credentials":{"read":{"user":"secex_rd","secret":"orac-lab2-ro"}}},
 {"id":"ora-0003","alias":"ora-prod","engine":"oracle","project":"prueba","environment":"prod","enabled":false,"host":"127.0.0.2","port":%[1]d,"service_name":"FREEPDB1",
  "tls":{"ca_credential":"ora-ca"},"credentials":{"read":{"user":"secex_rd","secret":"orac-prod-ro"}}}]}`, tp)
	conns, err := connections.Parse([]byte(cdoc))
	if err != nil {
		t.Fatal(err)
	}
	pol := mustPolicy(t, oraPolicy)
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	r := &oraRig{t: t, audit: &syncBuf{}, logs: &syncBuf{}, urls: map[uint32]string{}}
	var sinks audit.Multi = audit.Multi{audit.NewLines(r.audit, "")}
	if sink != nil {
		sinks = append(sinks, sink)
	}
	fake := brevotest.New(t)
	r.srv = New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: fake.Client(), Logger: log.New(r.logs, "", 0), Policy: pol,
		Audit: sinks, Connections: conns, ConnStore: connections.NewStore(dir, red), Redactor: red})
	return r
}

func (r *oraRig) do(uid uint32, method, path string, body any) (int, string) {
	r.t.Helper()
	u, ok := r.urls[uid]
	if !ok {
		ts := httptest.NewServer(injectCred(r.srv.AgentHandler(), auth.Cred{PID: int32(4000 + uid%1000), UID: uid, GID: uid}))
		r.t.Cleanup(ts.Close)
		u = ts.URL
		r.urls[uid] = u
	}
	return doReq(r.t, u, method, path, body)
}

func (r *oraRig) events() []audit.Event {
	var out []audit.Event
	for _, ln := range strings.Split(strings.TrimSpace(r.audit.String()), "\n") {
		if ln == "" {
			continue
		}
		var e audit.Event
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			r.t.Fatalf("auditoría no JSON: %q", ln)
		}
		out = append(out, e)
	}
	return out
}

func TestOracleFlujoCompletoPorAliasConAuditoriaSinDatos(t *testing.T) {
	r := newOraRig(t, nil)
	code, body := r.do(2001, "GET", "/v1/connections", nil)
	if code != 200 || !strings.Contains(body, `"ora-lab"`) || strings.Contains(body, "ora-lab2") || strings.Contains(body, "change.prepare") {
		t.Fatalf("listado: %d %s", code, body)
	}
	var list struct {
		Connections []struct {
			Alias, Engine, Mode string
			Operations          []string
		}
	}
	_ = json.Unmarshal([]byte(body), &list)
	if len(list.Connections) != 1 || list.Connections[0].Engine != "oracle" || list.Connections[0].Mode != "read" {
		t.Fatalf("listado: %s", body)
	}
	if got := strings.Join(list.Connections[0].Operations, ","); got != "db.column.list,db.schema.list,db.table.list,db.test,ora.query" {
		t.Fatalf("operaciones anunciadas: %s", got)
	}
	if code, body = r.do(2001, "POST", "/v1/connections/ora-lab/test", nil); code != 200 || !strings.Contains(body, `"readOnlyRole":true`) || !strings.Contains(body, `"pdb":"verified"`) {
		t.Fatalf("test: %d %s", code, body)
	}
	if strings.Contains(body, "127.0.0.1") || strings.Contains(body, "FREEPDB1") || strings.Contains(body, "secex_rd") {
		t.Fatalf("db.test revela datos del destino: %s", body)
	}
	for _, p := range []string{"/v1/connections/ora-lab/schemas", "/v1/connections/ora-lab/tables", "/v1/connections/ora-lab/tables?schema=SECEX_OWNER", "/v1/connections/ora-lab/columns?table=SECEX_OWNER.ITEMS"} {
		if code, body = r.do(2001, "GET", p, nil); code != 200 {
			t.Fatalf("%s: %d %s", p, code, body)
		}
	}
	code, body = r.do(2001, "POST", "/v1/connections/ora-lab/query", map[string]any{"sql": "SELECT id, nombre, secreto_token FROM secex_owner.items WHERE id = :1", "args": []string{"1"}})
	if code != 200 || !strings.Contains(body, `"uno"`) || !strings.Contains(body, "tok-1") {
		t.Fatalf("consulta: %d %s", code, body)
	}
	// errores y rechazos
	code, body = r.do(2001, "POST", "/v1/connections/ora-lab/query", map[string]any{"sql": "DELETE FROM secex_owner.items"})
	if code != 400 || !strings.Contains(body, "query_rejected") {
		t.Fatalf("DELETE: %d %s", code, body)
	}
	code, body = r.do(2001, "POST", "/v1/connections/ora-lab/query", map[string]any{"sql": "SELECT * FROM secex_owner.secreta"})
	if code != 403 || !strings.Contains(body, "object_not_in_scope") {
		t.Fatalf("fuera de alcance: %d %s", code, body)
	}
	// AUDITORÍA: solo metadatos
	evs := r.events()
	if len(evs) < 8 {
		t.Fatalf("eventos: %d", len(evs))
	}
	raw := r.audit.String() + r.logs.String()
	for _, banned := range []string{"tok-1", "uno", "SELECT", "secex_owner", "ITEMS", oraPwRd, "secex_rd", "127.0.0.1", "WHERE"} {
		if strings.Contains(raw, banned) {
			t.Fatalf("la auditoría o el registro contienen %q:\n%s", banned, raw)
		}
	}
	var q *audit.Event
	for i := range evs {
		if evs[i].Operation == auth.OpOraQuery && evs[i].Outcome == "ok" {
			q = &evs[i]
		}
	}
	if q == nil || q.Connector != "oracle" || q.Connection != "ora-lab" || len(q.PayloadSHA256) != 64 || q.Rows != 1 || q.ResultBytes <= 0 || q.HTTPStatus != 200 {
		t.Fatalf("evento de consulta: %+v", q)
	}
	if q.Environment != "dev" || q.TargetCheck != "strong (service, pdb)" || q.RequesterName != "claude-agent" || q.DurationMs < 0 {
		t.Fatalf("faltan metadatos operativos en la auditoría: %+v", q)
	}
}

func TestOracleDenegacionUniformeYSinEscrituras(t *testing.T) {
	r := newOraRig(t, nil)
	// otra identidad / alias inexistente / alias sin permiso: misma respuesta
	var bodies []string
	for _, c := range []struct {
		uid   uint32
		path  string
		verb  string
		extra any
	}{
		{2002, "/v1/connections/ora-lab/schemas", "GET", nil},
		{2001, "/v1/connections/ora-lab2/schemas", "GET", nil},
		{2001, "/v1/connections/no-existe/schemas", "GET", nil},
	} {
		code, body := r.do(c.uid, c.verb, c.path, c.extra)
		if code != 403 || !strings.Contains(body, "not_authorized") {
			t.Fatalf("%v: %d %s", c, code, body)
		}
		bodies = append(bodies, body)
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("denegaciones distinguibles: %q vs %q", b, bodies[0])
		}
	}
	// pg.query sobre un alias Oracle: la operación no corresponde al motor
	if code, body := r.do(2002, "POST", "/v1/connections/ora-lab2/query", map[string]any{"sql": "SELECT 1 FROM dual"}); code != 200 {
		t.Fatalf("other-agent con ora.query: %d %s", code, body)
	}
	// producción deshabilitada
	if code, body := r.do(2001, "POST", "/v1/connections/ora-prod/test", nil); code != 403 {
		t.Fatalf("prod: %d %s", code, body)
	}
	// NO existen escrituras Oracle (la política ni siquiera admite concederlas sin credencial de escritura, que el catálogo rechaza)
	for _, spec := range []any{map[string]any{"op": "insert", "schema": "secex_owner", "table": "items", "rows": []any{map[string]any{"id": 900}}}, `{}`} {
		code, body := r.do(2001, "POST", "/v1/connections/ora-lab/changes", spec)
		if code != 403 && code != 404 { // 404: sin almacén de operaciones de BD no se registra ni la ruta
			t.Fatalf("escritura Oracle: %d %s", code, body)
		}
	}
	if code, body := r.do(2001, "GET", "/v1/connection-operations", nil); code == 200 && strings.Contains(body, "ora-lab") {
		t.Fatalf("no debe existir ninguna operación de escritura Oracle: %s", body)
	}
	for _, e := range r.events() {
		if e.Connector != "oracle" && e.Connection == "ora-lab" {
			t.Errorf("auditoría con motor equivocado: %+v", e)
		}
	}
}

func TestOracleAuditoriaFailClosedNoSaleNingunDato(t *testing.T) {
	sink := &failingSink{after: 2}
	r := newOraRig(t, sink)
	r.do(2001, "GET", "/v1/connections", nil)
	r.do(2001, "POST", "/v1/connections/ora-lab/test", nil)
	code, body := r.do(2001, "POST", "/v1/connections/ora-lab/query", map[string]any{"sql": "SELECT nombre, secreto_token FROM secex_owner.items WHERE id = 1"})
	if code != 500 || !strings.Contains(body, "audit_failure") || strings.Contains(body, "uno") || strings.Contains(body, "tok-1") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(2001, "GET", "/v1/connections", nil); code != 500 || strings.Contains(body, "ora-lab") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(2002, "GET", "/v1/connections/ora-lab/schemas", nil); code != 500 {
		t.Fatalf("la denegación tampoco se devuelve sin auditoría: %d %s", code, body)
	}
}

// Sin laboratorio: con el almacén de operaciones de BD y el canal de aprobación ACTIVOS, una conexión Oracle sigue sin
// poder recibir escrituras (ni preparar, ni ejecutar, ni anunciarlas).
func TestOracleSinRutaDeEscrituraAunConAlmacenYAprobador(t *testing.T) {
	dir := t.TempDir()
	for n, v := range map[string]string{"brevo_a": kA, "orac-w-ro": "Ficticia-1", "orac-w-ca": "x", "orac-w-ro2": "Ficticia-2"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cat, _ := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`))
	conns, err := connections.Parse([]byte(`{"version":1,"connections":[{"id":"ora-0001","alias":"ora-lab","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":1,"service_name":"S","credentials":{"read":{"user":"u","secret":"orac-w-ro"}}},
 {"id":"ora-0002","alias":"ora-lab2","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":2,"service_name":"S","credentials":{"read":{"user":"u2","secret":"orac-w-ro2"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	// la política no puede conceder escrituras sobre Oracle
	for _, op := range []string{"ora.change.prepare", "pg.change.prepare"} {
		p := mustPolicy(t, strings.Replace(oraPolicy, `"ora.query"]},`, `"ora.query","`+op+`"]},`, 1))
		if err := p.CheckConnections(conns, cat); err == nil {
			t.Fatalf("la política admitió %s sobre una conexión Oracle", op)
		}
	}
	// una credencial de escritura en el catálogo tampoco se admite
	if _, err := connections.Parse([]byte(`{"version":1,"connections":[{"id":"ora-0001","alias":"ora-lab","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":1,"service_name":"S","credentials":{"read":{"user":"u","secret":"orac-w-ro"},"write":{"user":"w","secret":"orac-w-rw"}}}]}`)); err == nil {
		t.Fatal("el catálogo admitió una credencial de escritura Oracle")
	}
	pol := mustPolicy(t, strings.Replace(oraPolicy, `,"ora.change.prepare"`, "", 1))
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	store, err := dbops.Open(filepath.Join(t.TempDir(), "operations-db"), StoreLimits(pol), red, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: brevotest.New(t).Client(), Logger: log.New(&syncBuf{}, "", 0), Policy: pol,
		Audit: audit.Multi{audit.NewLines(&syncBuf{}, "")}, Connections: conns, ConnStore: connections.NewStore(dir, red), Redactor: red, DBOps: store, AdminChannel: true})
	ts := httptest.NewServer(injectCred(srv.AgentHandler(), auth.Cred{PID: 4001, UID: 2001, GID: 2001}))
	defer ts.Close()
	code, body := doReq(t, ts.URL, "POST", "/v1/connections/ora-lab/changes", map[string]any{"op": "insert", "schema": "s", "table": "t", "rows": []any{map[string]any{"a": 1}}})
	if code != 403 || strings.Contains(body, "operation_id") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = doReq(t, ts.URL, "GET", "/v1/connections", nil); code != 200 || strings.Contains(body, "change") {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(store.List(nil, "")); n != 0 {
		t.Fatalf("operaciones de BD creadas: %d", n)
	}
}

// Sin laboratorio: las operaciones que se ANUNCIAN como de lectura para cada motor son exactamente las previstas (ninguna de escritura,
// ninguna de otro motor).
func TestReadOpsOfPorMotor(t *testing.T) {
	want := map[string]string{
		connections.Oracle:   "db.column.list,db.schema.list,db.table.list,db.test,ora.query",
		connections.Postgres: "db.column.list,db.schema.list,db.table.list,db.test,pg.query",
	}
	for engine, w := range want {
		var got []string
		for o := range readOpsOf(engine) {
			got = append(got, o)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != w {
			t.Errorf("%s: %v", engine, got)
		}
	}
	if len(readOpsOf("mysql")) != 0 {
		t.Error("un motor desconocido no anuncia operaciones")
	}
}
