package server

// F3: rutas de lectura de PostgreSQL de punta a punta (núcleo + conector + PostgreSQL de prueba aislado).
// Todo FICTICIO; ningún servidor ajeno.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/pgtest"
	"example.com/secure-executor/internal/secrets"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

const dbPolicy = `{"version":2,
 "identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"other-agent","uid":2002,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"pg-test","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query","pg.change.prepare"]},
  {"identity":"other-agent","connection":"pg-test2","operations":["db.test","pg.query"]},
  {"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}]}`

type dbRig struct {
	t     *testing.T
	srv   *Server
	pg    *pgtest.Server
	audit *syncBuf
	logs  *syncBuf
	urls  map[uint32]string
	red   *secrets.Redactor
}

func newDBRig(t *testing.T, policy string, sink *failingSink) *dbRig {
	t.Helper()
	pg := pgtest.Get(t)
	dir := t.TempDir()
	wf := func(n string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	wf("brevo_a", []byte(kA+"\n"))
	wf("pgc-t-ro", []byte(pg.ReadPass+"\n"))
	wf("pgc-t-rw", []byte(pg.WritePass+"\n"))
	wf("pgc-t2-ro", []byte(pg.ReadPass+"\n"))
	wf("pg-t-ca", pg.CAPEM)
	cat, err := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-a","alias":"tienda-a","enabled":true,"credential":"brevo_a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tls := `"tls":{"mode":"verify-full","ca_credential":"pg-t-ca"}`
	cdoc := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-test","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%[1]d,"database":"appdb",%[2]s,"schemas":["public","app"],
  "limits":{"statement_timeout_ms":1500},"credentials":{"read":{"user":"secex_ro","secret":"pgc-t-ro"},"write":{"user":"secex_unused_w","secret":"pgc-t-rw"}}},
 {"id":"conn-0002","alias":"pg-test2","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%[1]d,"database":"postgres",%[2]s,"schemas":["public"],
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t2-ro"}}},
 {"id":"conn-0003","alias":"pg-off","engine":"postgresql","project":"prueba","environment":"dev","enabled":false,"host":"127.0.0.1","port":%[1]d,"database":"template1",%[2]s,
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t3-ro"}}}]}`, pg.Port, tls)
	conns, err := connections.Parse([]byte(cdoc))
	if err != nil {
		t.Fatal(err)
	}
	if policy == "" {
		policy = dbPolicy
	}
	pol := mustPolicy(t, policy)
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	r := &dbRig{t: t, pg: pg, audit: &syncBuf{}, logs: &syncBuf{}, urls: map[uint32]string{}, red: red}
	var sinks audit.Multi = audit.Multi{audit.NewLines(r.audit, "")}
	if sink != nil {
		sinks = append(sinks, sink)
	}
	fake := brevotest.New(t)
	r.srv = New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: fake.Client(), Logger: log.New(r.logs, "", 0), Policy: pol,
		Audit: sinks, Connections: conns, ConnStore: connections.NewStore(dir, red), Redactor: red})
	return r
}

func (r *dbRig) do(uid uint32, method, path string, body any) (int, string) {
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

func (r *dbRig) query(uid uint32, sql string, args ...string) (int, string) {
	b := map[string]any{"sql": sql}
	if args != nil {
		b["args"] = args
	}
	return r.do(uid, "POST", "/v1/connections/pg-test/query", b)
}

func (r *dbRig) events() []audit.Event {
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

func TestDBFlujoCompletoPorAliasConAuditoriaSinDatos(t *testing.T) {
	r := newDBRig(t, "", nil)
	code, body := r.do(uAgent2, "GET", "/v1/connections", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	l := jm(t, body)
	if l["count"].(float64) != 1 {
		t.Fatalf("%s", body)
	}
	c0 := l["connections"].([]any)[0].(map[string]any)
	if c0["alias"] != "pg-test" || c0["mode"] != "read" || c0["status"] != "available" {
		t.Fatalf("%v", c0)
	}
	if ops := fmt.Sprint(c0["operations"]); strings.Contains(ops, "change") || !strings.Contains(ops, "pg.query") {
		t.Fatalf("solo lecturas: %s", ops)
	}
	for _, leak := range []string{"127.0.0.1", "secex_ro", "appdb", "pgc-t-ro", r.pg.ReadPass, fmt.Sprint(r.pg.Port)} {
		if strings.Contains(body, leak) {
			t.Errorf("el listado revela %q", leak)
		}
	}
	if code, body = r.do(uAgent2, "POST", "/v1/connections/pg-test/test", nil); code != 200 || !strings.Contains(body, `"readOnlyRole":true`) || !strings.Contains(body, `"tls":"verify-full"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(uAgent2, "GET", "/v1/connections/pg-test/schemas", nil); code != 200 || !strings.Contains(body, `"app"`) || strings.Contains(body, "secreto") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(uAgent2, "GET", "/v1/connections/pg-test/tables?schema=public", nil); code != 200 || !strings.Contains(body, "clientes_activos") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(uAgent2, "GET", "/v1/connections/pg-test/columns?table=public.clientes", nil); code != 200 || !strings.Contains(body, "numeric") {
		t.Fatalf("%d %s", code, body)
	}
	code, body = r.query(uAgent2, "SELECT id, nombre, saldo FROM public.clientes WHERE id = $1", "1")
	if code != 200 || !strings.Contains(body, `"Ana"`) || !strings.Contains(body, `"1234.50"`) || !strings.Contains(body, `"typeOid"`) {
		t.Fatalf("%d %s", code, body)
	}
	// el agente pide MENOS filas; no puede pedir más
	code, body = r.do(uAgent2, "POST", "/v1/connections/pg-test/query", map[string]any{"sql": "SELECT id FROM public.grande", "maxRows": 3})
	if code != 200 || jm(t, body)["rowCount"].(float64) != 3 || jm(t, body)["truncated"] != true {
		t.Fatalf("%d %s", code, body)
	}
	// auditoría: metadatos, NUNCA filas, valores, texto SQL ni credenciales
	evs := r.events()
	seen := map[string]bool{}
	for _, e := range evs {
		seen[e.Event+"/"+e.Operation+"/"+e.Outcome] = true
		if e.Connector != "postgresql" && e.Event != "connections.list" || e.Event == "db.read" && e.Connection != "pg-test" {
			t.Errorf("evento sin conector/conexión: %+v", e)
		}
	}
	for _, k := range []string{"connections.list/connections.list/ok", "db.read/db.test/ok", "db.read/db.schema.list/ok", "db.read/db.table.list/ok", "db.read/db.column.list/ok", "db.read/pg.query/ok"} {
		if !seen[k] {
			t.Errorf("falta el evento %s", k)
		}
	}
	all := r.audit.String() + r.logs.String()
	for _, leak := range []string{"Ana", "ana@example", "1234.50", "SELECT id, nombre", "public.clientes", r.pg.ReadPass, "127.0.0.1", "secex_ro", "xkeysib-"} {
		if strings.Contains(all, leak) {
			t.Errorf("la auditoría/registro contiene %q", leak)
		}
	}
	var qe audit.Event
	for _, e := range evs {
		if e.Operation == "pg.query" && e.Rows == 1 {
			qe = e
		}
	}
	h := qe.PayloadSHA256
	if len(h) != 64 || qe.Rows != 1 || qe.ResultBytes == 0 || qe.RequesterUID == nil || *qe.RequesterUID != uAgent2 || qe.RequesterName != "claude-agent" {
		t.Fatalf("metadatos de la consulta: %+v", qe)
	}
}

const uAgent2 = uint32(2001)

func TestDBAutorizacionPorConexionYOperacion(t *testing.T) {
	r := newDBRig(t, "", nil)
	// other-agent: solo pg-test2 (db.test y pg.query): sobre pg-test, nada; la denegación es uniforme
	for _, p := range []string{"/v1/connections/pg-test/schemas", "/v1/connections/pg-nada/schemas", "/v1/connections/pg-off/schemas"} {
		code, body := r.do(2002, "GET", p, nil)
		if code != 403 || !strings.Contains(body, "not_authorized") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if code, _ := r.do(2002, "POST", "/v1/connections/pg-test/query", map[string]any{"sql": "SELECT 1"}); code != 403 {
		t.Fatal(code)
	}
	if code, body := r.do(2002, "POST", "/v1/connections/pg-test2/query", map[string]any{"sql": "SELECT current_database()::text"}); code != 403 && code != 200 {
		t.Fatal(code, body)
	}
	// operación no concedida (other-agent no tiene db.schema.list en pg-test2)
	if code, _ := r.do(2002, "GET", "/v1/connections/pg-test2/schemas", nil); code != 403 {
		t.Fatal(code)
	}
	// sin identidad, aprobador y alias inválido
	if code, body := r.do(9999, "GET", "/v1/connections", nil); code != 403 || !strings.Contains(body, "identity_unknown") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := r.do(3001, "GET", "/v1/connections", nil); code != 403 || !strings.Contains(body, "wrong_channel") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := r.do(2001, "GET", "/v1/connections/PG_TEST/schemas", nil); code != 400 || !strings.Contains(body, "invalid_alias") {
		t.Fatalf("%d %s", code, body)
	}
	// conexión deshabilitada: aun con permiso se rechaza
	pol := strings.Replace(dbPolicy, `"connection":"pg-test2"`, `"connection":"pg-off"`, 1)
	r2 := newDBRig(t, pol, nil)
	if code, body := r2.do(2002, "POST", "/v1/connections/pg-off/test", nil); code != 403 || !strings.Contains(body, "connection_disabled") {
		t.Fatalf("%d %s", code, body)
	}
	// cada denegación queda auditada, sin datos
	denied := 0
	for _, e := range r.events() {
		if e.Outcome == "denied" {
			denied++
			if e.ErrorCode == "" || e.HTTPStatus < 400 {
				t.Errorf("%+v", e)
			}
		}
	}
	if denied < 6 {
		t.Fatalf("denegaciones auditadas: %d", denied)
	}
}

func TestDBPoliticaV1NoConcedeNadaSobreConexiones(t *testing.T) {
	v1 := `{"version":1,"identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`
	r := newDBRig(t, v1, nil)
	code, body := r.do(2001, "GET", "/v1/connections", nil)
	if code != 200 || jm(t, body)["count"].(float64) != 0 {
		t.Fatalf("%d %s", code, body)
	}
	for _, p := range []string{"/v1/connections/pg-test/schemas", "/v1/connections/pg-test/tables", "/v1/connections/pg-test/columns?table=clientes"} {
		if code, _ := r.do(2001, "GET", p, nil); code != 403 {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, _ := r.query(2001, "SELECT 1"); code != 403 {
		t.Fatal(code)
	}
	// Brevo sigue funcionando con la misma política
	if code, _ := r.do(2001, "GET", "/v1/accounts", nil); code != 200 {
		t.Fatal(code)
	}
}

func TestDBEscriturasNoExisten(t *testing.T) {
	r := newDBRig(t, "", nil)
	// aunque la política concede pg.change.prepare, no hay ruta ni se lista como operación disponible
	for _, p := range []string{"/v1/connections/pg-test/operations", "/v1/connections/pg-test/change", "/v1/connections/pg-test/prepare"} {
		if code, _ := r.do(2001, "POST", p, map[string]any{"kind": "update"}); code != 404 && code != 405 {
			t.Errorf("%s: %d", p, code)
		}
	}
	before := r.pg.Fingerprint(t)
	for _, sql := range []string{"INSERT INTO public.bitacora(msg) VALUES ('x')", "UPDATE public.clientes SET nombre='x'", "DELETE FROM public.clientes", "DROP TABLE public.clientes",
		"SELECT 1; DELETE FROM public.clientes", "WITH d AS (DELETE FROM public.bitacora RETURNING *) SELECT * FROM d", "SELECT f_efecto()", "SELECT * FROM public.clientes FOR UPDATE"} {
		code, body := r.query(2001, sql)
		if code != 400 || !strings.Contains(body, "query_rejected") {
			t.Errorf("%q: %d %s", sql, code, body)
		}
	}
	if after := r.pg.Fingerprint(t); after != before {
		t.Fatalf("la base cambió")
	}
	// el POST de consulta con campos desconocidos o sin cuerpo se rechaza
	for _, b := range []any{`{"sql":"SELECT 1","zzz":1}`, `no json`, `{"args":["x"]}`} {
		if code, body := r.do(2001, "POST", "/v1/connections/pg-test/query", b); code != 400 {
			t.Errorf("%v: %d %s", b, code, body)
		}
	}
}

func TestDBAuditoriaFailClosedNoSaleNingunDato(t *testing.T) {
	// el sumidero acepta 2 eventos y luego falla: la consulta se ejecuta pero el resultado se DESCARTA
	sink := &failingSink{after: 2}
	r := newDBRig(t, "", sink)
	r.do(2001, "GET", "/v1/connections", nil)
	r.do(2001, "POST", "/v1/connections/pg-test/test", nil)
	code, body := r.query(2001, "SELECT nombre FROM public.clientes")
	if code != 500 || !strings.Contains(body, "audit_failure") || strings.Contains(body, "Ana") || strings.Contains(body, "Carla") {
		t.Fatalf("%d %s", code, body)
	}
	// y las denegaciones/errores/listados tampoco devuelven nada sin auditoría
	if code, body = r.do(2001, "GET", "/v1/connections", nil); code != 500 || strings.Contains(body, "pg-test") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.do(2002, "GET", "/v1/connections/pg-test/schemas", nil); code != 500 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestDBCredencialesNuncaSalenPorLaRespuesta(t *testing.T) {
	r := newDBRig(t, "", nil)
	code, body := r.query(2001, "SELECT $1::text AS v", "x-"+r.pg.ReadPass+"-y")
	if code != 200 || strings.Contains(body, r.pg.ReadPass) || !strings.Contains(body, "[redactado]") || !strings.Contains(body, `"redacted":true`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.query(2001, "SELECT $1::int", r.pg.ReadPass); code != 400 || strings.Contains(body, r.pg.ReadPass) {
		t.Fatalf("%d %s", code, body)
	}
	if strings.Contains(r.audit.String()+r.logs.String(), r.pg.ReadPass) {
		t.Fatal("la contraseña apareció en auditoría o registro")
	}
	// el depurador del servidor conoce la credencial (la registró al leerla)
	if !r.srv.red.Registered(r.pg.ReadPass) {
		t.Fatal("no registrada")
	}
}

func TestDBLaDesconexionDelClienteCancelaLaConsulta(t *testing.T) {
	r := newDBRig(t, "", nil)
	ts := httptest.NewServer(injectCred(r.srv.AgentHandler(), auth.Cred{PID: 4001, UID: 2001, GID: 2001}))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	b, _ := json.Marshal(map[string]any{"sql": "SELECT count(*) FROM generate_series(1, 2000000000)"})
	req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL+"/v1/connections/pg-test/query", strings.NewReader(string(b)))
	_, err := http.DefaultClient.Do(req)
	if err == nil {
		t.Fatal("el cliente debía agotar su tiempo")
	}
	for i := 0; i < 40; i++ {
		if r.pg.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-read' AND state='active';") == "0" {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatal("el servidor sigue ejecutando una consulta cuyo cliente se fue")
}

func TestDBRegistroDeConectoresYRutas(t *testing.T) {
	r := newDBRig(t, "", nil)
	if got := fmt.Sprint(r.srv.reg.Engines()); got != "[aws brevo mail oracle postgresql]" {
		t.Fatal(got)
	}
	for op, eng := range map[string]string{"templates.update": "brevo", "pg.query": "postgresql", "db.test": "postgresql", "aws.call": "aws", "aws.change.prepare": "aws", "mail.get": "mail"} {
		if e, ok := r.srv.reg.OwnerOf(connectorOp(op)); !ok || e != eng {
			t.Errorf("%s: %s", op, e)
		}
	}
	// F5-D: Oracle solo declara lecturas; no existe ninguna operación de escritura Oracle
	if d := r.srv.ora.Descriptor(); d.Engine != "oracle" || len(d.Writes) != 0 || len(d.Reads) != 5 {
		t.Fatalf("descriptor Oracle: %+v", d)
	}
	for _, op := range []string{"ora.query", "ora.test", "ora.schema.list", "ora.table.list", "ora.column.list"} {
		if e, ok := r.srv.reg.OwnerOf(connector.Op(op)); !ok || e != "oracle" {
			t.Errorf("%s: %s", op, e)
		}
	}
	if _, ok := r.srv.reg.OwnerOf("ora.change.prepare"); ok {
		t.Fatal("ora.change.prepare no debe existir en v0.3.0")
	}
	// F4: la escritura se registra como operación que solo se PREPARA (la ejecuta el núcleo tras la aprobación)
	if e, ok := r.srv.reg.OwnerOf("pg.change.prepare"); !ok || e != "postgresql" {
		t.Fatal("pg.change.prepare debe pertenecer a postgresql")
	}
	if !r.srv.pg.Descriptor().IsWrite("pg.change.prepare") || r.srv.pg.Descriptor().IsWrite("pg.query") {
		t.Fatal("solo pg.change.prepare es de escritura")
	}
	// sin catálogo de conexiones no hay conector PostgreSQL ni rutas
	rr := newRig(t, rigOpts{})
	if _, ok := rr.srv.reg.Get("postgresql"); ok || rr.srv.pg != nil {
		t.Fatal("sin catálogo no debe haber conector PostgreSQL")
	}
	if code, _ := rr.do(uAgent, "GET", "/v1/connections", nil); code != 404 {
		t.Fatalf("%d", code)
	}
}

func TestDBBrevoIntactoConConexionesPresentes(t *testing.T) {
	r := newDBRig(t, "", nil)
	if code, body := r.do(2001, "GET", "/v1/accounts", nil); code != 200 || !strings.Contains(body, "tienda-a") || strings.Contains(body, "pg-test") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := r.do(2001, "POST", "/brevo/templates", map[string]string{"x": "y"}); code != 404 && code != 410 {
		t.Fatalf("%d", code)
	}
}

func connectorOp(s string) connector.Op { return connector.Op(s) }
