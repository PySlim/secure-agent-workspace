package main

// CLI «db» contra el servidor REAL (server.Run) y un PostgreSQL de prueba aislado y efímero. Todo ficticio.

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/pgtest"
)

const dbCLIPolicy = `{"version":2,
 "identities":[{"name":"claude-agent","uid":41001,"role":"agent"},{"name":"op-admin","uid":42001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"pg-test","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query"]},
  {"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}]}`

func dbRigCLI(t *testing.T) (*rig, *pgtest.Server) {
	t.Helper()
	pg := pgtest.Get(t)
	conns := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-test","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%d,"database":"appdb",
  "tls":{"mode":"verify-full","ca_credential":"pg-t-ca"},"schemas":["public","app"],
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t-ro"}}},
 {"id":"conn-0002","alias":"pg-otra","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%d,"database":"postgres",
  "tls":{"mode":"verify-full","ca_credential":"pg-t-ca"},"credentials":{"read":{"user":"secex_ro","secret":"pgc-t2-ro"}}}]}`, pg.Port, pg.Port)
	files := multiFiles("")
	files["policy.json"] = dbCLIPolicy
	files["connections.json"] = conns
	files["pgc-t-ro"] = pg.ReadPass + "\n"
	files["pgc-t2-ro"] = pg.ReadPass + "\n"
	files["pg-t-ca"] = string(pg.CAPEM)
	return startServer(t, tmpDir(t), files, ""), pg
}

func TestCLIDBConsultasPorAlias(t *testing.T) {
	r, pg := dbRigCLI(t)
	run := func(args ...string) (string, string, int) {
		o, e, c := runCLIAt(t, r.sock, args...)
		for _, s := range []string{pg.ReadPass, "127.0.0.1", "secex_ro", fmt.Sprint(pg.Port), "appdb"} {
			if strings.Contains(o+e, s) && !(s == "appdb" && strings.Contains(args[len(args)-1], "appdb")) {
				t.Errorf("la salida de %v revela %q:\n%s%s", args, s, o, e)
			}
		}
		return o, e, c
	}
	out, errs, code := run("db", "connections", "list")
	if code != 0 || !strings.Contains(out, "pg-test") || strings.Contains(out, "pg-otra") || !strings.Contains(out, "ops=db.column.list,db.schema.list,db.table.list,db.test,pg.query") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if out, _, code = run("db", "test", "--connection", "pg-test"); code != 0 || !strings.Contains(out, "ok=true") || !strings.Contains(out, "tls=verify-full") || !strings.Contains(out, "rolSoloLectura=true") {
		t.Fatalf("%d %q", code, out)
	}
	if out, _, code = run("db", "schema", "list", "--connection", "pg-test"); code != 0 || !strings.Contains(out, "app") || strings.Contains(out, "secreto") || !strings.Contains(out, "filas=2") {
		t.Fatalf("%d %q", code, out)
	}
	if out, _, code = run("db", "table", "list", "--connection", "pg-test", "--schema", "public"); code != 0 || !strings.Contains(out, "clientes_activos") || !strings.Contains(out, "view") {
		t.Fatalf("%d %q", code, out)
	}
	if out, _, code = run("db", "column", "list", "--connection", "pg-test", "--table", "public.clientes"); code != 0 || !strings.Contains(out, "numeric") || !strings.Contains(out, "timestamp with time zone") {
		t.Fatalf("%d %q", code, out)
	}
	dir := t.TempDir()
	q := writeFile(t, dir, "q.sql", "SELECT id, nombre, saldo, email FROM public.clientes WHERE id <= $1 ORDER BY id\n")
	out, _, code = run("db", "query", "--connection", "pg-test", "--file", q, "--arg", "2")
	if code != 0 || !strings.Contains(out, "id:int4 | nombre:text | saldo:numeric | email:text") || !strings.Contains(out, "1 | Ana | 1234.50 | ana@example.invalid") || !strings.Contains(out, "2 | Beto | <NULL> | <NULL>") || !strings.Contains(out, "filas=2") {
		t.Fatalf("%d %q", code, out)
	}
	// NULL como argumento, max-rows y truncado
	q2 := writeFile(t, dir, "q2.sql", "SELECT id FROM public.grande WHERE $1::text IS NULL ORDER BY id")
	out, _, code = run("db", "query", "--connection", "pg-test", "--file", q2, "--arg", "@null", "--max-rows", "5")
	if code != 0 || !strings.Contains(out, "filas=5 TRUNCADO por max_rows") {
		t.Fatalf("%d %q", code, out)
	}
	// --output guarda el JSON completo (0600) y solo imprime un resumen
	res := filepath.Join(dir, "res.json")
	out, _, code = run("db", "query", "--connection", "pg-test", "--file", q, "--arg", "3", "--output", res)
	fi, err := os.Stat(res)
	if code != 0 || err != nil || fi.Mode().Perm() != 0600 || !strings.Contains(out, "3 filas") || strings.Contains(out, "Ana") {
		t.Fatalf("%d %q %v", code, out, err)
	}
	if _, _, code = run("db", "query", "--connection", "pg-test", "--file", q, "--arg", "3", "--output", res); code != 1 {
		t.Fatalf("no debe sobrescribir un resultado existente: %d", code)
	}
	if out, _, code = run("db", "query", "--connection", "pg-test", "--file", q, "--arg", "1", "--json"); code != 0 || !strings.Contains(out, `"rowCount":1`) {
		t.Fatalf("%d %q", code, out)
	}
}

func TestCLIDBErroresYDenegaciones(t *testing.T) {
	r, pg := dbRigCLI(t)
	dir := t.TempDir()
	run := func(args ...string) (string, string, int) {
		o, e, c := runCLIAt(t, r.sock, args...)
		if strings.Contains(o+e, pg.ReadPass) {
			t.Errorf("la salida revela la contraseña")
		}
		return o, e, c
	}
	for name, sql := range map[string]string{"INSERT": "INSERT INTO public.bitacora(msg) VALUES ('x')", "múltiples": "SELECT 1; DELETE FROM public.clientes", "función": "SELECT pg_sleep(5)", "SET": "SET default_transaction_read_only = off"} {
		f := writeFile(t, dir, strings.ReplaceAll(name, " ", "_")+".sql", sql)
		_, errs, code := run("db", "query", "--connection", "pg-test", "--file", f)
		if code != 1 || !strings.Contains(errs, "query_rejected") || !strings.Contains(errs, "Pista:") {
			t.Errorf("%s: %d %q", name, code, errs)
		}
	}
	f := writeFile(t, dir, "ok.sql", "SELECT 1")
	// conexión sin permiso (existe pero no se concedió) y conexión inexistente: indistinguibles
	for _, alias := range []string{"pg-otra", "pg-nada"} {
		if _, errs, code := run("db", "query", "--connection", alias, "--file", f); code != 1 || !strings.Contains(errs, "not_authorized") {
			t.Errorf("%s: %d %q", alias, code, errs)
		}
	}
	// uso incorrecto: sin conexión, alias inválido, sin archivo, archivo inexistente
	for _, args := range [][]string{
		{"db"}, {"db", "query", "--file", f}, {"db", "query", "--connection", "NO_VALIDO", "--file", f}, {"db", "test"}, {"db", "table", "list"},
		{"db", "query", "--connection", "pg-test"}, {"db", "column", "list", "--connection", "pg-test"}, {"db", "foo"}, {"db", "connections"},
	} {
		if _, _, code := run(args...); code != 2 {
			t.Errorf("%v: código %d (se esperaba 2)", args, code)
		}
	}
	if _, _, code := run("db", "query", "--connection", "pg-test", "--file", filepath.Join(dir, "nada.sql")); code != 1 {
		t.Errorf("archivo inexistente: %d", code)
	}
	empty := writeFile(t, dir, "vacio.sql", "  \n")
	if _, _, code := run("db", "query", "--connection", "pg-test", "--file", empty); code != 1 {
		t.Errorf("consulta vacía: %d", code)
	}
	// F4: solo se PREPARA; no existen subcomandos de ejecución ni de aprobación
	for _, args := range [][]string{{"db", "change", "approve", "x"}, {"db", "change", "execute", "x"}, {"db", "change", "status", "no-es-un-id"}, {"db", "change", "prepare", "--connection", "pg-test"}, {"db", "approve", "x"}, {"db", "exec", "--connection", "pg-test"}} {
		if _, _, code := run(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

// F4: la CLI del agente solo PREPARA cambios estructurados y consulta su estado; nunca ejecuta ni aprueba.
func TestCLIDBCambiosEstructuradosSoloPreparar(t *testing.T) {
	pg := pgtest.Get(t)
	pol := strings.Replace(dbCLIPolicy, `"pg.query"]`, `"pg.query","pg.change.prepare"]`, 1)
	conns := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-test","engine":"postgresql","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%d,"database":"appdb",
  "tls":{"mode":"verify-full","ca_credential":"pg-t-ca"},"schemas":["public"],
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-t-ro"},"write":{"user":"secex_writer","secret":"pgc-t-rw"}}}]}`, pg.Port)
	files := multiFiles("")
	files["policy.json"], files["connections.json"] = pol, conns
	files["pgc-t-ro"], files["pgc-t-rw"] = pg.ReadPass+"\n", pg.WriterPass+"\n"
	files["pg-t-ca"] = string(pg.CAPEM)
	state := filepath.Join(tmpDir(t), "state")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	r := startServer(t, tmpDir(t), files, state)
	pg.MustAdmin(t, `TRUNCATE public.w_items RESTART IDENTITY; INSERT INTO public.w_items (id, nombre, cantidad, secreto_token) VALUES (1,'uno',10,'tok-1');`)
	dir := tmpDir(t)
	spec := writeFile(t, dir, "cambio.json", `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"UNO"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	out, errs, code := runCLIAt(t, r.sock, "db", "change", "prepare", "--connection", "pg-test", "--file", spec)
	if code != 0 || !strings.Contains(out, "estado=pending") || !strings.Contains(errs, "NO se ha escrito nada") || !strings.Contains(errs, "secure-exec-admin db-operations approve") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	for _, s := range []string{pg.WriterPass, pg.ReadPass, "127.0.0.1", "secex_writer", "UNO"} {
		if strings.Contains(out+errs, s) {
			t.Errorf("la salida revela %q", s)
		}
	}
	id := strings.Fields(strings.TrimPrefix(strings.Fields(out)[0], "op="))[0]
	if got := pg.MustAdmin(t, "SELECT nombre FROM public.w_items WHERE id=1;"); got != "uno" {
		t.Fatalf("preparar no escribe: %s", got)
	}
	if o, _, c := runCLIAt(t, r.sock, "db", "change", "status", id); c != 0 || !strings.Contains(o, "estado=pending") {
		t.Fatalf("%d %q", c, o)
	}
	if o, _, c := runCLIAt(t, r.sock, "db", "change", "list"); c != 0 || !strings.Contains(o, id) {
		t.Fatalf("%d %q", c, o)
	}
	if o, _, c := runCLIAt(t, r.sock, "db", "change", "cancel", id); c != 0 || !strings.Contains(o, "estado=canceled") {
		t.Fatalf("%d %q", c, o)
	}
	// JSON inválido y SQL libre: rechazados
	bad := writeFile(t, dir, "malo.json", "UPDATE w_items SET nombre='x'")
	if _, _, c := runCLIAt(t, r.sock, "db", "change", "prepare", "--connection", "pg-test", "--file", bad); c != 1 {
		t.Fatalf("%d", c)
	}
	sql := writeFile(t, dir, "sql.json", `{"op":"update","schema":"public","table":"w_items","sql":"UPDATE x SET a=1","where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	if _, e, c := runCLIAt(t, r.sock, "db", "change", "prepare", "--connection", "pg-test", "--file", sql); c != 1 || !strings.Contains(e, "invalid_request") {
		t.Fatalf("%d %q", c, e)
	}
}

func TestPrintDBTestOracleMuestraIdentidad(t *testing.T) {
	out := capture(t, func() {
		printDBTest([]byte(`{"ok":true,"serverVersion":"23.0.0.0.0","tls":"tcps-verify-full","identity":{"service":"verified","pdb":"verified","instance":"unpinned"},"targetCheck":"strong (service, pdb)","readOnlyRole":true,"warnings":["a\u001b[31mb"],"elapsedMs":12}`))
	})
	for _, want := range []string{"servidor=Oracle 23.0.0.0.0", "tls=tcps-verify-full", "identidad=servicio:verified,pdb:verified,instancia:unpinned", "rolSoloLectura=true"} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en %q", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("secuencias de escape sin depurar: %q", out)
	}
	pg := capture(t, func() {
		printDBTest([]byte(`{"ok":true,"serverVersion":"16.1","tls":"verify-full","targetCheck":"weak","readOnlyRole":true,"warnings":[],"elapsedMs":3}`))
	})
	if !strings.Contains(pg, "servidor=PostgreSQL 16.1") || strings.Contains(pg, "identidad=") {
		t.Errorf("PostgreSQL cambió: %q", pg)
	}
}

// F5-D: la CLI contra el servidor REAL (server.Run) y Oracle Free del laboratorio local FICTICIO (se omite si no está).
func TestCLIDBOracleConsultasPorAlias(t *testing.T) {
	tp, p := os.Getenv("SECEX_ORA_TCPS_PORT"), os.Getenv("SECEX_ORA_PORT")
	if tp == "" || p == "" {
		t.Skip("laboratorio Oracle no disponible")
	}
	work := os.Getenv("SECEX_D_WORK")
	if work == "" {
		work = "/tmp/x/f5d"
	}
	ca, err := os.ReadFile(filepath.Join(work, "pki", "ca-a.pem"))
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"version":2,
 "identities":[{"name":"claude-agent","uid":41001,"role":"agent"},{"name":"op-admin","uid":42001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"ora-lab","operations":["db.test","db.schema.list","db.table.list","db.column.list","ora.query"]}]}`
	conns := fmt.Sprintf(`{"version":1,"connections":[
 {"id":"ora-0001","alias":"ora-lab","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":%s,"service_name":"FREEPDB1","schemas":["SECEX_OWNER"],
  "tls":{"ca_credential":"ora-ca"},"identity_pin":{"pdb":"FREEPDB1"},"credentials":{"read":{"user":"secex_rd","secret":"orac-lab-ro"}}}]}`, tp)
	files := multiFiles("")
	files["policy.json"], files["connections.json"] = policy, conns
	files["orac-lab-ro"], files["ora-ca"] = "Rd-Ficticia1\n", string(ca)
	r := startServer(t, tmpDir(t), files, "")
	run := func(args ...string) (string, string, int) {
		o, e, c := runCLIAt(t, r.sock, args...)
		for _, s := range []string{"Rd-Ficticia1", "127.0.0.1", "secex_rd", tp, "FREEPDB1"} {
			if strings.Contains(o+e, s) && !strings.Contains(strings.Join(args, " "), s) {
				t.Errorf("la salida de %v revela %q:\n%s%s", args, s, o, e)
			}
		}
		return o, e, c
	}
	out, errs, code := run("db", "connections", "list")
	if code != 0 || !strings.Contains(out, "ora-lab") || !strings.Contains(out, "oracle") || !strings.Contains(out, "ops=db.column.list,db.schema.list,db.table.list,db.test,ora.query") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if out, _, code = run("db", "test", "--connection", "ora-lab"); code != 0 || !strings.Contains(out, "servidor=Oracle") || !strings.Contains(out, "tls=tcps-verify-full") || !strings.Contains(out, "pdb:verified") || !strings.Contains(out, "rolSoloLectura=true") {
		t.Fatalf("%d %q", code, out)
	}
	if out, _, code = run("db", "table", "list", "--connection", "ora-lab"); code != 0 || !strings.Contains(out, "ITEMS") || strings.Contains(out, "SECRETA") {
		t.Fatalf("%d %q", code, out)
	}
	if out, _, code = run("db", "column", "list", "--connection", "ora-lab", "--table", "SECEX_OWNER.ITEMS"); code != 0 || !strings.Contains(out, "NUMBER(10)") || !strings.Contains(out, "VARCHAR2(100 BYTE)") {
		t.Fatalf("%d %q", code, out)
	}
	dir := t.TempDir()
	q := writeFile(t, dir, "q.sql", "SELECT id, nombre, precio, fecha, datos FROM secex_owner.items WHERE id <= :1 ORDER BY id\n")
	out, _, code = run("db", "query", "--connection", "ora-lab", "--file", q, "--arg", "2")
	if code != 0 || !strings.Contains(out, "ID:number | NOMBRE:text | PRECIO:number | FECHA:datetime | DATOS:binary") || !strings.Contains(out, "1 | uno | 12.5 | 2026-01-02T00:00:00 | 00112233445566778899aabbccddeeff") || !strings.Contains(out, "2 | dos | 99999999.99 | <NULL> | <NULL>") || !strings.Contains(out, "filas=2") {
		t.Fatalf("%d %q", code, out)
	}
	for name, sql := range map[string]string{"DELETE": "DELETE FROM secex_owner.items", "autónoma": "SELECT secex_owner.auto_fn('x') FROM dual", "otro_esquema": "SELECT * FROM secex_owner.secreta"} {
		f := writeFile(t, dir, strings.ReplaceAll(name, "ó", "o")+".sql", sql)
		_, errs, code := run("db", "query", "--connection", "ora-lab", "--file", f)
		if code != 1 || !(strings.Contains(errs, "query_rejected") || strings.Contains(errs, "object_not_in_scope")) {
			t.Errorf("%s: %d %q", name, code, errs)
		}
	}
	// no existen escrituras Oracle
	cf := writeFile(t, dir, "c.json", `{"op":"insert","schema":"secex_owner","table":"items","rows":[{"id":900}]}`)
	if _, _, code = run("db", "change", "prepare", "--connection", "ora-lab", "--file", cf); code == 0 {
		t.Fatal("db change prepare no debe funcionar con Oracle")
	}
}

// An executor with no connections configured has no connection routes: the agent sees no connections, not an error.
func TestConnectionsListSinCatalogo(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, r *http.Request, b []byte) { http.NotFound(w, r) })
	for _, engine := range []string{"db", "aws"} {
		out, stderr, code := runCLI(t, s, engine, "connections", "list")
		if code != 0 || !strings.Contains(out, "0 conexiones autorizadas") {
			t.Errorf("%s: %d %q %q", engine, code, out, stderr)
		}
	}
	// other 404s are still errors
	_, stderr, code := runCLI(t, s, "db", "test", "--connection", "pg-x")
	if code == 0 || !strings.Contains(stderr, "404") {
		t.Errorf("db test: %d %q", code, stderr)
	}
}
