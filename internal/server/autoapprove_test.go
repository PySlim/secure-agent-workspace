package server

// Aprobación automática por política (pg.change.auto): la escritura que el agente PREPARA se ejecuta en el acto, con las
// mismas garantías que una aprobación humana salvo la revisión. PostgreSQL real de prueba; todo ficticio.

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/dbops"
)

const dbPolicyAuto = `{"version":2,
 "identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"other-agent","uid":2002,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"pg-test","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query","pg.change.prepare","pg.change.auto"]},
  {"identity":"other-agent","connection":"pg-test","operations":["db.test","pg.query","pg.change.prepare"]},
  {"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}]}`

// prepareAny: como prepare, pero devuelve el opId con cualquier código (la aprobación automática responde 200).
func (w *wRig) prepareAny(uid uint32, spec string) (int, string, string) {
	w.t.Helper()
	code, body := w.do(uid, "POST", "/v1/connections/"+w.aliasName()+"/changes", spec)
	id := ""
	if strings.HasPrefix(body, "{") {
		id, _ = jm(w.t, body)["opId"].(string)
	}
	return code, body, id
}

func TestDBAutoAprobacionEjecutaAlPreparar(t *testing.T) {
	w := newWRig(t, wOpts{policy: dbPolicyAuto})
	w.reset()
	code, body, id := w.prepareAny(2001, specUpd)
	j := jm(t, body)
	if code != 200 || j["state"] != "executed" || j["executed"] != true || j["autoApproved"] != true || j["requiresApproval"] != false {
		t.Fatalf("%d %s", code, body)
	}
	if j["evidence"].(map[string]any)["rowsAffected"].(float64) != 1 {
		t.Fatalf("%s", body)
	}
	if w.item(1) != "UNO|10|1|n1" {
		t.Fatalf("la escritura debió ejecutarse: %s", w.item(1))
	}
	// la respuesta al agente sigue sin revelar valores ni credenciales
	for _, leak := range []string{"tok-NUEVO", w.pg.WriterPass, w.pg.ReadPass, "secex_writer"} {
		if strings.Contains(body, leak) {
			t.Errorf("la respuesta revela %q", leak)
		}
	}
	rec, _ := w.store.Get(id)
	if rec.State != dbops.Executed || !rec.AutoApproved || rec.Approver != nil || rec.Payload != nil || rec.ApprovedAt == nil {
		t.Fatalf("%+v", rec)
	}
	// uso único: un aprobador no puede volver a ejecutarla
	if c, b := w.approve(uAdmin, id, rec.PayloadSHA256); c != 409 || !strings.Contains(b, "not_pending") {
		t.Fatalf("%d %s", c, b)
	}
	// auditoría: preparar → aprobación automática → ejecución, en ese orden, con el solicitante
	var seq []string
	for _, e := range w.events() {
		if e.OpID == id && e.ApproverName == "" { // el intento de reutilización del aprobador se comprueba arriba
			seq = append(seq, e.Event+"/"+e.Outcome)
			if e.RequesterName != "claude-agent" || e.ApproverName != "" {
				t.Errorf("%+v", e)
			}
		}
	}
	if got := strings.Join(seq, " "); !strings.HasPrefix(got, "db.change.prepare/ok db.auto_approve/ok db.execute/ok") {
		t.Fatalf("secuencia de auditoría: %v", seq)
	}
	all := w.audit.String() + w.logs.String()
	for _, leak := range []string{"tok-NUEVO", w.pg.WriterPass, "secex_writer"} {
		if strings.Contains(all, leak) {
			t.Errorf("auditoría/registro contiene %q", leak)
		}
	}
}

func TestDBAutoAprobacionEsPorIdentidad(t *testing.T) {
	w := newWRig(t, wOpts{policy: dbPolicyAuto})
	w.reset()
	// other-agent prepara sobre la misma conexión pero sin pg.change.auto: queda PENDIENTE
	code, body, id := w.prepare(2002, specUpd)
	if code != 202 || jm(t, body)["state"] != "pending" || jm(t, body)["requiresApproval"] != true {
		t.Fatalf("%d %s", code, body)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatalf("sin aprobación automática no debe escribir: %s", w.item(1))
	}
	if rec, _ := w.store.Get(id); rec.AutoApproved {
		t.Fatal("no debe marcarse como automática")
	}
	// el listado indica a cada agente cómo escribe
	_, b1 := w.do(2001, "GET", "/v1/connections", nil)
	_, b2 := w.do(2002, "GET", "/v1/connections", nil)
	if !strings.Contains(b1, `"writes":"auto"`) || !strings.Contains(b2, `"writes":"approval"`) {
		t.Fatalf("%s\n%s", b1, b2)
	}
	// los permisos de escritura no se anuncian como operaciones de lectura
	if strings.Contains(b1, "pg.change") {
		t.Fatalf("%s", b1)
	}
}

func TestDBAutoAprobacionNoEscribeSiLasFilasNoCoinciden(t *testing.T) {
	w := newWRig(t, wOpts{policy: dbPolicyAuto})
	w.reset()
	spec := `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"X"},"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":1}`
	code, body, _ := w.prepareAny(2001, spec)
	if code != 409 && code != 400 || !strings.Contains(body, "rows_mismatch") {
		t.Fatalf("%d %s", code, body)
	}
	if w.item(1) != "uno|10|0|n1" || w.item(2) != "dos|20|0|NULL" {
		t.Fatalf("no debe escribir nada: %s / %s", w.item(1), w.item(2))
	}
}

func TestDBAutoAprobacionSinAuditoriaNoEscribe(t *testing.T) {
	sink := &failingSink{after: 1 << 30}
	w := newWRig(t, wOpts{policy: dbPolicyAuto, sink: sink})
	w.reset()
	sink.mu.Lock()
	sink.after = sink.n + 1 // acepta el evento de preparación y falla en el de aprobación automática
	sink.mu.Unlock()
	code, body, id := w.prepareAny(2001, specUpd)
	if code != 500 || !strings.Contains(body, "audit_failure") {
		t.Fatalf("%d %s", code, body)
	}
	if w.item(1) != "uno|10|0|n1" {
		t.Fatalf("sin auditoría no se toca la base de datos: %s", w.item(1))
	}
	if id != "" {
		t.Fatalf("no debe devolver opId: %s", body)
	}
	for _, rec := range w.store.List(nil, "") {
		if rec.State == dbops.Executed || rec.State == dbops.Pending {
			t.Fatalf("la operación debe quedar fallida: %+v", rec)
		}
	}
}

const dbPolicyMigrate = `{"version":2,
 "identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"other-agent","uid":2002,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[{"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}],
 "connection_grants":[
  {"identity":"claude-agent","connection":"pg-test","operations":["db.test","pg.query","pg.change.prepare","pg.change.auto","pg.migrate.prepare","pg.migrate.auto"]},
  {"identity":"other-agent","connection":"pg-test","operations":["db.test","pg.query","pg.migrate.prepare"]},
  {"identity":"op-admin","connection":"pg-test","operations":["operations.approve"]}]}`

// migRig prepara una tabla propiedad del rol de escritura (las migraciones solo pueden alterar lo que ese rol posee).
func migRig(t *testing.T) *wRig {
	w := newWRig(t, wOpts{policy: dbPolicyMigrate})
	w.reset()
	w.pg.MustAdmin(t, `DROP TABLE IF EXISTS public.m_bitacora; CREATE TABLE public.m_bitacora (id int PRIMARY KEY, accion text NOT NULL,
 CONSTRAINT m_bitacora_accion_check CHECK (accion IN ('CREAR','ANULAR'))); INSERT INTO public.m_bitacora VALUES (1,'CREAR');
 ALTER TABLE public.m_bitacora OWNER TO secex_writer;`)
	t.Cleanup(func() { w.pg.MustAdmin(t, `DROP TABLE IF EXISTS public.m_bitacora;`) })
	return w
}

func (w *wRig) migrate(uid uint32, name, sql string) (int, string, string) {
	w.t.Helper()
	code, body := w.do(uid, "POST", "/v1/connections/pg-test/migrations", map[string]string{"name": name, "sql": sql})
	id := ""
	if strings.HasPrefix(body, "{") {
		id, _ = jm(w.t, body)["opId"].(string)
	}
	return code, body, id
}

const mig23b = `DO $$
BEGIN
  ALTER TABLE public.m_bitacora DROP CONSTRAINT m_bitacora_accion_check;
  ALTER TABLE public.m_bitacora ADD CONSTRAINT m_bitacora_accion_check CHECK (accion IN ('CREAR','ANULAR','ANULAR_CONTABILIZADO'));
END
$$;
COMMENT ON COLUMN m_bitacora.accion IS 'acción registrada';
UPDATE m_bitacora SET accion = 'ANULAR_CONTABILIZADO' WHERE id = 1;`

func TestMigracionAutomaticaSeAplicaEnUnaTransaccion(t *testing.T) {
	w := migRig(t)
	code, body, id := w.migrate(2001, "23b_bitacora", mig23b)
	j := jm(t, body)
	if code != 200 || j["state"] != "executed" || j["autoApproved"] != true || j["kind"] != "migration" {
		t.Fatalf("%d %s", code, body)
	}
	sum := j["summary"].(map[string]any)
	if sum["statements"].(float64) != 3 || sum["name"] != "23b_bitacora" || strings.Contains(body, "ANULAR_CONTABILIZADO") {
		t.Fatalf("el resumen no debe devolver el SQL: %s", body)
	}
	if got := w.pg.MustAdmin(t, "SELECT accion FROM public.m_bitacora WHERE id=1;"); got != "ANULAR_CONTABILIZADO" {
		t.Fatalf("la migración no se aplicó: %q", got)
	}
	if got := w.pg.MustAdmin(t, "SELECT col_description('public.m_bitacora'::regclass, 2);"); got != "acción registrada" {
		t.Fatalf("COMMENT (nombre sin esquema resuelto por search_path): %q", got)
	}
	var seq []string
	for _, e := range w.events() {
		if e.OpID == id {
			seq = append(seq, e.Event+"/"+e.Outcome)
		}
	}
	if strings.Join(seq, " ") != "db.migration.prepare/ok db.auto_approve/ok db.execute/ok" {
		t.Fatalf("auditoría: %v", seq)
	}
	// el listado lo indica
	_, b := w.do(2001, "GET", "/v1/connections", nil)
	if !strings.Contains(b, `"migrations":"auto"`) {
		t.Fatalf("%s", b)
	}
}

func TestMigracionQueFallaNoDejaNadaAplicado(t *testing.T) {
	w := migRig(t)
	// la 1.ª sentencia es válida; la 2.ª altera una tabla que el rol no posee: se revierte TODO
	sql := `ALTER TABLE public.m_bitacora ADD COLUMN extra int;
ALTER TABLE public.w_items ADD COLUMN extra int;`
	code, body, _ := w.migrate(2001, "parcial", sql)
	if code != 200 || jm(t, body)["state"] == "executed" || jm(t, body)["executed"] == true {
		t.Fatalf("%d %s", code, body)
	}
	if got := w.pg.MustAdmin(t, "SELECT count(*) FROM information_schema.columns WHERE table_name IN ('m_bitacora','w_items') AND column_name='extra';"); got != "0" {
		t.Fatalf("la migración fallida dejó cambios: %s columnas", got)
	}
}

func TestMigracionRechazadaNoLlegaALaBase(t *testing.T) {
	w := migRig(t)
	for _, sql := range []string{"BEGIN; ALTER TABLE public.m_bitacora ADD COLUMN x int; COMMIT;", "CREATE ROLE intruso LOGIN", "SET ROLE postgres"} {
		code, body, id := w.migrate(2001, "mala", sql)
		if code != 400 || !strings.Contains(body, "migration_rejected") || id != "" {
			t.Fatalf("%q: %d %s", sql, code, body)
		}
	}
	if got := w.pg.MustAdmin(t, "SELECT count(*) FROM pg_roles WHERE rolname='intruso';"); got != "0" {
		t.Fatal("CREATE ROLE no debe llegar a la base")
	}
}

func TestMigracionConAprobacionHumana(t *testing.T) {
	w := migRig(t)
	code, body, id := w.migrate(2002, "23b_bitacora", mig23b)
	if code != 202 || jm(t, body)["state"] != "pending" {
		t.Fatalf("%d %s", code, body)
	}
	if got := w.pg.MustAdmin(t, "SELECT accion FROM public.m_bitacora WHERE id=1;"); got != "CREAR" {
		t.Fatal("pendiente: no debe aplicarse")
	}
	// el aprobador ve el SQL COMPLETO
	c, rb := w.adm(uAdmin, "GET", "/admin/v1/db-operations/"+id, nil)
	rev, _ := jm(t, rb)["review"].(map[string]any)
	if c != 200 || rev == nil || rev["sql"] != mig23b || rev["op"] != "migration" {
		t.Fatalf("%d %s", c, rb)
	}
	if c, b := w.approve(uAdmin, id, w.hashOf(id)); c != 200 || jm(t, b)["state"] != "executed" {
		t.Fatalf("%d %s", c, b)
	}
	if got := w.pg.MustAdmin(t, "SELECT accion FROM public.m_bitacora WHERE id=1;"); got != "ANULAR_CONTABILIZADO" {
		t.Fatalf("%q", got)
	}
}

func TestCambioConCeroFilasEsperadas(t *testing.T) {
	w := newWRig(t, wOpts{policy: dbPolicyAuto})
	w.reset()
	code, body, _ := w.prepareAny(2001, `{"op":"update","schema":"public","table":"w_items","set":{"notas":null},"where":[{"col":"id","op":"eq","value":999}],"expected_rows":0}`)
	if code != 200 || jm(t, body)["state"] != "executed" {
		t.Fatalf("%d %s", code, body)
	}
	// 0 declarado pero hay filas: no se escribe
	code, body, _ = w.prepareAny(2001, `{"op":"update","schema":"public","table":"w_items","set":{"notas":null},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":0}`)
	if !strings.Contains(body, "rows_mismatch") || w.item(1) != "uno|10|0|n1" {
		t.Fatalf("%d %s", code, body)
	}
}
