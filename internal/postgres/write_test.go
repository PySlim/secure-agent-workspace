package postgres

// F4 — escrituras estructuradas contra un PostgreSQL REAL de prueba (aislado, efímero, ficticio): preparar (solo lectura),
// ejecutar (transacción) y verificar (conciliación). Incluye adversarias, concurrencia, fallos de red y COMMIT incierto.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/pgtest"
)

func (e *env) prep(spec string) (connector.Prepared, *connector.Failure) {
	return e.c.Prepare(context.Background(), connector.Target{ID: "conn-0001", Alias: "pg-test"}, e.wkey, []byte(spec))
}

func (e *env) mustPrep(t *testing.T, spec string) connector.Prepared {
	t.Helper()
	p, f := e.prep(spec)
	if f != nil {
		t.Fatalf("prepare falló: %s", f.Text())
	}
	return p
}

func (e *env) exec(p connector.Prepared) connector.Outcome {
	return e.execCtx(context.Background(), p)
}

func (e *env) execCtx(ctx context.Context, p connector.Prepared) connector.Outcome {
	return e.c.Execute(ctx, connector.Target{ID: "conn-0001", Alias: "pg-test"}, e.wkey, connector.Approved{OpID: "op1", Kind: p.Kind, Body: p.Body})
}

func (e *env) verify(p connector.Prepared) (connector.Proof, error) {
	return e.c.Verify(context.Background(), connector.Target{ID: "conn-0001"}, e.wkey, connector.Evidence{Kind: p.Kind, Body: p.Body})
}

func resetItems(t *testing.T, srv *pgtest.Server) {
	t.Helper()
	srv.MustAdmin(t, `TRUNCATE public.w_items, public.w_log RESTART IDENTITY; TRUNCATE public.w_trig; TRUNCATE public.w_compuesta;
INSERT INTO public.w_items (id, nombre, cantidad, notas, secreto_token) VALUES (1,'uno',10,'n1','tok-1'),(2,'dos',20,NULL,'tok-2'),(3,'tres',30,'n3','tok-3'),(4,'cuatro',40,'n4','tok-4'),(5,'cinco',50,'n5','tok-5');
INSERT INTO public.w_trig VALUES (1,'a'),(2,'b'); DELETE FROM public.w_log;
INSERT INTO public.w_compuesta VALUES (1,1,'x'),(1,2,'y'),(2,1,'z');`)
}

func item(t *testing.T, srv *pgtest.Server, id int) string {
	t.Helper()
	return srv.MustAdmin(t, fmt.Sprintf("SELECT coalesce((SELECT nombre||'|'||coalesce(cantidad::text,'NULL')||'|'||version||'|'||coalesce(notas,'NULL') FROM public.w_items WHERE id=%d), 'AUSENTE');", id))
}

func logCount(t *testing.T, srv *pgtest.Server) string {
	t.Helper()
	return srv.MustAdmin(t, "SELECT count(*) FROM public.w_log;")
}

func wEnv(t *testing.T, o opts) *env {
	t.Helper()
	o.writer = true
	e := newEnv(t, o)
	resetItems(t, e.srv)
	return e
}

const updOne = `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"UNO","notas":null},"increment":["version"],"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`

// ---------- ciclo feliz ----------

func TestInsertUpdateDeleteAutorizados(t *testing.T) {
	e := wEnv(t, opts{})
	// INSERT
	p := e.mustPrep(t, `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":100,"nombre":"nuevo","cantidad":5,"notas":null},{"id":101,"nombre":"otro","cantidad":6,"notas":"n"}]}`)
	if got := item(t, e.srv, 100); got != "AUSENTE" {
		t.Fatalf("preparar NO debe escribir: %s", got)
	}
	o := e.exec(p)
	if o.Result != connector.Executed || o.ResultID != 2 {
		t.Fatalf("%+v", o)
	}
	if item(t, e.srv, 100) != "nuevo|5|0|NULL" || item(t, e.srv, 101) != "otro|6|0|n" {
		t.Fatal(item(t, e.srv, 100), item(t, e.srv, 101))
	}
	// UPDATE con increment y NULL
	p = e.mustPrep(t, updOne)
	if o = e.exec(p); o.Result != connector.Executed || o.ResultID != 1 {
		t.Fatalf("%+v", o)
	}
	if item(t, e.srv, 1) != "UNO|10|1|NULL" || item(t, e.srv, 2) != "dos|20|0|NULL" {
		t.Fatal(item(t, e.srv, 1))
	}
	// UPDATE de varias filas con IN
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":99},"where":[{"col":"id","op":"in","values":[2,3,4]}],"expected_rows":3}`)
	if o = e.exec(p); o.Result != connector.Executed || o.ResultID != 3 {
		t.Fatalf("%+v", o)
	}
	if item(t, e.srv, 3) != "tres|99|0|n3" || item(t, e.srv, 5) != "cinco|50|0|n5" {
		t.Fatal("solo las filas del predicado")
	}
	// DELETE
	p = e.mustPrep(t, `{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"eq","value":5},{"col":"nombre","op":"eq","value":"cinco"}],"expected_rows":1}`)
	if o = e.exec(p); o.Result != connector.Executed || o.ResultID != 1 {
		t.Fatalf("%+v", o)
	}
	if item(t, e.srv, 5) != "AUSENTE" || item(t, e.srv, 4) == "AUSENTE" {
		t.Fatal("DELETE")
	}
	// la tabla compuesta y otro esquema habilitado
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_compuesta","set":{"v":"Y"},"where":[{"col":"a","op":"eq","value":1}],"expected_rows":2}`)
	if o = e.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	if got := e.srv.MustAdmin(t, "SELECT string_agg(v, ',' ORDER BY a, b) FROM public.w_compuesta;"); got != "Y,Y,z" {
		t.Fatal(got)
	}
	p = e.mustPrep(t, `{"op":"update","schema":"app","table":"w_app","set":{"v":"app2"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	if o = e.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	e.srv.MustAdmin(t, "UPDATE app.w_app SET v='app' WHERE id=1;")
}

func TestPrepararNoTieneEfectosNiConsumeSecuencias(t *testing.T) {
	e := wEnv(t, opts{})
	before := e.srv.MustAdmin(t, "SELECT (SELECT last_value::text||is_called::text FROM public.w_log_id_seq)||'/'||(SELECT count(*) FROM public.w_log)||'/'||(SELECT sum(n_tup_upd+n_tup_ins+n_tup_del) FROM pg_stat_user_tables WHERE relname IN ('w_trig','w_items'));")
	for _, spec := range []string{
		`{"op":"update","schema":"public","table":"w_trig","set":{"v":"zz"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		`{"op":"delete","schema":"public","table":"w_trig","where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`,
		`{"op":"insert","schema":"public","table":"w_trig","rows":[{"id":50,"v":"n"}]}`,
		updOne,
	} {
		p := e.mustPrep(t, spec)
		var pl Payload
		pl, err := ParsePayload(p.Body)
		if err != nil || pl.Target.Relid == 0 || pl.Target.Fingerprint == "" || len(pl.Target.PK) == 0 {
			t.Fatalf("%v %+v", err, pl.Target)
		}
	}
	time.Sleep(1500 * time.Millisecond)
	after := e.srv.MustAdmin(t, "SELECT (SELECT last_value::text||is_called::text FROM public.w_log_id_seq)||'/'||(SELECT count(*) FROM public.w_log)||'/'||(SELECT sum(n_tup_upd+n_tup_ins+n_tup_del) FROM pg_stat_user_tables WHERE relname IN ('w_trig','w_items'));")
	if before != after {
		t.Fatalf("la preparación cambió la base (secuencias, filas o contadores): %s → %s", before, after)
	}
	if logCount(t, e.srv) != "0" {
		t.Fatal("los triggers no deben dispararse al preparar")
	}
	// payload: triggers visibles y snapshot con las claves
	p := e.mustPrep(t, `{"op":"delete","schema":"public","table":"w_trig","where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`)
	pl, _ := ParsePayload(p.Body)
	if len(pl.Target.Triggers) != 1 || pl.Target.Triggers[0] != "w_trig_t" || pl.Snapshot == nil || pl.Snapshot.Count != 2 || len(pl.Snapshot.PKs) != 2 {
		t.Fatalf("%+v", pl)
	}
	r, _ := pl.Review()
	if len(r.Warnings) == 0 {
		t.Fatal("la revisión debe advertir de los triggers")
	}
	// el payload no contiene ninguna contraseña
	for _, s := range []string{e.pass, e.srv.WriterPass, e.srv.ReadPass} {
		if strings.Contains(string(p.Body), s) {
			t.Fatal("el payload contiene una credencial")
		}
	}
}

func TestLosTriggersSeEjecutanDentroDeLaTransaccionYSeRevierten(t *testing.T) {
	e := wEnv(t, opts{})
	p := e.mustPrep(t, `{"op":"update","schema":"public","table":"w_trig","set":{"v":"nuevo"},"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`)
	if o := e.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	if logCount(t, e.srv) != "2" {
		t.Fatalf("el trigger debía ejecutarse (2 filas): %s", logCount(t, e.srv))
	}
	// con una discrepancia de filas, todo (incluido el trigger) se REVIERTE
	e.srv.MustAdmin(t, "DELETE FROM public.w_log; TRUNCATE public.w_trig; INSERT INTO public.w_trig VALUES (1,'a'),(2,'b'); DELETE FROM public.w_log;")
	e.srv.MustAdmin(t, `CREATE OR REPLACE FUNCTION public.w_skip_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF OLD.id = 2 THEN RETURN NULL; END IF; RETURN NEW; END $f$;
CREATE TRIGGER w_skip BEFORE UPDATE ON public.w_trig FOR EACH ROW EXECUTE FUNCTION public.w_skip_fn();`)
	defer e.srv.Admin("DROP TRIGGER IF EXISTS w_skip ON public.w_trig; DROP FUNCTION IF EXISTS public.w_skip_fn();")
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_trig","set":{"v":"x"},"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`)
	o := e.exec(p)
	if o.Result != connector.Failed || o.Code != CodeRowsMismatch || o.ResultID != 1 {
		t.Fatalf("un trigger BEFORE que omite una fila debe dar rows_mismatch: %+v", o)
	}
	if got := e.srv.MustAdmin(t, "SELECT string_agg(v, ',' ORDER BY id) FROM public.w_trig;"); got != "a,b" {
		t.Fatalf("ROLLBACK incompleto: %s", got)
	}
	if logCount(t, e.srv) != "0" {
		t.Fatal("los efectos del trigger deben revertirse")
	}
}

// ---------- rechazos de la preparación ----------

func TestPrepararRechazaDestinosYOperacionesNoPermitidas(t *testing.T) {
	e := wEnv(t, opts{})
	w1 := `"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1`
	for name, tc := range map[string]struct{ spec, tag string }{
		"vista":                         {`{"op":"update","schema":"public","table":"w_view","set":{"nombre":"x"},` + w1 + `}`, ErrBadRequest},
		"tabla con reglas":              {`{"op":"update","schema":"public","table":"w_rules","set":{"v":"x"},` + w1 + `}`, ErrBadRequest},
		"sin clave primaria":            {`{"op":"update","schema":"public","table":"w_nopk","set":{"b":"x"},"where":[{"col":"a","op":"eq","value":1}],"expected_rows":1}`, ErrBadRequest},
		"columna generada":              {`{"op":"update","schema":"public","table":"w_gen","set":{"b":1},` + w1 + `}`, ErrBadRequest},
		"modificar la PK":               {`{"op":"update","schema":"public","table":"w_items","set":{"id":9},` + w1 + `}`, ErrBadRequest},
		"columna inexistente":           {`{"op":"update","schema":"public","table":"w_items","set":{"nada":"x"},` + w1 + `}`, ErrBadRequest},
		"tabla inexistente":             {`{"op":"update","schema":"public","table":"w_noexiste","set":{"a":"x"},` + w1 + `}`, ErrBadRequest},
		"esquema no habilitado":         {`{"op":"update","schema":"otro","table":"w_otro","set":{"v":"x"},` + w1 + `}`, ErrSchemaDenied},
		"esquema del sistema":           {`{"op":"update","schema":"pg_catalog","table":"pg_class","set":{"a":"x"},` + w1 + `}`, ErrBadRequest},
		"sin privilegio (UPDATE)":       {`{"op":"update","schema":"public","table":"w_denegada","set":{"v":"x"},` + w1 + `}`, "permission_denied"},
		"sin privilegio (INSERT)":       {`{"op":"insert","schema":"public","table":"w_denegada","rows":[{"id":9,"v":"x"}]}`, "permission_denied"},
		"sin privilegio (tabla ajena)":  {`{"op":"update","schema":"public","table":"clientes","set":{"nombre":"x"},` + w1 + `}`, "permission_denied"},
		"incrementar texto":             {`{"op":"update","schema":"public","table":"w_items","increment":["nombre"],` + w1 + `}`, ErrBadRequest},
		"insert sin PK":                 {`{"op":"insert","schema":"public","table":"w_items","rows":[{"nombre":"x"}]}`, ErrBadRequest},
		"filas esperadas distintas":     {`{"op":"update","schema":"public","table":"w_items","set":{"nombre":"x"},"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":3}`, CodeRowsMismatch},
		"ninguna fila coincide":         {`{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"eq","value":9999}],"expected_rows":1}`, CodeRowsMismatch},
		"predicado sobre columna ajena": {`{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id = 1 OR 1","op":"eq","value":1}],"expected_rows":1}`, ErrBadRequest},
		"inyección en el nombre":        {`{"op":"delete","schema":"public","table":"w_items\"; DROP TABLE w_items; --",` + w1 + `}`, ErrBadRequest},
		"DDL como operación":            {`{"op":"drop","schema":"public","table":"w_items"}`, ErrBadRequest},
		"truncate":                      {`{"op":"truncate","schema":"public","table":"w_items"}`, ErrBadRequest},
	} {
		_, f := e.prep(tc.spec)
		if f == nil || f.Tag != tc.tag {
			t.Errorf("%s: %v (se esperaba %s)", name, f, tc.tag)
			continue
		}
		e.noLeak(t, f.Text())
	}
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM public.w_items;"); n != "5" {
		t.Fatal("nada debe cambiar")
	}
}

func TestSinCredencialDeEscrituraOSinPrivilegiosNoSePuedeEscribir(t *testing.T) {
	// sin credencial de escritura en la conexión
	e := newEnv(t, opts{noWrite: true})
	_, f := e.c.Prepare(context.Background(), connector.Target{ID: "conn-0001"}, e.key, []byte(updOne))
	expectFail(t, f, "write_not_configured")
	if o := e.c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e.key, connector.Approved{Body: []byte(`{}`)}); o.Result != connector.Failed || o.Code != "write_not_configured" {
		t.Fatalf("%+v", o)
	}
	// la credencial de LECTURA no adquiere privilegios de escritura aunque se use como credencial de escritura
	srv := pgtest.Get(t)
	srv.MustAdmin(t, "CREATE ROLE secex_ro2 LOGIN PASSWORD 'ro2-ficticia' NOSUPERUSER; GRANT CONNECT ON DATABASE appdb TO secex_ro2; GRANT USAGE ON SCHEMA public TO secex_ro2; GRANT SELECT ON public.w_items TO secex_ro2;")
	defer srv.Admin("DROP OWNED BY secex_ro2; DROP ROLE secex_ro2;")
	e2 := newEnv(t, opts{writeUser: "secex_ro2", writePass: "ro2-ficticia"})
	resetItems(t, srv)
	_, f = e2.prep(updOne)
	expectFail(t, f, "permission_denied")
	_, f = e2.prep(`{"op":"insert","schema":"public","table":"w_items","rows":[{"id":77}]}`)
	expectFail(t, f, "permission_denied")
	// producción: prohibida (defensa del conector aunque el catálogo en memoria se manipulara)
	e3 := wEnv(t, opts{})
	prod := e3.conn
	prod.Environment = connections.EnvProd
	c := New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{prod}}, Store: e3.st, Red: e3.red})
	_, f = c.Prepare(context.Background(), connector.Target{ID: "conn-0001"}, e3.wkey, []byte(updOne))
	expectFail(t, f, "production_writes_forbidden")
	if o := c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e3.wkey, connector.Approved{Body: []byte(`{}`)}); o.Code != "production_writes_forbidden" {
		t.Fatalf("%+v", o)
	}
	// conexión deshabilitada
	off := e3.conn
	off.Enabled = false
	c = New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{off}}, Store: e3.st, Red: e3.red})
	if _, f = c.Prepare(context.Background(), connector.Target{ID: "conn-0001"}, e3.wkey, []byte(updOne)); f == nil {
		t.Fatal("deshabilitada")
	}
	if n := srv.MustAdmin(t, "SELECT count(*) FROM public.w_items WHERE id=77;"); n != "0" {
		t.Fatal("no debe haberse escrito nada")
	}
}

func TestUnRolDeEscrituraConAtributosPeligrososSeRechaza(t *testing.T) {
	srv := pgtest.Get(t)
	srv.MustAdmin(t, "CREATE ROLE secex_wbad LOGIN PASSWORD 'wbad-ficticia' CREATEROLE; GRANT CONNECT ON DATABASE appdb TO secex_wbad; GRANT USAGE ON SCHEMA public TO secex_wbad; GRANT SELECT, UPDATE ON public.w_items TO secex_wbad;")
	defer srv.Admin("DROP OWNED BY secex_wbad; DROP ROLE secex_wbad;")
	e := newEnv(t, opts{writeUser: "secex_wbad", writePass: "wbad-ficticia"})
	resetItems(t, srv)
	_, f := e.prep(updOne)
	expectFail(t, f, ErrWriteRole)
	srv.MustAdmin(t, "ALTER ROLE secex_wbad NOCREATEROLE; GRANT pg_write_server_files TO secex_wbad;")
	_, f = e.prep(updOne)
	expectFail(t, f, ErrWriteRole)
	srv.MustAdmin(t, "REVOKE pg_write_server_files FROM secex_wbad; ALTER ROLE secex_wbad BYPASSRLS;")
	_, f = e.prep(updOne)
	expectFail(t, f, ErrWriteRole)
}

// ---------- concurrencia: lo aprobado no actúa silenciosamente sobre un estado distinto ----------

func TestUnaAprobacionAntiguaNoOperaSobreUnEstadoDistinto(t *testing.T) {
	for name, change := range map[string]string{
		"valor modificado":     "UPDATE public.w_items SET notas='cambiada por otro' WHERE id=1;",
		"fila eliminada":       "DELETE FROM public.w_items WHERE id=1;",
		"otra fila entra":      "INSERT INTO public.w_items(id, nombre) VALUES (6,'uno');",
		"versión incrementada": "UPDATE public.w_items SET version=version+1 WHERE id=1;",
	} {
		e := wEnv(t, opts{})
		spec := updOne
		if name == "otra fila entra" {
			spec = `{"op":"update","schema":"public","table":"w_items","set":{"notas":"x"},"where":[{"col":"nombre","op":"eq","value":"uno"}],"expected_rows":1}`
		}
		p := e.mustPrep(t, spec)
		e.srv.MustAdmin(t, change)
		before := item(t, e.srv, 1)
		o := e.exec(p)
		if o.Result != connector.Stale || o.Code != CodeSnapshotChanged {
			t.Errorf("%s: %+v", name, o)
		}
		if item(t, e.srv, 1) != before {
			t.Errorf("%s: la operación obsoleta modificó la fila", name)
		}
	}
	// el estado vuelve a ser idéntico: la misma aprobación SÍ opera (la huella cubre solo el contenido revisado)
	e := wEnv(t, opts{})
	p := e.mustPrep(t, updOne)
	e.srv.MustAdmin(t, "UPDATE public.w_items SET notas='otra' WHERE id=1; UPDATE public.w_items SET notas='n1' WHERE id=1;")
	if o := e.exec(p); o.Result != connector.Executed {
		t.Fatalf("estado idéntico: %+v", o)
	}
	// filas no afectadas por el predicado pueden cambiar sin invalidar
	e = wEnv(t, opts{})
	p = e.mustPrep(t, updOne)
	e.srv.MustAdmin(t, "UPDATE public.w_items SET notas='otra' WHERE id=2;")
	if o := e.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	// ejecutar dos veces la misma operación: la segunda es obsoleta (el contenido ya cambió)
	if o := e.exec(p); o.Result != connector.Stale {
		t.Fatalf("segunda ejecución: %+v", o)
	}
	if item(t, e.srv, 1) != "UNO|10|1|NULL" {
		t.Fatalf("el segundo intento no debe incrementar otra vez: %s", item(t, e.srv, 1))
	}
}

func TestCambioDeEstructuraInvalidaLaOperacion(t *testing.T) {
	e := wEnv(t, opts{})
	e.srv.MustAdmin(t, "CREATE TABLE public.w_ddl (id integer PRIMARY KEY, v text); INSERT INTO public.w_ddl VALUES (1,'a'); GRANT SELECT, UPDATE ON public.w_ddl TO secex_writer;")
	defer e.srv.Admin("DROP TABLE IF EXISTS public.w_ddl;")
	p := e.mustPrep(t, `{"op":"update","schema":"public","table":"w_ddl","set":{"v":"b"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	e.srv.MustAdmin(t, "ALTER TABLE public.w_ddl ADD COLUMN extra integer;")
	if o := e.exec(p); o.Result != connector.Stale || o.Code != CodeTargetChanged {
		t.Fatalf("%+v", o)
	}
	if got := e.srv.MustAdmin(t, "SELECT v FROM public.w_ddl WHERE id=1;"); got != "a" {
		t.Fatal(got)
	}
	// tabla recreada (otro OID) con la misma forma
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_ddl","set":{"v":"b"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	e.srv.MustAdmin(t, "DROP TABLE public.w_ddl; CREATE TABLE public.w_ddl (id integer PRIMARY KEY, v text, extra integer); INSERT INTO public.w_ddl VALUES (1,'a'); GRANT SELECT, UPDATE ON public.w_ddl TO secex_writer;")
	if o := e.exec(p); o.Result != connector.Stale || o.Code != CodeTargetChanged {
		t.Fatalf("tabla recreada: %+v", o)
	}
	// se le añade una regla o se le revocan privilegios: se rechaza
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_ddl","set":{"v":"b"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`)
	e.srv.MustAdmin(t, "REVOKE UPDATE ON public.w_ddl FROM secex_writer;")
	if o := e.exec(p); o.Result != connector.Failed || o.Code != "permission_denied" {
		t.Fatalf("privilegio revocado: %+v", o)
	}
}

func TestLaConexionCambiadaDespuesDePrepararNoEjecuta(t *testing.T) {
	e := wEnv(t, opts{})
	p := e.mustPrep(t, updOne)
	// otro destino (huella) o límites más estrictos
	other := e.conn
	other.SystemIdentifier = "1234567890123456789"
	c := New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{other}}, Store: e.st, Red: e.red})
	if o := c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e.wkey, connector.Approved{Kind: "update", Body: p.Body}); o.Result != connector.Failed || o.Code != ErrTargetMismatch {
		t.Fatalf("%+v", o)
	}
	tight := e.conn
	tight.Limits.MaxRowsChanged = 1
	p2 := e.mustPrep(t, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":1},"where":[{"col":"id","op":"in","values":[2,3]}],"expected_rows":2}`)
	c = New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{tight}}, Store: e.st, Red: e.red})
	if o := c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e.wkey, connector.Approved{Kind: "update", Body: p2.Body}); o.Result != connector.Failed || o.Code != "limit_exceeded" {
		t.Fatalf("límite más estricto: %+v", o)
	}
	noSchema := e.conn
	noSchema.Schemas = []string{"app"}
	c = New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{noSchema}}, Store: e.st, Red: e.red})
	if o := c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e.wkey, connector.Approved{Kind: "update", Body: p.Body}); o.Code != ErrSchemaDenied {
		t.Fatalf("esquema retirado: %+v", o)
	}
	for _, bad := range [][]byte{nil, []byte(`{}`), []byte(`no json`), append([]byte(`{"v":1,"zzz":1}`), 0)} {
		if o := e.c.Execute(context.Background(), connector.Target{ID: "conn-0001"}, e.wkey, connector.Approved{Body: bad}); o.Result != connector.Failed || o.Code != "invalid_payload" {
			t.Errorf("%q: %+v", bad, o)
		}
	}
	if item(t, e.srv, 1) != "uno|10|0|n1" {
		t.Fatal("nada debe haberse ejecutado")
	}
}

// ---------- límites de tiempo, bloqueos, deadlocks y cancelación ----------

func TestBloqueoTiempoMaximoYDeadlock(t *testing.T) {
	// lock_timeout: un administrador retiene la fila
	e := wEnv(t, opts{limits: `{"lock_timeout_ms":300}`})
	p := e.mustPrep(t, updOne)
	done := make(chan error, 1)
	go func() {
		_, err := e.srv.Admin("BEGIN; SELECT id FROM public.w_items WHERE id=1 FOR UPDATE; SELECT pg_sleep(3); COMMIT;")
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.MustAdmin(t, "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE c.relname='w_items' AND l.mode='RowShareLock' AND l.granted;") == "0" {
		if time.Now().After(deadline) {
			t.Fatal("el bloqueo no se obtuvo")
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	o := e.exec(p)
	if o.Result != connector.Failed || o.Code != ErrLockTimeout || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v (%v)", o, time.Since(start))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if item(t, e.srv, 1) != "uno|10|0|n1" {
		t.Fatal("no debe cambiar tras el timeout")
	}
	// DEADLOCK: el administrador toma la fila 2 y luego pide la 1; la operación bloquea 1 y luego pide 2
	e = wEnv(t, opts{})
	p = e.mustPrep(t, `{"op":"update","schema":"public","table":"w_items","set":{"cantidad":777},"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`)
	adminDone := make(chan error, 1)
	go func() {
		_, err := e.srv.Admin("BEGIN; UPDATE public.w_items SET notas='adm' WHERE id=2; SELECT pg_sleep(1.5); UPDATE public.w_items SET notas='adm' WHERE id=1; COMMIT;")
		adminDone <- err
	}()
	time.Sleep(500 * time.Millisecond)
	o = e.exec(p)
	_ = <-adminDone
	switch o.Result {
	case connector.Executed: // la víctima fue el administrador: nuestra operación se aplicó completa
		if item(t, e.srv, 1) != "uno|777|0|n1" && !strings.HasPrefix(item(t, e.srv, 1), "uno|777|") {
			t.Fatalf("%s", item(t, e.srv, 1))
		}
	case connector.Failed, connector.Stale: // la víctima fue la operación o cambió el contenido: nada se aplicó
		if strings.Contains(item(t, e.srv, 2), "|777|") || strings.Contains(item(t, e.srv, 1), "|777|") {
			t.Fatalf("una operación fallida no debe dejar cambios: %s %s", item(t, e.srv, 1), item(t, e.srv, 2))
		}
	default:
		t.Fatalf("%+v", o)
	}
	if o.Result == connector.Failed && o.Code != "database_error" && o.Code != ErrLockTimeout && !strings.Contains(o.Code, "deadlock") {
		t.Logf("código del fallo: %s", o.Code)
	}
	if o.Result == connector.Indeterminate {
		t.Fatal("un deadlock nunca es un resultado incierto")
	}
}

func TestTiempoMaximoDeSentenciaYCancelacion(t *testing.T) {
	e := wEnv(t, opts{limits: `{"statement_timeout_ms":400}`})
	e.srv.MustAdmin(t, `CREATE TABLE public.w_lenta (id integer PRIMARY KEY, v text); INSERT INTO public.w_lenta VALUES (1,'a');
GRANT SELECT, UPDATE ON public.w_lenta TO secex_writer;
CREATE FUNCTION public.w_lenta_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN PERFORM pg_sleep(3); RETURN NEW; END $f$;
CREATE TRIGGER w_lenta_t BEFORE UPDATE ON public.w_lenta FOR EACH ROW EXECUTE FUNCTION public.w_lenta_fn();`)
	defer e.srv.Admin("DROP TABLE IF EXISTS public.w_lenta; DROP FUNCTION IF EXISTS public.w_lenta_fn();")
	spec := `{"op":"update","schema":"public","table":"w_lenta","set":{"v":"b"},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`
	p := e.mustPrep(t, spec)
	start := time.Now()
	o := e.exec(p)
	if o.Result != connector.Failed || o.Code != ErrStmtTimeout || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v (%v)", o, time.Since(start))
	}
	if got := e.srv.MustAdmin(t, "SELECT v FROM public.w_lenta WHERE id=1;"); got != "a" {
		t.Fatal(got)
	}
	// cancelación por contexto antes del COMMIT: no se aplica y el servidor deja de ejecutar
	e2 := wEnv(t, opts{limits: `{"statement_timeout_ms":8000}`})
	p = e2.mustPrep(t, spec)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(600 * time.Millisecond); cancel() }()
	start = time.Now()
	o = e2.execCtx(ctx, p)
	if o.Result != connector.Failed || time.Since(start) > 4*time.Second {
		t.Fatalf("%+v (%v)", o, time.Since(start))
	}
	for i := 0; i < 30; i++ {
		if e2.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-write';") == "0" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if e2.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-write';") != "0" {
		t.Fatal("quedan sesiones de escritura")
	}
	if got := e2.srv.MustAdmin(t, "SELECT v FROM public.w_lenta WHERE id=1;"); got != "a" {
		t.Fatal(got)
	}
}

// ---------- pérdida de conexión y COMMIT incierto ----------

// proxyEnv crea un entorno cuya conexión pasa por un proxy que aplica una regla a lo que envía el cliente.
// (TLS deshabilitado: excepción explícita de bucle local/dev, necesaria para que el proxy vea los mensajes).
func proxyEnv(t *testing.T, rule func([]byte) pgtest.Action) (*env, *env, *pgtest.Proxy) {
	t.Helper()
	srv := pgtest.Get(t)
	px, err := srv.NewProxy(rule)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(px.Close)
	via := newEnv(t, opts{writer: true, port: px.Port, tls: `{"mode":"disable"}`})
	direct := newEnv(t, opts{writer: true})
	resetItems(t, srv)
	return via, direct, px
}

func commitRule(act pgtest.Action) func([]byte) pgtest.Action {
	return func(chunk []byte) pgtest.Action {
		if pgtest.IsCommit(chunk) { // el COMMIT de la operación (las lecturas terminan en ROLLBACK)
			return act
		}
		return pgtest.Forward
	}
}

func TestPerdidaDeConexionAntesDelCommitEsFalloConfirmado(t *testing.T) {
	// se corta al enviar el DML (antes de COMMIT): el servidor revierte al desconectarse
	via, _, _ := proxyEnv(t, func(chunk []byte) pgtest.Action {
		if pgtest.ContainsQuery(chunk, "update") && pgtest.ContainsQuery(chunk, `"nombre"`) {
			return pgtest.DropAndClose
		}
		return pgtest.Forward
	})
	p := via.mustPrep(t, updOne)
	o := via.exec(p)
	if o.Result != connector.Failed {
		t.Fatalf("antes del COMMIT es un fallo CONFIRMADO, nunca incierto: %+v", o)
	}
	if item(t, via.srv, 1) != "uno|10|0|n1" {
		t.Fatal("el DML no debe haberse aplicado")
	}
}

func TestResultadoInciertoDuranteElCommitYConciliacionConEvidencia(t *testing.T) {
	cases := map[string]struct {
		spec    string
		cut     pgtest.Action
		applied bool
		check   func(t *testing.T, srv *pgtest.Server)
	}{
		"update aplicado (COMMIT llegó)": {updOne, pgtest.ForwardThenCut, true, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 1) != "UNO|10|1|NULL" {
				t.Fatal(item(t, srv, 1))
			}
		}},
		"update no aplicado (COMMIT no llegó)": {updOne, pgtest.DropAndClose, false, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 1) != "uno|10|0|n1" {
				t.Fatal(item(t, srv, 1))
			}
		}},
		"insert aplicado": {`{"op":"insert","schema":"public","table":"w_items","rows":[{"id":200,"nombre":"i","cantidad":1}]}`, pgtest.ForwardThenCut, true, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 200) != "i|1|0|NULL" {
				t.Fatal(item(t, srv, 200))
			}
		}},
		"insert no aplicado": {`{"op":"insert","schema":"public","table":"w_items","rows":[{"id":201,"nombre":"i","cantidad":1}]}`, pgtest.DropAndClose, false, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 201) != "AUSENTE" {
				t.Fatal(item(t, srv, 201))
			}
		}},
		"delete aplicado": {`{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"eq","value":3}],"expected_rows":1}`, pgtest.ForwardThenCut, true, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 3) != "AUSENTE" {
				t.Fatal(item(t, srv, 3))
			}
		}},
		"delete no aplicado": {`{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"eq","value":4}],"expected_rows":1}`, pgtest.DropAndClose, false, func(t *testing.T, srv *pgtest.Server) {
			if item(t, srv, 4) == "AUSENTE" {
				t.Fatal("no debía borrarse")
			}
		}},
	}
	for name, tc := range cases {
		via, direct, _ := proxyEnv(t, commitRule(tc.cut))
		p := via.mustPrep(t, tc.spec)
		o := via.exec(p)
		if o.Result != connector.Indeterminate || o.Code != CodeCommitUnknown {
			t.Errorf("%s: debe ser INCIERTO: %+v", name, o)
			continue
		}
		time.Sleep(300 * time.Millisecond)
		tc.check(t, via.srv)
		// conciliación con evidencia verificable (lectura, conexión directa)
		pr, err := direct.verify(p)
		want := connector.ProofNotApplied
		if tc.applied {
			want = connector.ProofApplied
		}
		if err != nil || pr.State != want {
			t.Errorf("%s: Verify = %+v %v (se esperaba %s)", name, pr, err, want)
		}
		// un reintento automático NO existe a este nivel: el núcleo no vuelve a llamar a Execute (se prueba en el servidor)
	}
}

func TestVerificarEsInconclusoSiOtraEscrituraCambioElEstado(t *testing.T) {
	e := wEnv(t, opts{})
	p := e.mustPrep(t, updOne)
	// otra parte modifica la fila a un valor que NO es el aprobado ni el original
	e.srv.MustAdmin(t, "UPDATE public.w_items SET nombre='tercero', notas='x' WHERE id=1;")
	pr, err := e.verify(p)
	if err != nil || pr.State != connector.ProofInconclusive {
		t.Fatalf("%+v %v", pr, err)
	}
	// update con increment cambiado: no se puede afirmar
	e = wEnv(t, opts{})
	p = e.mustPrep(t, updOne)
	e.srv.MustAdmin(t, "UPDATE public.w_items SET version=version+1 WHERE id=1;")
	if pr, _ = e.verify(p); pr.State != connector.ProofInconclusive {
		t.Fatalf("%+v", pr)
	}
	// delete con fila modificada
	e = wEnv(t, opts{})
	p = e.mustPrep(t, `{"op":"delete","schema":"public","table":"w_items","where":[{"col":"id","op":"eq","value":3}],"expected_rows":1}`)
	e.srv.MustAdmin(t, "UPDATE public.w_items SET nombre='mod' WHERE id=3;")
	if pr, _ = e.verify(p); pr.State != connector.ProofInconclusive {
		t.Fatalf("%+v", pr)
	}
	// insert con la PK existente pero otros valores
	e = wEnv(t, opts{})
	p = e.mustPrep(t, `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":300,"nombre":"a"}]}`)
	e.srv.MustAdmin(t, "INSERT INTO public.w_items(id,nombre) VALUES (300,'distinto');")
	if pr, _ = e.verify(p); pr.State != connector.ProofInconclusive {
		t.Fatalf("%+v", pr)
	}
	// estructura cambiada
	e = wEnv(t, opts{})
	p = e.mustPrep(t, updOne)
	e.srv.MustAdmin(t, "ALTER TABLE public.w_items ADD COLUMN zz integer;")
	defer e.srv.Admin("ALTER TABLE public.w_items DROP COLUMN IF EXISTS zz;")
	if pr, _ = e.verify(p); pr.State != connector.ProofInconclusive {
		t.Fatalf("%+v", pr)
	}
}

// ---------- secretos, credencial y aislamiento ----------

func TestLaEscrituraUsaSoloLaCredencialDeEscrituraYNoFiltraSecretos(t *testing.T) {
	e := wEnv(t, opts{})
	// durante la ejecución solo aparece el usuario de escritura; la lectura no se usa
	p := e.mustPrep(t, updOne)
	if o := e.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE usename='secex_ro';"); n != "0" {
		t.Fatalf("la escritura no debe usar la credencial de lectura: %s", n)
	}
	// errores de la preparación/ejecución sin contraseñas ni datos del destino
	bad := newEnv(t, opts{writer: true, writePass: "contraseña-incorrecta-1"})
	_, f := bad.prep(updOne)
	if f == nil || f.Tag != ErrAuthFailed {
		t.Fatalf("%v", f)
	}
	bad.noLeak(t, f.Text())
	o := bad.exec(p)
	if o.Result != connector.Failed || o.Code != ErrAuthFailed {
		t.Fatalf("%+v", o)
	}
	// el payload preparado nunca contiene credenciales
	if b, _ := json.Marshal(p); strings.Contains(string(b), e.srv.WriterPass) {
		t.Fatal("credencial en el payload")
	}
	// el conector de lectura (Read) sigue sin aceptar escrituras con la credencial de lectura
	for _, sql := range []string{"UPDATE public.w_items SET nombre='x' WHERE id=1", "INSERT INTO public.w_items(id) VALUES (900)", "DELETE FROM public.w_items WHERE id=1"} {
		if _, f := e.query(sql); f == nil || f.Tag != ErrQueryRejected {
			t.Errorf("%s: %v", sql, f)
		}
	}
	e.srv.MustAdmin(t, "UPDATE public.w_items SET nombre='uno', notas='n1', version=0 WHERE id=1;")
}

// La preparación usa una transacción READ ONLY y la ejecución una de lectura/escritura (se observa lo que se envía al servidor).
func TestPrepararUsaTransaccionDeSoloLecturaYEjecutarDeEscritura(t *testing.T) {
	var mu sync.Mutex
	var begins []string
	via, _, _ := proxyEnv(t, func(chunk []byte) pgtest.Action {
		if pgtest.ContainsQuery(chunk, "begin") {
			mu.Lock()
			begins = append(begins, strings.ToLower(string(chunk)))
			mu.Unlock()
		}
		return pgtest.Forward
	})
	p := via.mustPrep(t, updOne)
	mu.Lock()
	prep := strings.Join(begins, "|")
	begins = nil
	mu.Unlock()
	if !strings.Contains(prep, "read only") {
		t.Fatalf("la preparación debe usar READ ONLY: %q", prep)
	}
	if o := via.exec(p); o.Result != connector.Executed {
		t.Fatalf("%+v", o)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(begins) == 0 || strings.Contains(strings.Join(begins, "|"), "read only") {
		t.Fatalf("la ejecución debe usar una transacción de lectura/escritura: %q", begins)
	}
}

// Un error DEVUELTO por el servidor al hacer COMMIT (restricción diferida) es un fallo CONFIRMADO, no un resultado incierto.
func TestErrorDelServidorEnElCommitEsFalloConfirmado(t *testing.T) {
	e := wEnv(t, opts{})
	e.srv.MustAdmin(t, `CREATE TABLE public.w_defer (id integer PRIMARY KEY, v integer, CONSTRAINT w_defer_v UNIQUE (v) DEFERRABLE INITIALLY DEFERRED);
INSERT INTO public.w_defer VALUES (1,1),(2,2); GRANT SELECT, UPDATE ON public.w_defer TO secex_writer;`)
	defer e.srv.Admin("DROP TABLE IF EXISTS public.w_defer;")
	p := e.mustPrep(t, `{"op":"update","schema":"public","table":"w_defer","set":{"v":1},"where":[{"col":"id","op":"eq","value":2}],"expected_rows":1}`)
	o := e.exec(p)
	if o.Result != connector.Failed || o.Code == CodeCommitUnknown {
		t.Fatalf("el error del servidor en COMMIT debe ser un fallo confirmado: %+v", o)
	}
	if got := e.srv.MustAdmin(t, "SELECT v FROM public.w_defer WHERE id=2;"); got != "2" {
		t.Fatal(got)
	}
}
