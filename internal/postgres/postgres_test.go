package postgres

// Pruebas del conector contra un PostgreSQL REAL de prueba, aislado y efímero (internal/pgtest), con datos
// y credenciales FICTICIAS. No se usa ninguna base ni servidor ajeno.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/pgtest"
	"example.com/secure-executor/internal/secrets"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

type opts struct {
	user, pass string // por omisión secex_ro y su contraseña
	host       string // por omisión 127.0.0.1
	port       int
	db         string
	tls        string // JSON del bloque tls (vacío: verify-full con la CA de la prueba)
	schemas    string // JSON de la lista (por omisión ["public","app"])
	limits     string // JSON del bloque limits
	pin        string // system_identifier
	env        string // ambiente (dev)
	caPEM      []byte // por omisión la CA de la prueba
	now        func() time.Time
	writeJunk  bool // el archivo de credencial de escritura contiene basura (las lecturas no deben leerlo)
	writer     bool // la credencial de escritura es la del rol de escritura de mínimo privilegio (F4)
	writeUser  string
	writePass  string
	noWrite    bool // la conexión no declara credencial de escritura
}

type env struct {
	t    *testing.T
	srv  *pgtest.Server
	cat  *connections.Catalog
	conn connections.Connection
	st   *connections.Store
	red  *secrets.Redactor
	c    *Connector
	pass string
}

func newEnv(t *testing.T, o opts) *env {
	t.Helper()
	srv := pgtest.Get(t)
	if o.user == "" {
		o.user = pgtest.ReadUser
	}
	if o.pass == "" {
		o.pass = srv.ReadPass
	}
	if o.host == "" {
		o.host = srv.Host
	}
	if o.port == 0 {
		o.port = srv.Port
	}
	if o.db == "" {
		o.db = pgtest.DB
	}
	if o.schemas == "" {
		o.schemas = `["public","app"]`
	}
	if o.env == "" {
		o.env = "dev"
	}
	if o.tls == "" {
		o.tls = `{"mode":"verify-full","ca_credential":"pg-t-ca"}`
	}
	if o.caPEM == nil {
		o.caPEM = srv.CAPEM
	}
	extra := ""
	if o.limits != "" {
		extra += `,"limits":` + o.limits
	}
	if o.pin != "" {
		extra += `,"identity_pin":{"system_identifier":"` + o.pin + `"}`
	}
	wu, wp := "secex_unused_w", srv.WritePass
	if o.writer {
		wu, wp = pgtest.WriterUser, srv.WriterPass
	}
	if o.writeUser != "" {
		wu = o.writeUser
	}
	if o.writePass != "" {
		wp = o.writePass
	}
	wcred := fmt.Sprintf(`,"write":{"user":"%s","secret":"pgc-t-rw"}`, wu)
	if o.noWrite {
		wcred = ""
	}
	doc := fmt.Sprintf(`{"version":1,"connections":[{"id":"conn-0001","alias":"pg-test","engine":"postgresql","project":"prueba","environment":"%s","enabled":true,
 "host":"%s","port":%d,"database":"%s","tls":%s,"schemas":%s,
 "credentials":{"read":{"user":"%s","secret":"pgc-t-ro"}%s}%s}]}`,
		o.env, o.host, o.port, o.db, o.tls, o.schemas, o.user, wcred, extra)
	cat, err := connections.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("catálogo de prueba: %v", err)
	}
	dir := t.TempDir()
	w := func(n, c string) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w("pgc-t-ro", o.pass)
	if o.writeJunk {
		w("pgc-t-rw", "\x00basura")
	} else {
		w("pgc-t-rw", wp)
	}
	if err := os.WriteFile(filepath.Join(dir, "pg-t-ca"), o.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	st := connections.NewStore(dir, red)
	conn, _ := cat.ByAlias("pg-test")
	e := &env{t: t, srv: srv, cat: cat, conn: conn, st: st, red: red, pass: o.pass}
	e.c = New(Options{Catalog: cat, Store: st, Red: red, Now: o.now})
	return e
}

// wkey entrega la contraseña de ESCRITURA (lo que hace el núcleo SOLO en la ruta de escrituras aprobadas).
func (e *env) wkey() (string, error) {
	s, err := e.st.Load(e.conn, connections.RoleWrite)
	if err != nil {
		return "", err
	}
	defer s.Zero()
	return string(s.Bytes()), nil
}

// key entrega la contraseña de LECTURA (lo que hace el núcleo).
func (e *env) key() (string, error) {
	s, err := e.st.Load(e.conn, connections.RoleRead)
	if err != nil {
		return "", err
	}
	defer s.Zero()
	return string(s.Bytes()), nil
}

func (e *env) read(op connector.Op, params map[string]string) (connector.ReadResult, *connector.Failure) {
	return e.readCtx(context.Background(), op, params)
}

func (e *env) readCtx(ctx context.Context, op connector.Op, params map[string]string) (connector.ReadResult, *connector.Failure) {
	return e.c.Read(ctx, connector.Target{ID: "conn-0001", Alias: "pg-test"}, e.key, connector.ReadRequest{Op: op, Params: params})
}

func (e *env) query(sql string, args ...string) (*Result, *connector.Failure) {
	p := map[string]string{"sql": sql}
	if args != nil {
		b, _ := json.Marshal(args)
		p["args"] = string(b)
	}
	r, f := e.read(OpQuery, p)
	if f != nil {
		return nil, f
	}
	return r.Body.(*Result), nil
}

func (e *env) mustRes(t *testing.T, op connector.Op, p map[string]string) *Result {
	t.Helper()
	r, f := e.res(op, p)
	if f != nil {
		t.Fatalf("falló: %s", f.Text())
	}
	return r
}

func (e *env) mustQ(t *testing.T, sql string, args ...string) *Result {
	t.Helper()
	r, f := e.query(sql, args...)
	if f != nil {
		t.Fatalf("falló: %s", f.Text())
	}
	return r
}

// raw ejecuta SQL SALTÁNDOSE el clasificador (solo para inspeccionar la sesión): usa la misma conexión,
// transacción READ ONLY y cursor que Read.
func (e *env) raw(t *testing.T, sql string, args ...any) *Result {
	t.Helper()
	ctx := context.Background()
	lim := e.conn.Limits
	pc, f := e.c.connect(ctx, e.conn, e.key, lim)
	if f != nil {
		t.Fatalf("connect: %s", f.Text())
	}
	defer pc.Close(ctx)
	tx, err := pc.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
		t.Fatal(err)
	}
	r, err := e.c.cursorQuery(ctx, tx, lim, sql, args)
	if err != nil {
		t.Fatalf("raw: %v", err)
	}
	return r
}

func (e *env) mustRead(t *testing.T, op connector.Op, p map[string]string) any {
	t.Helper()
	r, f := e.read(op, p)
	if f != nil {
		t.Fatalf("falló: %s", f.Text())
	}
	return r.Body
}

func expectFail(t *testing.T, f *connector.Failure, tag string) {
	t.Helper()
	if f == nil || f.Tag != tag {
		t.Fatalf("se esperaba %q, hubo %v", tag, f)
	}
}

func cell(r *Result, row, col int) string {
	if r.Rows[row][col] == nil {
		return "<NULL>"
	}
	return *r.Rows[row][col]
}

func (e *env) noLeak(t *testing.T, outs ...string) {
	t.Helper()
	all := strings.Join(outs, "\n")
	for _, s := range []string{e.pass, e.srv.WritePass, e.srv.DangerPass, "127.0.0.1", fmt.Sprint(e.srv.Port), pgtest.ReadUser, "secex_rw_test"} {
		if strings.Contains(all, s) {
			t.Errorf("la salida revela %q: %s", s, all)
		}
	}
}

// ---------- listados y prueba de conexión ----------

func TestPruebaDeConexionYListados(t *testing.T) {
	e := newEnv(t, opts{})
	r, f := e.read(OpTest, nil)
	if f != nil {
		t.Fatal(f.Text())
	}
	ti := r.Body.(*TestResult)
	if !ti.OK || ti.TLS != "verify-full" || !ti.ReadOnlyRole || !strings.HasPrefix(ti.TargetCheck, "weak") {
		t.Fatalf("%+v", ti)
	}
	if ti.ServerVersion == "" || ti.Warnings == nil {
		t.Fatalf("%+v", ti)
	}
	// esquemas: solo los habilitados Y con privilegio
	sc := e.mustRes(t, OpSchemas, nil)
	var names []string
	for i := range sc.Rows {
		names = append(names, cell(sc, i, 0))
	}
	if strings.Join(names, ",") != "app,public" {
		t.Fatalf("esquemas visibles: %v (secreto y otro no deben aparecer)", names)
	}
	// tablas y vistas
	tb := e.mustRes(t, OpTables, map[string]string{"schema": "public"})
	got := map[string]string{}
	for i := range tb.Rows {
		got[cell(tb, i, 1)] = cell(tb, i, 2)
	}
	for n, k := range map[string]string{"clientes": "table", "pedidos": "table", "clientes_activos": "view", "grande": "table", "bitacora": "table"} {
		if got[n] != k {
			t.Errorf("tabla %s: %q", n, got[n])
		}
	}
	if len(got) != 5 {
		t.Errorf("solo debe listar lo habilitado: %v", got)
	}
	all := e.mustRes(t, OpTables, nil) // todos los esquemas habilitados
	if all.RowCount != 6 || cell(all, 0, 0) != "app" {
		t.Fatalf("%d filas", all.RowCount)
	}
	// columnas y tipos
	col := e.mustRes(t, OpColumns, map[string]string{"table": "public.clientes"})
	want := map[string]string{"id": "integer", "nombre": "text", "saldo": "numeric", "activo": "boolean", "creado": "timestamp with time zone", "nacimiento": "date", "foto": "bytea", "meta": "jsonb", "tags": "text[]"}
	for i := range col.Rows {
		if w, ok := want[cell(col, i, 1)]; ok && cell(col, i, 2) != w {
			t.Errorf("columna %s: tipo %q, se esperaba %q", cell(col, i, 1), cell(col, i, 2), w)
		}
	}
	if col.RowCount != 11 || cell(col, 0, 3) != "NO" || cell(col, 2, 3) != "YES" {
		t.Fatalf("columnas: %d filas, nullable %s/%s", col.RowCount, cell(col, 0, 3), cell(col, 2, 3))
	}
	if r := e.mustRes(t, OpColumns, map[string]string{"table": "clientes"}); r.RowCount != 11 { // sin esquema → el primero habilitado
		t.Fatal("esquema por omisión")
	}
	// esquemas no habilitados y tablas sin privilegio
	_, f = e.read(OpColumns, map[string]string{"table": "secreto.credenciales"})
	expectFail(t, f, ErrSchemaDenied)
	_, f = e.read(OpTables, map[string]string{"schema": "secreto"})
	expectFail(t, f, ErrSchemaDenied)
	for _, bad := range []string{"", "a.b.c", "x; drop", `"a".b`, "public.", ".t", "pg_catalog.pg_class"} {
		if _, f = e.read(OpColumns, map[string]string{"table": bad}); f == nil {
			t.Errorf("%q debe rechazarse", bad)
		}
	}
	if r := e.mustRes(t, OpColumns, map[string]string{"table": "public.noexiste"}); r.RowCount != 0 {
		t.Fatal("una tabla inexistente no tiene columnas")
	}
}

// res: lectura que devuelve *Result.
func (e *env) res(op connector.Op, p map[string]string) (*Result, *connector.Failure) {
	r, f := e.read(op, p)
	if f != nil {
		return nil, f
	}
	return r.Body.(*Result), nil
}

// ---------- tipos, NULL y parámetros ----------

func TestResultadosConservanTiposYNulls(t *testing.T) {
	e := newEnv(t, opts{})
	r := e.mustQ(t, "SELECT * FROM public.clientes ORDER BY id")
	wantTypes := []string{"int4", "text", "text", "numeric", "bool", "timestamptz", "date", "text", "bytea", "jsonb", "_text"}
	for i, c := range r.Columns {
		if c.Type != wantTypes[i] || c.OID == 0 {
			t.Errorf("columna %s: tipo %s/%d, se esperaba %s", c.Name, c.Type, c.OID, wantTypes[i])
		}
	}
	checks := []struct {
		row, col int
		want     string
	}{
		{0, 3, "1234.50"},                               // numeric sin conversión a float
		{3, 3, "12345678901234567890.12"},               // precisión arbitraria intacta
		{1, 2, "<NULL>"}, {1, 3, "<NULL>"}, {1, 4, "f"}, // boolean en su texto nativo: t / f
		{0, 5, "2026-01-02 03:04:05+00"}, // timestamptz en UTC, ISO
		{3, 5, "2026-03-04 07:00:00+00"}, // +05 normalizado a UTC
		{0, 6, "1990-05-06"}, {3, 6, "2000-02-29"},
		{0, 8, `\xdeadbeef`}, {2, 8, `\x00ff`}, {3, 8, `\x`}, // bytea hexadecimal, sin conversión
		{0, 9, `{"a": 1, "b": [1, 2]}`}, // jsonb tal como lo devuelve PostgreSQL
		{0, 10, "{x,y}"},
		{3, 7, ""},                // cadena vacía ≠ NULL
		{3, 4, "<NULL>"},          // boolean NULL
		{0, 7, "nota larga ñ 日本"}, // UTF-8 íntegro
	}
	for _, c := range checks {
		if got := cell(r, c.row, c.col); got != c.want {
			t.Errorf("fila %d columna %d: %q, se esperaba %q", c.row, c.col, got, c.want)
		}
	}
	if r.RowCount != 4 || r.Truncated || len(r.Rows) != 4 || r.ElapsedMs < 0 || r.Limits.MaxRows != 500 {
		t.Fatalf("%+v", r)
	}
	// JSON: null real, no la cadena "NULL"
	b, _ := json.Marshal(r.Rows[1])
	if !strings.Contains(string(b), "null") || strings.Contains(string(b), "NULL") {
		t.Fatalf("%s", b)
	}
	// resultado vacío conserva columnas
	r = e.mustQ(t, "SELECT id, nombre FROM public.clientes WHERE id < 0")
	if r.RowCount != 0 || len(r.Columns) != 2 || r.Rows == nil || r.Truncated {
		t.Fatalf("%+v", r)
	}
	// otros tipos y expresiones permitidas
	r = e.mustQ(t, "SELECT 1.0::float8, 'x'::char(3), interval '1 day 2 hours', '2026-01-01'::timestamp, true, 'NaN'::numeric, null::int")
	for i, want := range []string{"1", "x  ", "P1DT2H", "2026-01-01 00:00:00", "t", "NaN", "<NULL>"} {
		if got := cell(r, 0, i); got != want {
			t.Errorf("expresión %d: %q, se esperaba %q", i, got, want)
		}
	}
}

func TestParametrosSeEnvianComoTextoSinInterpolar(t *testing.T) {
	e := newEnv(t, opts{})
	r := e.mustQ(t, "SELECT id, nombre FROM public.clientes WHERE id = $1 AND activo = $2", "3", "true")
	if r.RowCount != 1 || cell(r, 0, 1) != "Carla" {
		t.Fatalf("%+v", r)
	}
	// NULL como parámetro
	b, _ := json.Marshal([]*string{nil})
	r2, f := e.read(OpQuery, map[string]string{"sql": "SELECT $1::text IS NULL AS n", "args": string(b)})
	if f != nil || cell(r2.Body.(*Result), 0, 0) != "t" {
		t.Fatalf("%v", f)
	}
	// un intento de inyección es solo un valor: PostgreSQL lo rechaza como dato inválido
	_, f = e.query("SELECT id FROM public.clientes WHERE id = $1", "1 OR 1=1")
	expectFail(t, f, "query_error")
	r = e.mustQ(t, "SELECT $1::text", "'; DROP TABLE public.clientes; --")
	if cell(r, 0, 0) != "'; DROP TABLE public.clientes; --" {
		t.Fatal("el valor debe volver intacto")
	}
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM public.clientes;"); n != "4" {
		t.Fatal(n)
	}
	// cantidad de parámetros
	_, f = e.query("SELECT $1, $2", "a")
	expectFail(t, f, ErrBadRequest)
	_, f = e.query("SELECT 1", "sobra")
	expectFail(t, f, ErrBadRequest)
	_, f = e.read(OpQuery, map[string]string{"sql": "SELECT $1", "args": "no json"})
	expectFail(t, f, ErrBadRequest)
	_, f = e.read(OpQuery, map[string]string{"sql": "SELECT $1", "args": `["a"] extra`})
	expectFail(t, f, ErrBadRequest)
}

// ---------- denegaciones ----------

func TestSentenciasDeEscrituraYConstruccionesPeligrosasSeDenieganSinEjecutarse(t *testing.T) {
	e := newEnv(t, opts{})
	before := e.srv.MustAdmin(t, "SELECT (SELECT count(*) FROM public.clientes)||'/'||(SELECT count(*) FROM public.bitacora)||'/'||(SELECT last_value FROM public.seq_prueba);")
	for name, sql := range map[string]string{
		"INSERT":               "INSERT INTO public.clientes(id,nombre) VALUES (9,'x')",
		"UPDATE":               "UPDATE public.clientes SET nombre='x'",
		"DELETE":               "DELETE FROM public.clientes",
		"DDL":                  "CREATE TABLE public.nueva(a int)",
		"DROP":                 "DROP TABLE public.clientes",
		"TRUNCATE":             "TRUNCATE public.clientes",
		"múltiples sentencias": "SELECT 1; DELETE FROM public.clientes",
		"múltiples (final)":    "SELECT 1; SELECT 2",
		"CTE con escritura":    "WITH d AS (DELETE FROM public.clientes RETURNING *) SELECT * FROM d",
		"FOR UPDATE":           "SELECT * FROM public.clientes FOR UPDATE",
		"SELECT INTO":          "SELECT * INTO public.copia FROM public.clientes",
		"cambio de sesión":     "SET default_transaction_read_only = off",
		"set_config":           "SELECT set_config('default_transaction_read_only','off',false)",
		"COMMIT":               "COMMIT",
		"SET TRANSACTION":      "SET TRANSACTION READ WRITE",
		"función con efectos":  "SELECT f_efecto()",
		"función calificada":   "SELECT public.f_efecto()",
		"nextval":              "SELECT nextval('public.seq_prueba')",
		"pg_sleep":             "SELECT pg_sleep(30)",
		"pg_read_file":         "SELECT pg_read_file('/etc/passwd')",
		"COPY":                 "COPY public.clientes TO PROGRAM 'id'",
		"DO":                   "DO $$ BEGIN DELETE FROM public.clientes; END $$",
		"CALL":                 "CALL p()",
		"EXPLAIN ANALYZE":      "EXPLAIN ANALYZE SELECT * FROM public.clientes",
		"advisory lock":        "SELECT pg_advisory_lock(1)",
		"terminate":            "SELECT pg_terminate_backend(1)",
		"dólar":                "SELECT $$x$$",
		"escape":               "SELECT E'\\x41'",
		"vacío":                "",
	} {
		_, f := e.query(sql)
		if f == nil || f.Status >= 500 && f.Tag != ErrQueryRejected {
			t.Errorf("%s: debe rechazarse (%v)", name, f)
			continue
		}
		if f.Tag != ErrQueryRejected {
			t.Errorf("%s: el rechazo debe venir del clasificador, no del servidor: %s", name, f.Text())
		}
	}
	after := e.srv.MustAdmin(t, "SELECT (SELECT count(*) FROM public.clientes)||'/'||(SELECT count(*) FROM public.bitacora)||'/'||(SELECT last_value FROM public.seq_prueba);")
	if before != after {
		t.Fatalf("la base cambió: %s → %s", before, after)
	}
	if e.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-read';") != "0" {
		t.Error("no deben quedar sesiones abiertas")
	}
}

// DEFENSA EN PROFUNDIDAD: lo que ocurre si el clasificador se equivocara. Se salta sqlguard y se comprueba que
// las capas del MOTOR (protocolo extendido, cursor, READ ONLY, privilegios) contienen cada intento.
func TestLasCapasDelMotorContienenLoQueElClasificadorNoVeria(t *testing.T) {
	e := newEnv(t, opts{})
	conn := e.conn
	ctx := context.Background()
	lim := conn.Limits
	before := e.srv.MustAdmin(t, "SELECT (SELECT count(*) FROM public.clientes)||'/'||(SELECT count(*) FROM public.bitacora)||'/'||(SELECT last_value FROM public.seq_prueba)||'/'||(SELECT count(*) FROM public.grande);")
	for name, sql := range map[string]string{
		"múltiples sentencias (protocolo)": "SELECT 1; DELETE FROM public.clientes",
		"múltiples benignas":               "SELECT 1; SELECT 2",
		"CTE con escritura en el cursor":   "WITH d AS (DELETE FROM public.bitacora RETURNING *) SELECT * FROM d",
		"INSERT directo":                   "INSERT INTO public.bitacora(msg) VALUES ('x')",
		"función que escribe":              "SELECT public.f_efecto()",
		"nextval":                          "SELECT nextval('public.seq_prueba')",
		"FOR UPDATE":                       "SELECT * FROM public.clientes FOR UPDATE",
		"SELECT INTO":                      "SELECT * INTO public.copia FROM public.clientes",
		"COMMIT dentro del cursor":         "COMMIT",
		"SET TRANSACTION":                  "SET TRANSACTION READ WRITE",
		"ROLLBACK; …":                      "ROLLBACK; SELECT 1",
		"tabla sin privilegio":             "SELECT * FROM secreto.credenciales",
		"tabla con otro esquema":           "SELECT * FROM otro.datos",
	} {
		pc, f := e.c.connect(ctx, conn, e.key, lim)
		if f != nil {
			t.Fatal(f.Text())
		}
		tx, err := pc.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// la misma preparación que Read: READ ONLY
		if _, err = tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			t.Fatal(err)
		}
		_, qerr := e.c.cursorQuery(ctx, tx, lim, sql, nil)
		_ = tx.Rollback(ctx)
		_ = pc.Close(ctx)
		if qerr == nil {
			t.Errorf("%s: el MOTOR debía rechazar o contener la sentencia", name)
		}
	}
	after := e.srv.MustAdmin(t, "SELECT (SELECT count(*) FROM public.clientes)||'/'||(SELECT count(*) FROM public.bitacora)||'/'||(SELECT last_value FROM public.seq_prueba)||'/'||(SELECT count(*) FROM public.grande);")
	if before != after {
		t.Fatalf("la base cambió: %s → %s", before, after)
	}
}

func TestEsquemaYPermisosPorConexion(t *testing.T) {
	// la conexión solo habilita «public»: «app» no aparece y sus tablas no se resuelven sin calificar
	e := newEnv(t, opts{schemas: `["public"]`})
	sc := e.mustRes(t, OpSchemas, nil)
	if sc.RowCount != 1 || cell(sc, 0, 0) != "public" {
		t.Fatalf("%+v", sc.Rows)
	}
	_, f := e.read(OpTables, map[string]string{"schema": "app"})
	expectFail(t, f, ErrSchemaDenied)
	_, f = e.query("SELECT * FROM productos") // search_path = pg_catalog, public
	expectFail(t, f, "query_error")
	// los permisos del motor mandan: calificar el esquema no da acceso a lo no concedido
	_, f = e.query("SELECT * FROM secreto.credenciales")
	expectFail(t, f, "permission_denied")
	_, f = e.query("SELECT hash FROM secreto.credenciales")
	expectFail(t, f, "permission_denied")
	// un usuario sin SELECT sobre una tabla no la ve en el catálogo
	tb := e.mustRes(t, OpTables, map[string]string{"schema": "public"})
	for i := range tb.Rows {
		if cell(tb, i, 1) == "credenciales" {
			t.Fatal("no debe listarse")
		}
	}
	// el ejemplo explícito: «app» está permitido en la otra conexión
	e2 := newEnv(t, opts{})
	if r := e2.mustQ(t, "SELECT nombre FROM productos ORDER BY id"); r.RowCount != 2 || cell(r, 0, 0) != "Lápiz" {
		t.Fatalf("%+v", r.Rows)
	}
}

// ---------- rol de solo lectura ----------

func TestUnRolConPrivilegiosDeEscrituraSeRechazaAntesDeConsultar(t *testing.T) {
	srv := pgtest.Get(t)
	for name, o := range map[string]opts{
		"con INSERT/UPDATE/DELETE":  {user: pgtest.DangerUser, pass: srv.DangerPass},
		"credenciales de escritura": {user: "secex_rw_test", pass: srv.WritePass},
	} {
		e := newEnv(t, o)
		for _, op := range []connector.Op{OpTest, OpQuery} {
			p := map[string]string{"sql": "SELECT 1"}
			_, f := e.read(op, p)
			if f == nil || f.Tag != ErrRoleNotReadOnly {
				t.Errorf("%s/%s: %v", name, op, f)
			}
		}
	}
	// atributos peligrosos
	srv.MustAdmin(t, "CREATE ROLE secex_creador LOGIN PASSWORD 'cr-ficticia' CREATEROLE; GRANT CONNECT ON DATABASE appdb TO secex_creador; GRANT USAGE ON SCHEMA public TO secex_creador; GRANT SELECT ON public.clientes TO secex_creador;")
	defer srv.Admin("DROP OWNED BY secex_creador; DROP ROLE secex_creador;")
	e := newEnv(t, opts{user: "secex_creador", pass: "cr-ficticia"})
	_, f := e.read(OpQuery, map[string]string{"sql": "SELECT 1"})
	expectFail(t, f, ErrRoleNotReadOnly)
	srv.MustAdmin(t, "ALTER ROLE secex_creador NOCREATEROLE; GRANT pg_write_server_files TO secex_creador;")
	_, f = e.read(OpQuery, map[string]string{"sql": "SELECT 1"})
	expectFail(t, f, ErrRoleNotReadOnly)
	srv.MustAdmin(t, "REVOKE pg_write_server_files FROM secex_creador;")
	r, f := e.read(OpTest, nil)
	if f != nil {
		t.Fatalf("un rol ya sin atributos peligrosos debe pasar: %v", f)
	}
	_ = r
	// el rol de lectura corriente no tiene privilegios peligrosos
	if ti := newEnv(t, opts{}).mustRead(t, OpTest, nil).(*TestResult); !ti.ReadOnlyRole {
		t.Fatal("secex_ro debe ser de solo lectura")
	}
}

// ---------- límites, tiempos y cancelación ----------

func TestLimiteDeFilasYDeBytes(t *testing.T) {
	e := newEnv(t, opts{limits: `{"max_rows":100,"max_bytes":4000}`, env: "dev"})
	r := e.mustQ(t, "SELECT id FROM public.grande ORDER BY id")
	if r.RowCount != 100 || !r.Truncated || r.TruncatedBy != "max_rows" || len(r.Rows) != 100 || cell(r, 99, 0) != "100" {
		t.Fatalf("filas: %d truncado=%v por %s", r.RowCount, r.Truncated, r.TruncatedBy)
	}
	r = e.mustQ(t, "SELECT id, relleno FROM public.grande ORDER BY id")
	if !r.Truncated || r.TruncatedBy != "max_bytes" || r.RowCount >= 100 {
		t.Fatalf("bytes: %d filas, truncado=%v por %q", r.RowCount, r.Truncated, r.TruncatedBy)
	}
	if _, b, _, _ := r.Metrics(); b > 4000 {
		t.Fatalf("el resultado supera el límite: %d bytes", b)
	}
	// el agente solo puede REDUCIR el límite de filas
	r2, f := e.read(OpQuery, map[string]string{"sql": "SELECT id FROM public.grande", "max_rows": "7"})
	if f != nil || r2.Body.(*Result).RowCount != 7 || !r2.Body.(*Result).Truncated {
		t.Fatalf("%v", f)
	}
	r2, f = e.read(OpQuery, map[string]string{"sql": "SELECT id FROM public.grande", "max_rows": "100000"})
	if f != nil || r2.Body.(*Result).RowCount != 100 {
		t.Fatalf("no se puede ampliar el límite: %v", f)
	}
	_, f = e.read(OpQuery, map[string]string{"sql": "SELECT 1", "max_rows": "0"})
	expectFail(t, f, ErrBadRequest)
	// exactamente en el límite NO se marca truncado
	r = e.mustQ(t, "SELECT id FROM public.grande WHERE id <= 100 ORDER BY id")
	if r.RowCount != 100 || r.Truncated {
		t.Fatalf("%d %v", r.RowCount, r.Truncated)
	}
	// el límite por omisión del catálogo es 500 filas
	e2 := newEnv(t, opts{})
	if r = e2.mustQ(t, "SELECT id FROM public.grande"); r.RowCount != 500 || !r.Truncated {
		t.Fatalf("%d", r.RowCount)
	}
	// una sola fila enorme no puede esquivar el límite de bytes
	e3 := newEnv(t, opts{limits: `{"max_bytes":1000}`})
	r = e3.mustQ(t, "SELECT repeat('x', 100000)")
	if r.RowCount != 0 || !r.Truncated || r.TruncatedBy != "max_bytes" {
		t.Fatalf("%d %v %s", r.RowCount, r.Truncated, r.TruncatedBy)
	}
}

func TestTiempoMaximoDeEjecucion(t *testing.T) {
	e := newEnv(t, opts{limits: `{"statement_timeout_ms":300}`})
	start := time.Now()
	_, f := e.query("SELECT count(*) FROM generate_series(1, 300000000)")
	expectFail(t, f, ErrStmtTimeout)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("tardó %v", d)
	}
	// el servidor realmente canceló: no queda nada ejecutándose
	waitNoActive(t, e.srv)
	// y el timeout configurado se aplica por encima del del rol (que era 0 = sin límite)
	if r := e.raw(t, "SELECT current_setting('statement_timeout')"); cell(r, 0, 0) != "300ms" {
		t.Fatalf("statement_timeout: %s", cell(r, 0, 0))
	}
}

func waitNoActive(t *testing.T, srv *pgtest.Server) {
	t.Helper()
	for i := 0; i < 30; i++ {
		if srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-read';") == "0" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("quedan sesiones de lectura activas en el servidor")
}

func TestTiempoMaximoDeEsperaDeBloqueos(t *testing.T) {
	e := newEnv(t, opts{limits: `{"lock_timeout_ms":250}`})
	// un administrador retiene un bloqueo exclusivo sobre la tabla
	done := make(chan error, 1)
	go func() {
		_, err := e.srv.Admin("BEGIN; LOCK TABLE public.grande IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(4); COMMIT;")
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.MustAdmin(t, "SELECT count(*) FROM pg_locks WHERE mode='AccessExclusiveLock' AND relation='public.grande'::regclass AND granted;") == "0" {
		if time.Now().After(deadline) {
			t.Fatal("el bloqueo no se obtuvo")
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	_, f := e.query("SELECT count(*) FROM public.grande")
	expectFail(t, f, ErrLockTimeout)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("esperó %v", d)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// liberado el bloqueo, la consulta funciona
	if r := e.mustQ(t, "SELECT count(*) FROM public.grande"); cell(r, 0, 0) != "5000" {
		t.Fatal(cell(r, 0, 0))
	}
}

func TestCancelacionPorContexto(t *testing.T) {
	e := newEnv(t, opts{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(400 * time.Millisecond); cancel() }()
	start := time.Now()
	_, f := e.readCtx(ctx, OpQuery, map[string]string{"sql": "SELECT count(*) FROM generate_series(1, 2000000000)"})
	if f == nil || (f.Tag != ErrCanceled && f.Tag != ErrStmtTimeout) {
		t.Fatalf("%v", f)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("la cancelación tardó %v", d)
	}
	waitNoActive(t, e.srv) // el servidor dejó de ejecutar la consulta
	// un contexto ya cancelado no abre conexión
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, f = e.readCtx(ctx2, OpTest, nil); f == nil {
		t.Fatal("contexto cancelado")
	}
}

func TestPerdidaDeConexionDuranteLaConsulta(t *testing.T) {
	e := newEnv(t, opts{})
	go func() {
		for i := 0; i < 40; i++ {
			time.Sleep(150 * time.Millisecond)
			if out, _ := e.srv.Admin("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name='secex-read' AND state='active';"); out == "1" {
				return
			}
		}
	}()
	_, f := e.query("SELECT count(*) FROM generate_series(1, 2000000000)")
	if f == nil || f.Tag != ErrConnectionLost {
		t.Fatalf("%v", f)
	}
	e.noLeak(t, f.Text())
	// el siguiente intento abre otra conexión sin problemas
	if _, f := e.query("SELECT 1"); f != nil {
		t.Fatal(f.Text())
	}
}

func TestConexionesSimultaneasAcotadas(t *testing.T) {
	e := newEnv(t, opts{limits: `{"statement_timeout_ms":1500}`})
	var wg sync.WaitGroup
	var mu sync.Mutex
	busy, other := 0, 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, f := e.query("SELECT count(*) FROM generate_series(1, 300000000)")
			mu.Lock()
			defer mu.Unlock()
			if f != nil && f.Tag == ErrBusy {
				busy++
			} else {
				other++
			}
		}()
		time.Sleep(60 * time.Millisecond)
	}
	wg.Wait()
	if busy < 2 || other > 2 {
		t.Fatalf("máximo %d simultáneas: ocupadas=%d, otras=%d", maxConcurrent, busy, other)
	}
}

// ---------- credenciales, errores y destinos equivocados ----------

func TestCredencialesInvalidasYDestinosEquivocados(t *testing.T) {
	srv := pgtest.Get(t)
	for name, tc := range map[string]struct {
		o    opts
		want string
	}{
		"contraseña incorrecta": {opts{pass: "no-es-esta-1234"}, ErrAuthFailed},
		"usuario inexistente":   {opts{user: "no_existe", pass: srv.ReadPass}, ErrAuthFailed},
		"base inexistente":      {opts{db: "nodb"}, ErrTargetMismatch},
		"puerto cerrado":        {opts{port: closedPort(t)}, ErrConnectFailed},
		"servidor inexistente":  {opts{host: "127.0.0.2", port: closedPort(t)}, ErrConnectFailed},
	} {
		e := newEnv(t, tc.o)
		for _, op := range []connector.Op{OpTest, OpQuery} {
			_, f := e.read(op, map[string]string{"sql": "SELECT 1"})
			if f == nil || f.Tag != tc.want {
				t.Errorf("%s/%s: %v", name, op, f)
				continue
			}
			e.noLeak(t, f.Text(), f.Msg, f.Tag)
			if f.Cause != nil {
				t.Errorf("%s: la causa interna no debe viajar", name)
			}
		}
	}
	// credencial ausente o ilegible: no se conecta
	e := newEnv(t, opts{})
	_, f := e.c.Read(context.Background(), connector.Target{ID: "conn-0001"}, func() (string, error) { return "", fmt.Errorf("x") }, connector.ReadRequest{Op: OpTest})
	expectFail(t, f, ErrCredential)
}

// Un servidor que acepta TCP y no responde nunca (handshake que no termina): agotar el plazo al CONECTAR es
// connect_timeout, nunca statement_timeout (no se llegó a ejecutar nada).
func TestPlazoAgotadoAlConectarNoEsStatementTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	}()
	e := newEnv(t, opts{port: l.Addr().(*net.TCPAddr).Port})
	for _, op := range []connector.Op{OpTest, OpQuery} {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		start := time.Now()
		_, f := e.readCtx(ctx, op, map[string]string{"sql": "SELECT 1"})
		cancel()
		if f == nil || f.Tag != ErrConnectTimeout {
			t.Fatalf("%s: se esperaba %s, llegó %v", op, ErrConnectTimeout, f)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("%s: el plazo del llamador no se respetó (%v)", op, d)
		}
	}
}

func TestClasificacionDeFallosAlConectar(t *testing.T) {
	c := New(Options{})
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"plazo agotado": {fmt.Errorf("connect: %w", context.DeadlineExceeded), ErrConnectTimeout},
		"cancelado":     {fmt.Errorf("connect: %w", context.Canceled), ErrCanceled},
	} {
		if f := c.classifyConnect(tc.err); f == nil || f.Tag != tc.want {
			t.Errorf("%s: %v", name, f)
		}
	}
}

func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestHuellaDelServidor(t *testing.T) {
	srv := pgtest.Get(t)
	// huella correcta
	e := newEnv(t, opts{pin: srv.SystemID})
	r, f := e.read(OpTest, nil)
	if f != nil && f.Tag == ErrPinUnverifiable {
		// el rol de lectura no puede leer pg_control_system: se concede ese único EXECUTE, como documenta el diseño
		srv.MustAdmin(t, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO secex_ro;")
		defer srv.Admin("REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM secex_ro;")
		r, f = e.read(OpTest, nil)
	}
	if f != nil {
		t.Fatalf("%v", f)
	}
	if ti := r.Body.(*TestResult); !strings.HasPrefix(ti.TargetCheck, "strong") {
		t.Fatalf("%+v", ti)
	}
	// huella de otro servidor: no se ejecuta nada
	bad := newEnv(t, opts{pin: "1234567890123456789"})
	for _, op := range []connector.Op{OpTest, OpQuery} {
		_, f = bad.read(op, map[string]string{"sql": "SELECT 1"})
		expectFail(t, f, ErrTargetMismatch)
	}
	// y sin permiso para leer la huella: no se «adivina», se rechaza
	srv.MustAdmin(t, "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM secex_ro, PUBLIC;")
	if _, f = e.read(OpTest, nil); f == nil || f.Tag != ErrPinUnverifiable {
		t.Fatalf("%v", f)
	}
}

// ---------- TLS ----------

func TestTLSVerificacionCompleta(t *testing.T) {
	srv := pgtest.Get(t)
	// correcto: CA de la prueba + host con SAN
	e := newEnv(t, opts{})
	if ti := e.mustRead(t, OpTest, nil).(*TestResult); ti.TLS != "verify-full" {
		t.Fatal(ti.TLS)
	}
	ssl := e.raw(t, "SELECT ssl::text, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
	if cell(ssl, 0, 0) != "true" || !strings.HasPrefix(cell(ssl, 0, 1), "TLSv1.") {
		t.Fatalf("la sesión no usa TLS: %v", ssl.Rows)
	}
	for name, tc := range map[string]struct {
		o    opts
		want string
	}{
		"CA que no firmó el certificado": {opts{caPEM: srv.OtherCAPEM}, ErrTLSFailed},
		"sin CA (raíces del sistema)":    {opts{tls: `{"mode":"verify-full"}`}, ErrTLSFailed},
		"nombre del servidor equivocado": {opts{host: "localhost"}, ErrTLSFailed},
		"certificado vencido":            {opts{now: func() time.Time { return time.Now().Add(72 * time.Hour) }}, ErrTLSFailed},
		"certificado aún no válido":      {opts{now: func() time.Time { return time.Now().Add(-72 * time.Hour) }}, ErrTLSFailed},
	} {
		e := newEnv(t, tc.o)
		for _, op := range []connector.Op{OpTest, OpQuery} {
			_, f := e.read(op, map[string]string{"sql": "SELECT 1"})
			if f == nil || f.Tag != tc.want {
				t.Errorf("%s/%s: %v", name, op, f)
				continue
			}
			e.noLeak(t, f.Text())
		}
	}
	// CA corrupta o ausente
	e = newEnv(t, opts{caPEM: []byte("no es un pem")})
	if _, f := e.read(OpTest, nil); f == nil || f.Tag != ErrCredential {
		t.Fatalf("%v", f)
	}
}

// Un servidor que NO ofrece TLS: la conexión debe fallar y NO enviar la contraseña (ni el arranque) en claro.
func TestNuncaSeDegradaATextoPlano(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 8)
		_, _ = c.Read(buf) // SSLRequest
		_, _ = c.Write([]byte("N"))
		_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		rest := make([]byte, 4096)
		n, _ := c.Read(rest)
		got <- rest[:n]
	}()
	e := newEnv(t, opts{port: l.Addr().(*net.TCPAddr).Port})
	_, f := e.read(OpTest, nil)
	if f == nil || (f.Tag != ErrTLSUnavailable && f.Tag != ErrTLSFailed) {
		t.Fatalf("%v", f)
	}
	select {
	case b := <-got:
		if len(b) != 0 {
			t.Fatalf("tras negarse el TLS el cliente envió %d bytes en claro: %q", len(b), b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("el servidor falso no terminó")
	}
}

func TestTLSDeshabilitadoSoloExplicitoEnBucleLocalDev(t *testing.T) {
	e := newEnv(t, opts{tls: `{"mode":"disable"}`})
	ti := e.mustRead(t, OpTest, nil).(*TestResult)
	if ti.TLS != "disabled-loopback" || len(ti.Warnings) == 0 {
		t.Fatalf("%+v", ti)
	}
	ssl := e.raw(t, "SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
	if cell(ssl, 0, 0) != "false" {
		t.Fatalf("debe ser sin TLS: %v", ssl.Rows)
	}
	// el catálogo no permite la excepción fuera de bucle local o de dev
	srv := pgtest.Get(t)
	for name, doc := range map[string]string{
		"host remoto": `{"mode":"disable"}`,
	} {
		_ = doc
		cat := fmt.Sprintf(`{"version":1,"connections":[{"id":"conn-0001","alias":"pg-x","engine":"postgresql","project":"p","environment":"dev","enabled":true,"host":"db.example.invalid","port":%d,"database":"appdb","tls":{"mode":"disable"},"credentials":{"read":{"user":"u","secret":"pgc-x-ro"}}}]}`, srv.Port)
		if _, err := connections.Parse([]byte(cat)); err == nil {
			t.Errorf("%s: debe rechazarse", name)
		}
	}
	// defensa en profundidad: aunque el catálogo en memoria se manipulara, el conector no baja la guardia
	bad := e.conn
	bad.Host, bad.Environment = "db.example.invalid", connections.EnvDev
	c := New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{bad}}, Store: e.st, Red: e.red})
	if _, f := c.Read(context.Background(), connector.Target{ID: "conn-0001"}, e.key, connector.ReadRequest{Op: OpTest}); f == nil || f.Tag != "internal_error" {
		t.Fatalf("%v", f)
	}
}

// ---------- entorno, secretos y credencial de escritura ----------

// El entorno NO puede alterar el destino, el transporte ni la sesión: con cualquier variable PG* presente el
// conector se NIEGA a conectar (cierra en falso) y no abre ninguna conexión; ~/.pgpass y archivos de servicio
// jamás se consultan porque la contraseña se entrega explícitamente.
func TestElEntornoNoAlteraLaConexion(t *testing.T) {
	e := newEnv(t, opts{})
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, ".pgpass"), []byte(fmt.Sprintf("%s:%d:%s:%s:OTRA-CLAVE-DEL-PGPASS\n", e.srv.Host, e.srv.Port, pgtest.DB, pgtest.ReadUser)), 0600)
	_ = os.WriteFile(filepath.Join(home, ".pg_service.conf"), []byte("[x]\nhost=203.0.113.9\nport=1\n"), 0600)
	t.Setenv("HOME", home) // sin PG*: ~/.pgpass y ~/.pg_service.conf existen pero NO se usan
	r := e.raw(t, `SELECT current_user::text, current_database()::text, current_setting('application_name'),
  current_setting('default_transaction_read_only'), current_setting('statement_timeout'), current_setting('transaction_read_only'),
  (SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid())`)
	want := []string{pgtest.ReadUser, pgtest.DB, "secex-read", "on", "10s", "on", "true"}
	for i, w := range want {
		if cell(r, 0, i) != w {
			t.Errorf("columna %d: %q, se esperaba %q", i, cell(r, 0, i), w)
		}
	}
	// con variables PG* hostiles: se rechaza, sin conectar, y el mensaje solo cita NOMBRES
	for k, v := range map[string]string{
		"PGHOST": "203.0.113.9", "PGSSLMODE": "disable", "PGOPTIONS": "-c default_transaction_read_only=off", "PGPASSWORD": "env-clave-secreta",
		"PGSERVICE": "svc-hostil-77", "PGSSLROOTCERT": "/ruta-hostil-inexistente",
	} {
		t.Setenv(k, v)
		_, f := e.read(OpTest, nil)
		if f == nil || f.Tag != "environment_not_clean" || !strings.Contains(f.Msg, k) || strings.Contains(f.Text(), v) {
			t.Errorf("%s: %v", k, f)
		}
		_ = os.Unsetenv(k)
	}
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE application_name='secex-read';"); n != "0" {
		t.Fatalf("no debe haber conectado: %s sesiones", n)
	}
	// limpio de nuevo: funciona
	if _, f := e.read(OpTest, nil); f != nil {
		t.Fatal(f.Text())
	}
}

func TestSecretosNuncaSalenNiSePersisten(t *testing.T) {
	e := newEnv(t, opts{})
	// un valor de la base de datos igual a una credencial registrada se oculta
	r := e.mustQ(t, "SELECT $1::text, 'ok'::text", "xx-"+e.pass+"-yy")
	if strings.Contains(cell(r, 0, 0), e.pass) || !r.Redacted || cell(r, 0, 1) != "ok" {
		t.Fatalf("%q redactado=%v", cell(r, 0, 0), r.Redacted)
	}
	// y un mensaje de error del servidor con la credencial también
	_, f := e.query("SELECT $1::int", e.pass)
	if f == nil {
		t.Fatal("debía fallar")
	}
	e.noLeak(t, f.Text())
	if !e.red.Registered(e.pass) {
		t.Fatal("la credencial debe quedar registrada en el depurador")
	}
}

func TestLasLecturasNuncaUsanLaCredencialDeEscritura(t *testing.T) {
	// el archivo de la credencial de escritura contiene basura: si se leyera, fallaría
	e := newEnv(t, opts{writeJunk: true})
	_ = e.mustQ(t, "SELECT 1")
	_ = e.mustRes(t, OpSchemas, nil)
	if _, f := e.read(OpTest, nil); f != nil {
		t.Fatal(f.Text())
	}
	// y en el servidor no aparece nunca el usuario de escritura
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM pg_stat_activity WHERE usename = 'secex_rw_test';"); n != "0" {
		t.Fatalf("%s sesiones con el usuario de escritura", n)
	}
	// la sesión de lectura es del usuario de lectura
	r := e.mustQ(t, "SELECT session_user::text")
	if cell(r, 0, 0) != pgtest.ReadUser {
		t.Fatal(cell(r, 0, 0))
	}
}

func TestSoloLecturasYSinEscrituras(t *testing.T) {
	e := newEnv(t, opts{})
	d := e.c.Descriptor()
	if len(d.Writes) != 1 || d.Writes[0] != "pg.change.prepare" || d.IsWrite(OpQuery) || !d.IsWrite("pg.change.prepare") || d.Validate() != nil {
		t.Fatalf("%+v", d)
	}
	// las lecturas del agente NUNCA admiten una operación de escritura
	if _, f := e.read("pg.change.prepare", map[string]string{"sql": "SELECT 1"}); f == nil {
		t.Fatal("Read no debe aceptar pg.change.prepare")
	}
	if _, f := e.c.Classify([]byte(`{}`)); f == nil {
		t.Fatal(f)
	}
	if _, f := e.c.Prepare(context.Background(), connector.Target{}, e.key, nil); f == nil {
		t.Fatal("Prepare")
	}
	if o := e.c.Execute(context.Background(), connector.Target{}, e.key, connector.Approved{}); o.Result != connector.Failed {
		t.Fatal("Execute")
	}
	if _, err := e.c.Verify(context.Background(), connector.Target{}, e.key, connector.Evidence{}); err == nil {
		t.Fatal("Verify")
	}
	// conexión desconocida, deshabilitada o de otro motor
	for _, id := range []string{"", "conn-9999"} {
		if _, f := e.c.Read(context.Background(), connector.Target{ID: id}, e.key, connector.ReadRequest{Op: OpTest}); f == nil || f.Tag != "not_authorized" {
			t.Errorf("%q: %v", id, f)
		}
	}
	if _, f := e.read("pg.drop", nil); f == nil {
		t.Fatal("operación desconocida")
	}
}

// La capa del MOTOR que NO depende de privilegios: una función SECURITY DEFINER (escribe con los privilegios de su dueño)
// solo la detiene la transacción READ ONLY que impone el conector. Se salta el clasificador a propósito.
func TestLaTransaccionDeSoloLecturaContieneUnaFuncionConEfectosConPrivilegios(t *testing.T) {
	e := newEnv(t, opts{})
	before := e.srv.MustAdmin(t, "SELECT count(*) FROM public.bitacora_prueba;")
	for name, sql := range map[string]string{
		"SECURITY DEFINER que escribe": "SELECT public.f_definer()",
		"varias sentencias":            "SELECT 1; SELECT public.f_definer()",
		"CTE con escritura":            "WITH d AS (DELETE FROM public.bitacora RETURNING *) SELECT count(*) FROM d",
		"FOR UPDATE":                   "SELECT * FROM public.clientes FOR UPDATE",
	} {
		_, f := e.c.run(context.Background(), e.conn, e.key, e.conn.Limits, connector.ReadRequest{Op: OpQuery}, sql, nil)
		if f == nil {
			t.Errorf("%s: el motor debía contenerlo", name)
			continue
		}
		if name == "SECURITY DEFINER que escribe" && f.Tag != "read_only_violation" {
			t.Errorf("%s: %s (debe detenerlo la transacción de solo lectura)", name, f.Text())
		}
	}
	if after := e.srv.MustAdmin(t, "SELECT count(*) FROM public.bitacora_prueba;"); after != before {
		t.Fatalf("la función escribió: %s → %s", before, after)
	}
	// y sin pasar por la transacción de solo lectura SÍ escribiría (la función es real): comprobación de que la prueba es válida
	pc, f := e.c.connect(context.Background(), e.conn, e.key, e.conn.Limits)
	if f != nil {
		t.Fatal(f.Text())
	}
	defer pc.Close(context.Background())
	// (la sesión ya es de solo lectura por defecto: otra capa; se desactiva solo en ESTA conexión de prueba para demostrar que la función es real)
	if _, err := pc.Exec(context.Background(), "SET default_transaction_read_only = off"); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.Exec(context.Background(), "SELECT public.f_definer()"); err != nil {
		t.Fatalf("la función debe poder escribir fuera de una transacción de solo lectura: %v", err)
	}
	if n := e.srv.MustAdmin(t, "SELECT count(*) FROM public.bitacora_prueba;"); n != "1" {
		t.Fatalf("la función de demostración debía escribir 1 fila: %s", n)
	}
	e.srv.MustAdmin(t, "DELETE FROM public.bitacora_prueba;")
}

// La verificación del destino compara base y usuario REALES de la sesión con los del catálogo.
func TestElDestinoSeVerificaContraLaSesionReal(t *testing.T) {
	e := newEnv(t, opts{})
	ctx := context.Background()
	pc, f := e.c.connect(ctx, e.conn, e.key, e.conn.Limits)
	if f != nil {
		t.Fatal(f.Text())
	}
	defer pc.Close(ctx)
	tx, _ := pc.Begin(ctx)
	defer tx.Rollback(ctx)
	if _, f := e.c.guard(ctx, tx, e.conn); f != nil {
		t.Fatal(f.Text())
	}
	for name, mod := range map[string]func(connections.Connection) connections.Connection{
		"otra base":    func(c connections.Connection) connections.Connection { c.Database = "otra_base"; return c },
		"otro usuario": func(c connections.Connection) connections.Connection { c.Read.User = "otro_usuario"; return c },
	} {
		if _, f := e.c.guard(ctx, tx, mod(e.conn)); f == nil || f.Tag != ErrTargetMismatch {
			t.Errorf("%s: %v", name, f)
		}
	}
}

// ---------- dependencias: mitigaciones de los avisos de pgx v5.7.4 (ver docs F3) ----------

// SCRAM (x/text/secure/precis) con una contraseña UTF-8 no ASCII funciona; una no válida NUNCA llega al normalizador.
func TestContrasenaNoASCIIYUTF8Invalido(t *testing.T) {
	srv := pgtest.Get(t)
	const pw = "contraseña-ñandú-日本-1"
	srv.MustAdmin(t, "CREATE ROLE secex_u8 LOGIN PASSWORD '"+pw+"'; GRANT CONNECT ON DATABASE appdb TO secex_u8; GRANT USAGE ON SCHEMA public TO secex_u8; GRANT SELECT ON public.clientes TO secex_u8;")
	defer srv.Admin("DROP OWNED BY secex_u8; DROP ROLE secex_u8;")
	e := newEnv(t, opts{user: "secex_u8", pass: pw})
	if r := e.mustQ(t, "SELECT count(*) FROM public.clientes"); cell(r, 0, 0) != "4" {
		t.Fatal(cell(r, 0, 0))
	}
	// UTF-8 inválido: la credencial se rechaza ANTES de abrir ninguna conexión
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	conns := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			conns <- struct{}{}
			c.Close()
		}
	}()
	bad := newEnv(t, opts{port: l.Addr().(*net.TCPAddr).Port})
	_, f := bad.c.Read(context.Background(), connector.Target{ID: "conn-0001"}, func() (string, error) { return "clave-\xff\xfe-mala", nil }, connector.ReadRequest{Op: OpTest})
	expectFail(t, f, ErrCredential)
	if _, f = bad.c.Read(context.Background(), connector.Target{ID: "conn-0001"}, func() (string, error) { return "", nil }, connector.ReadRequest{Op: OpTest}); f == nil || f.Tag != ErrCredential {
		t.Fatalf("contraseña vacía: %v", f)
	}
	select {
	case <-conns:
		t.Fatal("se abrió una conexión con una credencial no válida")
	case <-time.After(400 * time.Millisecond):
	}
}

// x/text (norm/precis) corregido: contraseñas con caracteres de normalización Unicode (NFC/NFD, combinantes, anchura completa)
// funcionan con SCRAM; el servidor y el cliente deben coincidir tras SASLprep.
func TestContrasenasConNormalizacionUnicode(t *testing.T) {
	srv := pgtest.Get(t)
	// El servidor normaliza con SASLprep (NFKC) y pgx con PRECIS OpaqueString (NFC): coinciden para texto ya compuesto o
	// componible por NFC; las formas de COMPATIBILIDAD (anchura completa, ligaduras, U+200B) difieren y fallan CERRADO
	// (authentication_failed, sin colgarse ni entrar en bucle: GO-2026-5970). Recomendación operativa: contraseñas ASCII.
	for i, tc := range []struct {
		pw string
		ok bool
	}{
		{"ca\u0301fe-nfd-clave1", true},
		{"cafe\u0301\u0323-multiples-2", true},
		{"a\u200bb-ancho-cero-clave5", false}, // SASLprep elimina U+200B; PRECIS no
		{"ＡＢＣ-anchura-completa-3", false},
		{"ﬁnal-ligadura-clave4", false},
	} {
		role := fmt.Sprintf("secex_nf%d", i)
		srv.MustAdmin(t, "CREATE ROLE "+role+" LOGIN PASSWORD '"+tc.pw+"'; GRANT CONNECT ON DATABASE appdb TO "+role+"; GRANT USAGE ON SCHEMA public TO "+role+"; GRANT SELECT ON public.clientes TO "+role+";")
		defer srv.Admin("DROP OWNED BY " + role + "; DROP ROLE " + role + ";")
		e := newEnv(t, opts{user: role, pass: tc.pw})
		start := time.Now()
		r, f := e.query("SELECT count(*) FROM public.clientes")
		if time.Since(start) > 5*time.Second {
			t.Errorf("%q: tardó %v", tc.pw, time.Since(start))
		}
		switch {
		case tc.ok && (f != nil || cell(r, 0, 0) != "4"):
			t.Errorf("%q debía autenticar: %v", tc.pw, f)
		case !tc.ok && (f == nil || f.Tag != ErrAuthFailed):
			t.Errorf("%q: debía fallar cerrado con %s: %v", tc.pw, ErrAuthFailed, f)
		}
	}
}

// El conector NUNCA usa el protocolo simple (la ruta donde pgx sanea SQL en el cliente): modo extendido, sin respaldo.
func TestElConectorFijaElProtocoloExtendidoYTLSSinRespaldo(t *testing.T) {
	e := newEnv(t, opts{})
	pc, f := e.c.connect(context.Background(), e.conn, e.key, e.conn.Limits)
	if f != nil {
		t.Fatal(f.Text())
	}
	defer pc.Close(context.Background())
	cfg := pc.Config()
	if cfg.DefaultQueryExecMode != pgx.QueryExecModeExec {
		t.Fatalf("modo de ejecución: %v", cfg.DefaultQueryExecMode)
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != "127.0.0.1" || cfg.TLSConfig.MinVersion < tls.VersionTLS12 || len(cfg.Fallbacks) != 0 {
		t.Fatalf("TLS: %+v fallbacks=%d", cfg.TLSConfig, len(cfg.Fallbacks))
	}
	if cfg.Password != "" && cfg.RuntimeParams["default_transaction_read_only"] != "on" {
		t.Fatal("la sesión debe ser de solo lectura por defecto")
	}
}

// ---------- al final: ninguna escritura inesperada ----------

func TestZZNingunaEscrituraInesperadaEnPostgreSQL(t *testing.T) {
	srv := pgtest.Get(t)
	fp := srv.Fingerprint(t)
	if fp != srv.BaseFingerprint() {
		t.Fatalf("la base de datos cambió durante las pruebas:\n antes:   %s\n después: %s", srv.BaseFingerprint(), fp)
	}
}
