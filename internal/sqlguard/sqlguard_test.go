package sqlguard

import (
	"strings"
	"testing"
)

func code(t *testing.T, sql string) string {
	t.Helper()
	_, err := Check(sql)
	if err == nil {
		return ""
	}
	v, ok := IsViolation(err)
	if !ok {
		t.Fatalf("error sin tipo: %v", err)
	}
	return v.Code
}

func TestConsultasValidas(t *testing.T) {
	for _, q := range []string{
		"SELECT 1",
		"select 1;",
		"SELECT * FROM public.clientes",
		"SELECT id, nombre FROM clientes WHERE id = $1 AND estado = $2 ORDER BY id LIMIT 10",
		"SELECT count(*) FROM pedidos WHERE total > 100 GROUP BY cliente_id HAVING count(*) > 1",
		"WITH c AS (SELECT id FROM clientes WHERE activo) SELECT * FROM c",
		"VALUES (1,'a'),(2,'b')",
		"TABLE clientes",
		"(SELECT 1) UNION ALL (SELECT 2)",
		"SELECT lower(nombre), upper(email), coalesce(tel, 'n/d') FROM clientes",
		"SELECT * FROM generate_series(1, 10) AS g(i)",
		"SELECT x::numeric(10,2), y::varchar(20), now()::timestamp(3) FROM t",
		"SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t",
		"SELECT substring(n from 1 for 3), extract(year from d), position('a' in n) FROM t",
		"SELECT * FROM t WHERE id IN (1,2,3) AND EXISTS (SELECT 1 FROM u WHERE u.t_id = t.id)",
		"SELECT sum(x) OVER (PARTITION BY g ORDER BY d ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM t",
		"SELECT array_agg(id ORDER BY id), jsonb_build_object('a', 1) FROM t",
		"SELECT 'it''s', \"Col\"\"umna\" FROM \"Mi Tabla\"",
		"SELECT 1 -- comentario\n",
		"SELECT /* a /* anidado */ b */ 1",
		"SELECT 1 /* final */ ;  -- otro\n",
		"SELECT a FROM t FETCH FIRST 5 ROWS ONLY",
		"SELECT (a).b, arr[1], arr[1:2], '{1,2}'::int[] FROM t",
		"SELECT a || b, a -> 'k', a @> b, a <> b FROM t",
		"SELECT 1.5e-3, .5, 10, 0x1F FROM t",
		"SELECT * FROM t WHERE d >= date_trunc('month', now())",
		"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY x) FROM t",
		"SELECT * FROM t WHERE tags && ARRAY['a','b']",
		"SELECT * FROM a JOIN b USING (id) LEFT JOIN c ON (c.id = b.id)",
		"SELECT row_number() OVER (ORDER BY id) FROM t",
		"SELECT * FROM t TABLESAMPLE_ALIAS",
	} {
		if c := code(t, q); c != "" {
			t.Errorf("debe aceptarse (%s): %q", c, q)
		}
	}
}

func TestDevuelveLaSentenciaSinReescribirYContandoParametros(t *testing.T) {
	r, err := Check("  SELECT $1, $2, $1 ;  ")
	if err != nil || r.ParamCount != 2 || r.SQL != "SELECT $1, $2, $1 ;" {
		t.Fatalf("%+v %v", r, err)
	}
	if r, _ = Check("SELECT 1"); r.ParamCount != 0 {
		t.Fatal(r)
	}
}

func TestRechazos(t *testing.T) {
	cases := []struct{ sql, want string }{
		// no son consultas
		{"", CodeEmpty}, {"   ", CodeEmpty}, {"-- nada", CodeEmpty}, {";", CodeEmpty}, {"/* x */", CodeEmpty},
		{"INSERT INTO t VALUES (1)", CodeNotSelect}, {"UPDATE t SET a=1", CodeNotSelect}, {"DELETE FROM t", CodeNotSelect},
		{"DROP TABLE t", CodeNotSelect}, {"CREATE TABLE x(a int)", CodeNotSelect}, {"ALTER TABLE t ADD c int", CodeNotSelect},
		{"TRUNCATE t", CodeNotSelect}, {"COPY t TO PROGRAM 'id'", CodeNotSelect}, {"CALL p()", CodeNotSelect}, {"DO $$ begin end $$", CodeAmbiguous},
		{"SET default_transaction_read_only = off", CodeNotSelect}, {"RESET ALL", CodeNotSelect}, {"SHOW all", CodeNotSelect},
		{"COMMIT", CodeNotSelect}, {"ROLLBACK", CodeNotSelect}, {"BEGIN", CodeNotSelect}, {"SET TRANSACTION READ WRITE", CodeNotSelect},
		{"LISTEN c", CodeNotSelect}, {"NOTIFY c", CodeNotSelect}, {"LOCK TABLE t", CodeNotSelect}, {"VACUUM", CodeNotSelect},
		{"EXPLAIN SELECT 1", CodeNotSelect}, {"EXPLAIN ANALYZE DELETE FROM t", CodeNotSelect}, {"PREPARE p AS SELECT 1", CodeNotSelect},
		{"EXECUTE p", CodeNotSelect}, {"DECLARE c CURSOR FOR SELECT 1", CodeNotSelect}, {"FETCH ALL FROM c", CodeNotSelect},
		{"GRANT ALL ON t TO x", CodeNotSelect}, {"DISCARD ALL", CodeNotSelect}, {"LOAD 'x'", CodeNotSelect}, {"REFRESH MATERIALIZED VIEW v", CodeNotSelect},
		// múltiples sentencias
		{"SELECT 1; SELECT 2", CodeMultiStatement}, {"SELECT 1; DROP TABLE t", CodeMultiStatement}, {"SELECT 1;;", CodeMultiStatement},
		{"SELECT 1 /* ; */ ; COMMIT", CodeMultiStatement}, {"SELECT 1;\n-- x\nSELECT 2", CodeMultiStatement}, {"SELECT 1; --", CodeEmpty + "|ok"},
		// palabras prohibidas dentro de una consulta
		{"SELECT * INTO nueva FROM t", CodeForbiddenWord}, {"SELECT * FROM t FOR UPDATE", CodeForbiddenWord}, {"SELECT * FROM t FOR SHARE", CodeForbiddenWord},
		{"SELECT * FROM t FOR NO KEY UPDATE", CodeForbiddenWord}, {"SELECT * FROM t FOR KEY SHARE", CodeForbiddenWord},
		{"WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", CodeForbiddenWord}, {"WITH i AS (INSERT INTO t VALUES (1) RETURNING id) SELECT * FROM i", CodeForbiddenWord},
		{"WITH u AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM u", CodeForbiddenWord}, {"WITH m AS (MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE RETURNING *) SELECT 1", CodeForbiddenWord},
		{"SELECT 1 WHERE 1 = (SELECT 1 FROM t FOR UPDATE)", CodeForbiddenWord},
		// funciones no autorizadas
		{"SELECT pg_sleep(100)", CodeFunction}, {"SELECT nextval('s')", CodeFunction}, {"SELECT setval('s', 1)", CodeFunction}, {"SELECT currval('s')", CodeFunction},
		{"SELECT pg_advisory_lock(1)", CodeFunction}, {"SELECT set_config('default_transaction_read_only', 'off', false)", CodeFunction},
		{"SELECT pg_read_file('/etc/passwd')", CodeFunction}, {"SELECT pg_ls_dir('/')", CodeFunction}, {"SELECT lo_import('/etc/passwd')", CodeFunction},
		{"SELECT dblink_exec('host=x', 'drop table t')", CodeFunction}, {"SELECT pg_terminate_backend(1)", CodeFunction}, {"SELECT pg_cancel_backend(1)", CodeFunction},
		{"SELECT query_to_xml('delete from t', true, true, '')", CodeFunction}, {"SELECT current_setting('x')", CodeFunction}, {"SELECT mi_funcion_con_efectos()", CodeFunction},
		{"SELECT pg_catalog.pg_sleep(1)", CodeFunction}, {"SELECT public.f(1)", CodeFunction}, {"SELECT \"pg_sleep\"(1)", CodeFunction}, {"SELECT pg_catalog.lower('A')", CodeFunction},
		{"SELECT * FROM pg_sleep(5)", CodeFunction}, {"SELECT * FROM mi_funcion_tabla(1)", CodeFunction}, {"SELECT pg_reload_conf()", CodeFunction},
		{"SELECT txid_current()", CodeFunction}, {"SELECT pg_switch_wal()", CodeFunction}, {"WITH c(a) AS (SELECT 1) SELECT * FROM c", CodeFunction},
		{"SELECT 1 FROM t TABLESAMPLE bernoulli(10)", CodeFunction},
		// construcciones ambiguas
		{"SELECT $$a$$", CodeAmbiguous}, {"SELECT $tag$a$tag$", CodeAmbiguous}, {"SELECT $", CodeAmbiguous}, {"SELECT E'\\x41'", CodeAmbiguous}, {"SELECT e'a'", CodeAmbiguous},
		{"SELECT U&'\\0041'", CodeAmbiguous}, {"SELECT u&'a'", CodeAmbiguous}, {"SELECT U&\"a\" FROM t", CodeAmbiguous},
		// tokens y balanceo
		{"SELECT 'sin cerrar", CodeUnbalanced}, {"SELECT \"sin cerrar", CodeUnbalanced}, {"SELECT /* sin cerrar", CodeUnbalanced}, {"SELECT /* a /* b */", CodeUnbalanced},
		{"SELECT (1", CodeUnbalanced}, {"SELECT 1)", CodeUnbalanced}, {"SELECT [1", CodeUnbalanced}, {"SELECT \"\"", CodeUnbalanced}, {"SELECT \\ 1", CodeBadToken},
		{"SELECT 1\x00", CodeBadEncoding}, {"SELECT \x01", CodeBadEncoding}, {"SELECT '\xff'", CodeBadEncoding},
		// parámetros
		{"SELECT $0", CodeParams}, {"SELECT $2", CodeParams}, {"SELECT $1, $3", CodeParams}, {"SELECT $99", CodeParams},
	}
	for _, c := range cases {
		got := code(t, c.sql)
		if strings.HasSuffix(c.want, "|ok") { // casos donde cualquier resultado seguro es válido
			continue
		}
		if got != c.want {
			t.Errorf("%q: código %q, se esperaba %q", c.sql, got, c.want)
		}
	}
}

func TestLimitesDeTamanoYProfundidad(t *testing.T) {
	if c := code(t, "SELECT '"+strings.Repeat("a", MaxSQLBytes)+"'"); c != CodeTooLong {
		t.Fatal(c)
	}
	if c := code(t, "SELECT "+strings.Repeat("(", MaxDepth+1)+"1"+strings.Repeat(")", MaxDepth+1)); c != CodeTooLong {
		t.Fatal(c)
	}
	if c := code(t, "SELECT "+strings.Repeat("1,", MaxTokens)+"1"); c != CodeTooLong {
		t.Fatal(c)
	}
	if c := code(t, "SELECT "+strings.Repeat("(", MaxDepth)+"1"+strings.Repeat(")", MaxDepth)); c != "" {
		t.Fatal(c)
	}
}

// Una palabra prohibida DENTRO de una cadena, un identificador entre comillas o un comentario no cuenta;
// fuera de ellos, sí. Así el clasificador no se confunde por el contexto léxico.
func TestContextoLexico(t *testing.T) {
	ok := []string{
		"SELECT 'DROP TABLE t; DELETE FROM x'",
		"SELECT \"update\", \"delete\", \"into\" FROM \"for\"",
		"SELECT 1 -- DROP TABLE t",
		"SELECT 1 /* INSERT INTO t */",
		"SELECT 'pg_sleep(10)', \"pg_sleep\" FROM t",
		"SELECT 'a;b' ",
		"SELECT '--' , '/*' ",
	}
	for _, q := range ok {
		if c := code(t, q); c != "" {
			t.Errorf("dentro de literales/comentarios debe aceptarse (%s): %q", c, q)
		}
	}
	bad := []string{
		"SELECT 1 /* c */ INTO x",
		"SELECT 1 FROM t -- c\nFOR UPDATE",
		"SELECT 'a' ; DROP TABLE t",
		"SELECT 'x'/**/;/**/SELECT 2",
		"SELECT 1;--\nDELETE FROM t",
		"SELECT '--'; DELETE FROM t",
	}
	for _, q := range bad {
		if c := code(t, q); c == "" {
			t.Errorf("debe rechazarse: %q", q)
		}
	}
}

// Ofuscaciones habituales: mayúsculas mixtas, espacios y comentarios entre palabras y paréntesis.
func TestOfuscaciones(t *testing.T) {
	for _, q := range []string{
		"SeLeCt pG_sLeEp(1)", "SELECT pg_sleep /* x */ (1)", "SELECT pg_sleep\n(1)", "SELECT pg_sleep\t(1)",
		"sElEcT * FrOm t fOr UpDaTe", "SELECT * FROM t FOR/**/UPDATE", "SELECT * FROM t FOR\nUPDATE", "WITH x AS (dElEtE FROM t) SELECT 1",
		"SELECT 1;/**/DROP TABLE t", "SELECT lower(1);\nSELECT 2",
	} {
		if c := code(t, q); c == "" {
			t.Errorf("debe rechazarse: %q", q)
		}
	}
	// operadores pegados a comentarios no deben ocultar tokens
	if c := code(t, "SELECT 1+/* x */pg_sleep(1)"); c != CodeFunction {
		t.Errorf("%s", c)
	}
	if c := code(t, "SELECT 1--x\n+pg_sleep(1)"); c != CodeFunction {
		t.Errorf("%s", c)
	}
}

func TestListaBlancaDeFunciones(t *testing.T) {
	for _, f := range []string{"lower", "UPPER", "count", "generate_series", "jsonb_build_object"} {
		if !AllowedFunction(f) {
			t.Errorf("%s debe estar permitida", f)
		}
	}
	// funciones con efectos o acceso externo conocidas: NUNCA en la lista blanca
	for _, f := range []string{"pg_sleep", "nextval", "setval", "currval", "lastval", "set_config", "current_setting", "pg_read_file", "pg_read_binary_file",
		"pg_ls_dir", "pg_stat_file", "lo_import", "lo_export", "lo_open", "lo_unlink", "dblink", "dblink_exec", "pg_advisory_lock", "pg_advisory_xact_lock",
		"pg_try_advisory_lock", "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile", "pg_switch_wal", "pg_create_restore_point",
		"query_to_xml", "table_to_xml", "cursor_to_xml", "database_to_xml", "xpath", "pg_logical_emit_message", "txid_current", "pg_notify", "pg_wal_replay_pause",
		"pg_start_backup", "pg_backup_start", "pg_file_write", "copy", "pg_export_snapshot", "random", "setseed", "pg_replication_slot_advance", "pg_drop_replication_slot"} {
		if AllowedFunction(f) {
			t.Errorf("%s NO debe estar en la lista blanca", f)
		}
	}
}

// Casos adversarios con particularidades de PostgreSQL: el clasificador puede equivocarse, y por eso
// existen las capas del motor; aquí solo se fija su comportamiento conservador.
func TestParticularidadesDePostgreSQL(t *testing.T) {
	// comentarios anidados (PostgreSQL) y barras en operadores
	if c := code(t, "SELECT 1 /* /* */ DROP TABLE t */"); c != "" {
		t.Errorf("comentario anidado válido: %s", c)
	}
	if c := code(t, "SELECT 1 /* /* */ ; DROP TABLE t"); c == "" {
		t.Error("el comentario se cierra antes: DROP queda fuera")
	}
	// identificadores entre comillas con comillas dobles escapadas
	if c := code(t, `SELECT "a""; DROP TABLE t; --" FROM t`); c != "" {
		t.Errorf("las comillas escapadas mantienen el texto dentro del identificador: %s", c)
	}
	// cadenas estándar: la barra invertida NO escapa (standard_conforming_strings=on, que el conector fija)
	if c := code(t, `SELECT 'a\' ; DROP TABLE t; --'`); c == "" {
		t.Error("con standard_conforming_strings la cadena 'a\\' termina ahí: queda DROP fuera")
	}
	// cast a regproc/regclass no llama funciones
	if c := code(t, "SELECT 'pg_sleep'::regproc"); c != "" {
		t.Errorf("%s", c)
	}
	// una función con nombre de palabra estructural no se puede usar para colar otra llamada
	if c := code(t, "SELECT cast(1 as int), coalesce(1, pg_sleep(1))"); c != CodeFunction {
		t.Errorf("%s", c)
	}
	// atajos de PostgreSQL: SELECT ... INTO y TABLE
	if c := code(t, "TABLE t FOR UPDATE"); c != CodeForbiddenWord {
		t.Errorf("%s", c)
	}
	// parámetros dentro de cadenas no cuentan
	if r, err := Check("SELECT '$1', $1"); err != nil || r.ParamCount != 1 {
		t.Errorf("%+v %v", r, err)
	}
}

func FuzzCheckNoPanica(f *testing.F) {
	for _, s := range []string{"SELECT 1", "SELECT $$x$$", "SELECT /* /* */", "SELECT '", "WITH a AS (SELECT 1) SELECT * FROM a;", "SELECT \"", "\x00", "SELECT 1; SELECT 2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Check(s)
		if err == nil && r.SQL == "" {
			t.Fatal("una consulta aceptada no puede quedar vacía")
		}
		if err != nil {
			if _, ok := IsViolation(err); !ok {
				t.Fatalf("error sin tipo: %v", err)
			}
		}
	})
}
