package postgres

import (
	"strings"
	"testing"
)

// Una migración real del tipo que motivó la función: UPDATE de limpieza, COMMENT ON y un bloque DO con ALTER TABLE.
const migReal = `-- 23a/23b: limpieza y restricción de la bitácora
UPDATE public.periodos SET correlativo_periodo_cache = NULL WHERE correlativo_periodo_cache IS NOT NULL;
COMMENT ON COLUMN public.periodos.correlativo_periodo_cache IS 'sin uso desde la HU-083; se eliminará';
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'bitacora_accion_check') THEN
    ALTER TABLE public.bitacora DROP CONSTRAINT bitacora_accion_check;
  END IF;
  ALTER TABLE public.bitacora ADD CONSTRAINT bitacora_accion_check
    CHECK (accion IN ('CREAR', 'ANULAR', 'ANULAR_CONTABILIZADO'));
  COMMIT; -- dentro del cuerpo: no es una sentencia de nivel superior
END
$$;
CREATE OR REPLACE FUNCTION public.f() RETURNS int LANGUAGE sql AS $fn$ SELECT 1; $fn$;
SELECT E'it\'s; begin' AS x;
GRANT SELECT ON public.bitacora TO app_lectura;
SET LOCAL search_path = public;
`

func TestMigracionValidaSeClasifica(t *testing.T) {
	st, warns, err := CheckMigration(migReal)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"update", "comment on", "do", "create function", "select", "grant", "set search_path"}
	if strings.Join(st, "|") != strings.Join(want, "|") {
		t.Fatalf("clases: %q", st)
	}
	if len(warns) != 0 {
		t.Fatalf("avisos inesperados: %v", warns)
	}
}

func TestMigracionAvisosParaElRevisor(t *testing.T) {
	_, warns, err := CheckMigration("DROP TABLE public.vieja; TRUNCATE public.t; DELETE FROM public.t; ALTER TABLE public.t DROP COLUMN c; DROP INDEX public.i;")
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(warns, "\n")
	for _, w := range []string{"sentencia 1: drop table", "TRUNCATE", "DELETE sin WHERE", "DROP COLUMN"} {
		if !strings.Contains(j, w) {
			t.Errorf("falta aviso %q en:\n%s", w, j)
		}
	}
	if strings.Contains(j, "sentencia 5") {
		t.Error("DROP INDEX no pierde datos: sin aviso")
	}
}

func TestMigracionRechazos(t *testing.T) {
	cases := map[string]string{
		"begin":              "BEGIN; ALTER TABLE t ADD c int;",
		"commit":             "ALTER TABLE t ADD c int; COMMIT;",
		"rollback":           "ROLLBACK",
		"start transaction":  "START TRANSACTION",
		"savepoint":          "SAVEPOINT a",
		"end":                "ALTER TABLE t ADD c int; END;",
		"vacuum":             "VACUUM public.t",
		"create index conc":  "CREATE INDEX CONCURRENTLY i ON t (c)",
		"create uidx conc":   "CREATE UNIQUE INDEX CONCURRENTLY i ON t (c)",
		"drop index conc":    "DROP INDEX CONCURRENTLY i",
		"reindex conc":       "REINDEX TABLE CONCURRENTLY t",
		"create role":        "CREATE ROLE x LOGIN",
		"create user":        "CREATE USER x",
		"alter role":         "ALTER ROLE x SUPERUSER",
		"drop role":          "DROP ROLE IF EXISTS x",
		"create database":    "CREATE DATABASE x",
		"alter system":       "ALTER SYSTEM SET work_mem = '1GB'",
		"tablespace":         "CREATE TABLESPACE x LOCATION '/tmp'",
		"grant rol":          "GRANT pg_write_server_files TO app",
		"revoke rol":         "REVOKE app_owner FROM app",
		"set role":           "SET ROLE postgres",
		"set session auth":   "SET SESSION AUTHORIZATION postgres",
		"set timeout":        "SET statement_timeout = 0",
		"reset all":          "RESET ALL",
		"copy":               "COPY t FROM PROGRAM 'id'",
		"load":               "LOAD 'x'",
		"psql meta":          "\\i otro.sql",
		"psql meta 2":        "SELECT 1;\n\\c otra",
		"reassign":           "REASSIGN OWNED BY a TO b",
		"drop owned":         "DROP OWNED BY a",
		"fdw":                "CREATE FOREIGN DATA WRAPPER x",
		"server":             "CREATE SERVER s FOREIGN DATA WRAPPER x",
		"subscription":       "CREATE SUBSCRIPTION s CONNECTION 'x' PUBLICATION p",
		"event trigger":      "CREATE EVENT TRIGGER e ON ddl_command_start EXECUTE FUNCTION f()",
		"dólar sin cerrar":   "DO $$ BEGIN END",
		"cadena sin cerrar":  "SELECT 'x",
		"comentario abierto": "SELECT 1 /* x",
		"vacía":              "  -- solo un comentario\n",
		"control":            "SELECT 1;\x1b[2J",
		"retorno suelto":     "SELECT 1;\rDROP TABLE t;",
		"bidi":               "SELECT 1; -- ‮ oculto",
		"empieza con $$":     "$$x$$",
		"$ en identificador": "SELECT a$b$ FROM t; CREATE ROLE x; SELECT $b$",
	}
	for name, sql := range cases {
		if _, _, err := CheckMigration(sql); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	if _, _, err := CheckMigration(strings.Repeat("x", MaxMigrationBytes+1)); err == nil {
		t.Error("tamaño máximo")
	}
	if _, _, err := CheckMigration(strings.Repeat("SELECT 1;", MaxMigrationStatements+1)); err == nil {
		t.Error("máximo de sentencias")
	}
	if _, _, err := CheckMigration("SELECT 1;\r\nSELECT 2;\r\n"); err != nil {
		t.Errorf("CRLF debe admitirse: %v", err)
	}
}

func TestSolicitudYPayloadDeMigracion(t *testing.T) {
	if _, _, _, err := ParseMigrationRequest([]byte(`{"name":"23b_bitacora","sql":"ALTER TABLE t ADD c int"}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"name":"Mayus","sql":"SELECT 1"}`, `{"name":"","sql":"SELECT 1"}`, `{"name":"a","sql":"SELECT 1","extra":1}`, `[]`} {
		if _, _, _, err := ParseMigrationRequest([]byte(raw)); err == nil {
			t.Errorf("%s: debía rechazarse", raw)
		}
	}
	p := MigrationPayload{V: 1, Kind: KindMigration, Name: "m", SQL: "SELECT 1", SQLSHA256: "x"}
	if _, err := ParseMigrationPayload(p.Canonical()); err == nil {
		t.Fatal("un hash del SQL que no coincide debe rechazarse")
	}
}

// PostgreSQL crea los objetos sin esquema en el primer esquema nombrado de search_path: en una migración tiene que
// ser un esquema habilitado, nunca pg_catalog (todo CREATE sin esquema fallaba con 42501).
func TestMigrationSearchPathCreatesInEnabledSchema(t *testing.T) {
	if got := migrationSearchPath([]string{"public"}); got != `"public", pg_catalog` {
		t.Errorf("got %s", got)
	}
	if got := migrationSearchPath([]string{"app", "public"}); got != `"app", "public", pg_catalog` {
		t.Errorf("got %s", got)
	}
	if got := searchPath([]string{"public"}); got != `pg_catalog, "public"` {
		t.Errorf("reads keep pg_catalog first: got %s", got)
	}
}
