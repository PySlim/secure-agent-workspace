package oraguard

import (
	"strings"
	"testing"
)

func TestAccepts(t *testing.T) {
	ok := []struct {
		sql    string
		binds  int
		tables string // "OWNER.NAME,..." (vacío = ninguna)
	}{
		{"SELECT 1 FROM dual", 0, ""},
		{"select id, nombre from items where id = :1", 1, ".ITEMS"},
		{"SELECT i.id FROM secex_owner.items i WHERE i.nombre = :1 AND i.cantidad > :2;", 2, "SECEX_OWNER.ITEMS"},
		{"SELECT a.id, b.id FROM items a JOIN big b ON a.id = b.id, secreta s WHERE s.id = a.id", 0, ".ITEMS,.BIG,.SECRETA"},
		{"SELECT UPPER(nombre), NVL(precio,0), TO_CHAR(fecha,'YYYY-MM-DD') FROM items ORDER BY 1 FETCH FIRST 5 ROWS ONLY", 0, ".ITEMS"},
		{"WITH x AS (SELECT id FROM items) SELECT * FROM x", 0, ".ITEMS"},
		{"WITH x AS (SELECT id FROM items), y (c) AS (SELECT id FROM x) SELECT c FROM y", 0, ".ITEMS"},
		{"SELECT EXTRACT(YEAR FROM fecha) FROM items", 0, ".ITEMS"},
		{"SELECT CAST(cantidad AS NUMBER(10,2)) FROM items", 0, ".ITEMS"},
		{"SELECT COUNT(*) OVER (PARTITION BY activo ORDER BY id) FROM items", 0, ".ITEMS"},
		{"SELECT id FROM items WHERE id IN (SELECT id FROM big WHERE id < 3)", 0, ".ITEMS,.BIG"},
		{"SELECT (SELECT MAX(id) FROM big) m FROM dual", 0, ".BIG"},
		{"SELECT \"Nombre\" FROM \"Items\"", 0, ".Items"},
		{"SELECT x.id FROM (SELECT id FROM items) x", 0, ".ITEMS"},
		{"SELECT 'a;b' || ' -- no' FROM dual", 0, ""},
		{"SELECT id FROM items -- comentario\n WHERE id = 1", 0, ".ITEMS"},
		{"SELECT /* c */ id FROM items", 0, ".ITEMS"},
		{"SELECT id FROM items UNION ALL SELECT id FROM big", 0, ".ITEMS,.BIG"},
		{"SELECT DATE '2026-01-02', TIMESTAMP '2026-01-02 03:04:05', INTERVAL '1' DAY FROM dual", 0, ""},
		{"SELECT LEVEL FROM dual CONNECT BY LEVEL <= 3", 0, ""},
	}
	for _, c := range ok {
		q, err := Check(c.sql)
		if err != nil {
			t.Errorf("debía aceptarse %q: %v", c.sql, err)
			continue
		}
		var got []string
		for _, r := range q.Tables {
			got = append(got, r.Owner+"."+r.Name)
		}
		if strings.Join(got, ",") != c.tables || q.Binds != c.binds {
			t.Errorf("%q: tablas=%v binds=%d (esperado %q, %d)", c.sql, got, q.Binds, c.tables, c.binds)
		}
		if strings.HasSuffix(q.SQL, ";") {
			t.Errorf("%q: el punto y coma final no se retiró", c.sql)
		}
	}
}

func TestDenies(t *testing.T) {
	bad := map[string]string{
		"INSERT INTO t VALUES (1)": "not_select",
		"UPDATE t SET a=1":         "not_select",
		"DELETE FROM t":            "not_select",
		"MERGE INTO t USING s ON (1=1) WHEN MATCHED THEN UPDATE SET a=1": "not_select",
		"CREATE TABLE t (a NUMBER)":                                      "not_select",
		"DROP TABLE t":                                                   "not_select",
		"TRUNCATE TABLE t":                                               "not_select",
		"ALTER SESSION SET CURRENT_SCHEMA=SYS":                           "not_select",
		"CALL p()":                                                       "not_select",
		"BEGIN NULL; END;":                                               "multiple_statements",
		"DECLARE x NUMBER; BEGIN NULL; END;":                             "multiple_statements",
		"EXPLAIN PLAN FOR SELECT 1 FROM dual":                            "not_select",
		"SELECT 1 FROM dual; SELECT 2 FROM dual":                         "multiple_statements",
		"SELECT 1 FROM dual;;":                                           "multiple_statements",
		"SELECT secex_owner.auto_fn('x') FROM dual":                      "function_not_allowed",
		"SELECT auto_fn('x') FROM dual":                                  "function_not_allowed",
		"SELECT DBMS_RANDOM.VALUE FROM dual":                             "package_not_allowed",
		"SELECT UTL_HTTP.REQUEST('http://x') FROM dual":                  "package_not_allowed",
		"SELECT UTL_INADDR.GET_HOST_ADDRESS('x') FROM dual":              "package_not_allowed",
		"SELECT SYS.DBMS_LOCK.SLEEP(1) FROM dual":                        "package_not_allowed",
		"SELECT sys_context('USERENV','DB_NAME') FROM dual":              "package_not_allowed",
		"SELECT x FROM t@lnk":                                            "dblink_not_allowed",
		"SELECT x FROM t WHERE y = :a":                                   "named_bind_not_allowed",
		"SELECT x FROM t WHERE y = :2":                                   "bad_bind",
		"SELECT x FROM t WHERE y = &v":                                   "substitution_not_allowed",
		"SELECT x FROM t FOR UPDATE":                                     "for_update_not_allowed",
		"SELECT x INTO v FROM t":                                         "keyword_not_allowed",
		"SELECT /*+ FULL(t) */ x FROM t":                                 "hint_not_allowed",
		"SELECT --+ FULL(t)\n x FROM t":                                  "hint_not_allowed",
		"SELECT q'[a]' FROM dual":                                        "alt_quote_not_allowed",
		"SELECT 'abc FROM dual":                                          "unterminated_string",
		"SELECT /* abc FROM dual":                                        "unterminated_comment",
		"WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual": "multiple_statements",
		"SELECT * FROM TABLE(f())":                                 "keyword_not_allowed",
		"SELECT * FROM t PARTITION (p1)":                           "from_not_allowed",
		"SELECT * FROM t AS OF TIMESTAMP SYSDATE":                  "from_not_allowed",
		"SELECT * FROM t SAMPLE (10)":                              "from_not_allowed",
		"SELECT * FROM a.b.c":                                      "from_not_allowed",
		"SELECT * FROM f(1)":                                       "from_not_allowed",
		"SELECT * FROM (a JOIN b ON 1=1)":                          "from_not_allowed",
		"SELECT * FROM dual FETCH FIRST 1 ROWS ONLY; DROP TABLE t": "multiple_statements",
		"SELECT * FROM v$session":                                  "package_not_allowed",
		"SELECT * FROM dba_users":                                  "package_not_allowed",
		"SELECT x FROM t UNION DROP":                               "bad_syntax",
		"SELECT \"f\"(1) FROM dual":                                "function_not_allowed",
		"SELECT CURRVAL FROM dual":                                 "keyword_not_allowed",
		"SELECT s.NEXTVAL FROM dual":                               "keyword_not_allowed",
		"SELECT XMLTYPE('<a/>') FROM dual":                         "package_not_allowed",
		"SELECT x FROM t WHERE (y = 1":                             "bad_syntax",
		"":                                                         "empty",
		"   ":                                                      "empty",
		"SELECT\x00 1 FROM dual":                                   "bad_character",
		"SELECT {fn now()} FROM dual":                              "bad_character",
		"SELECT ? FROM dual":                                       "bad_character",
		"SELECT * FROM t1, 5":                                      "from_not_allowed",
		"SELECT secex_owner.upper('x') FROM dual":                  "function_not_allowed",
		"SELECT t.count(1) FROM t":                                 "function_not_allowed",
		"SELECT \"S\".nvl(1,2) FROM dual":                          "function_not_allowed",
	}
	for sql, code := range bad {
		_, err := Check(sql)
		v, ok := IsViolation(err)
		if !ok {
			t.Errorf("debía rechazarse %q con %s (err=%v)", sql, code, err)
			continue
		}
		if v.Code != code {
			t.Errorf("%q: código %s, esperado %s", sql, v.Code, code)
		}
	}
}

func TestIdentsParaColision(t *testing.T) {
	q, err := Check("SELECT a.pura_fn, secex_owner.auto_fn, x FROM items a")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(q.Idents, ",")
	for _, w := range []string{"PURA_FN", "SECEX_OWNER", "AUTO_FN", "A", "X"} {
		if !strings.Contains(got, w) {
			t.Errorf("falta el identificador %s en %s", w, got)
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{"SELECT 1 FROM dual", "WITH a AS (SELECT 1 FROM dual) SELECT * FROM a", "SELECT ';' FROM dual"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := Check(s)
		if err == nil && !(strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q.SQL)), "SELECT") || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q.SQL)), "WITH") || strings.HasPrefix(strings.TrimSpace(q.SQL), "--") || strings.HasPrefix(strings.TrimSpace(q.SQL), "/*")) {
			t.Fatalf("aceptado sin SELECT/WITH: %q", q.SQL)
		}
	})
}
