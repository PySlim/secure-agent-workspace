package postgres

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustSpec(t *testing.T, raw string, max int) Spec {
	t.Helper()
	s, err := ParseSpec([]byte(raw), max)
	if err != nil {
		t.Fatalf("válida rechazada: %v\n%s", err, raw)
	}
	return s
}

func specErr(raw string) string {
	_, err := ParseSpec([]byte(raw), 100)
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestParseSpecValidas(t *testing.T) {
	for name, raw := range map[string]string{
		"insert":          `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":1,"nombre":"x"},{"id":2,"nombre":null}]}`,
		"insert esperado": `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":1}],"expected_rows":1}`,
		"update":          `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"y","notas":null},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		"update inc":      `{"op":"update","schema":"public","table":"w_items","increment":["version"],"where":[{"col":"id","op":"in","values":[1,2]}],"expected_rows":2}`,
		"update version":  `{"op":"update","schema":"public","table":"t","set":{"a":1.50,"b":true},"where":[{"col":"id","op":"eq","value":1},{"col":"version","op":"eq","value":3}],"expected_rows":1}`,
		"delete":          `{"op":"delete","schema":"app","table":"w_app","where":[{"col":"id","op":"is_null"},{"col":"v","op":"ne","value":"x"}],"expected_rows":1,"expires_in_seconds":120}`,
		"update 0 filas":  `{"op":"update","schema":"public","table":"t","set":{"a":null},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":0}`,
		"delete rango+eq": `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"ge","value":5},{"col":"k","op":"eq","value":"a"}],"expected_rows":3}`,
	} {
		mustSpec(t, raw, 100)
		_ = name
	}
	s := mustSpec(t, `{"op":"insert","schema":"public","table":"t","rows":[{"id":1},{"id":2},{"id":3}]}`, 100)
	if s.ExpectedRows != 3 {
		t.Fatalf("insert: expected_rows implícito = nº de filas, hubo %d", s.ExpectedRows)
	}
}

func TestParseSpecRechazos(t *testing.T) {
	big := strings.Repeat("x", MaxValueBytes+1)
	where1 := `"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1`
	cases := map[string]string{
		"vacío":                  ``,
		"no JSON":                `no json`,
		"campo desconocido":      `{"op":"delete","schema":"public","table":"t",` + where1 + `,"sql":"1=1"}`,
		"dos documentos":         `{"op":"delete","schema":"public","table":"t",` + where1 + `}{}`,
		"op desconocida":         `{"op":"truncate","schema":"public","table":"t"}`,
		"op merge":               `{"op":"merge","schema":"public","table":"t"}`,
		"op vacía":               `{"schema":"public","table":"t"}`,
		"esquema con comillas":   `{"op":"delete","schema":"pub\"lic","table":"t",` + where1 + `}`,
		"tabla con mayúsculas":   `{"op":"delete","schema":"public","table":"Clientes",` + where1 + `}`,
		"tabla con punto":        `{"op":"delete","schema":"public","table":"a.b",` + where1 + `}`,
		"tabla con punto y coma": `{"op":"delete","schema":"public","table":"t;drop table x",` + where1 + `}`,
		"tabla con espacio":      `{"op":"delete","schema":"public","table":"t x",` + where1 + `}`,
		"esquema del sistema":    `{"op":"delete","schema":"pg_catalog","table":"pg_class",` + where1 + `}`,
		"information_schema":     `{"op":"delete","schema":"information_schema","table":"tables",` + where1 + `}`,
		"delete sin where":       `{"op":"delete","schema":"public","table":"t","expected_rows":1}`,
		"update sin where":       `{"op":"update","schema":"public","table":"t","set":{"a":1},"expected_rows":1}`,
		"where vacío":            `{"op":"delete","schema":"public","table":"t","where":[],"expected_rows":1}`,
		"solo rangos":            `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"gt","value":0}],"expected_rows":1}`,
		"solo ne":                `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"ne","value":0}],"expected_rows":1}`,
		"fragmento SQL":          `{"op":"delete","schema":"public","table":"t","where":[{"col":"1=1 OR id","op":"eq","value":1}],"expected_rows":1}`,
		"col con comillas":       `{"op":"delete","schema":"public","table":"t","where":[{"col":"id\" OR \"1\"=\"1","op":"eq","value":1}],"expected_rows":1}`,
		"operador SQL":           `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"= 1 OR 1=1 --","value":1}],"expected_rows":1}`,
		"operador like":          `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"like","value":"%"}],"expected_rows":1}`,
		"eq con null":            `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"eq"}],"expected_rows":1}`,
		"eq con values":          `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"eq","value":1,"values":[1]}],"expected_rows":1}`,
		"in vacío":               `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"in","values":[]}],"expected_rows":1}`,
		"in con null":            `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"in","values":[1,null]}],"expected_rows":1}`,
		"is_null con valor":      `{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"is_null","value":1}],"expected_rows":1}`,
		"valor objeto":           `{"op":"update","schema":"public","table":"t","set":{"a":{"x":1}},` + where1 + `}`,
		"valor arreglo":          `{"op":"update","schema":"public","table":"t","set":{"a":[1,2]},` + where1 + `}`,
		"valor enorme":           `{"op":"update","schema":"public","table":"t","set":{"a":"` + big + `"},` + where1 + `}`,
		"NUL en texto":           `{"op":"update","schema":"public","table":"t","set":{"a":"x\u0000y"},` + where1 + `}`,
		"set vacío":              `{"op":"update","schema":"public","table":"t","set":{},` + where1 + `}`,
		"set e increment":        `{"op":"update","schema":"public","table":"t","set":{"a":1},"increment":["a"],` + where1 + `}`,
		"increment repetido":     `{"op":"update","schema":"public","table":"t","increment":["a","a"],` + where1 + `}`,
		"set con col inválida":   `{"op":"update","schema":"public","table":"t","set":{"A b":1},` + where1 + `}`,
		"delete con set":         `{"op":"delete","schema":"public","table":"t","set":{"a":1},` + where1 + `}`,
		"update con rows":        `{"op":"update","schema":"public","table":"t","set":{"a":1},"rows":[{"a":1}],` + where1 + `}`,
		"insert con where":       `{"op":"insert","schema":"public","table":"t","rows":[{"id":1}],` + where1 + `}`,
		"insert con set":         `{"op":"insert","schema":"public","table":"t","rows":[{"id":1}],"set":{"a":1}}`,
		"insert sin filas":       `{"op":"insert","schema":"public","table":"t"}`,
		"insert fila vacía":      `{"op":"insert","schema":"public","table":"t","rows":[{}]}`,
		"insert filas distintas": `{"op":"insert","schema":"public","table":"t","rows":[{"id":1},{"id":2,"x":1}]}`,
		"insert esperadas mal":   `{"op":"insert","schema":"public","table":"t","rows":[{"id":1}],"expected_rows":2}`,
		"insert demasiadas":      `{"op":"insert","schema":"public","table":"t","rows":` + manyRows(101) + `}`,
		"sin expected_rows":      `{"op":"update","schema":"public","table":"t","set":{"a":1},"where":[{"col":"id","op":"eq","value":1}]}`,
		"expected omitido":       `{"op":"update","schema":"public","table":"t","set":{"a":1},"where":[{"col":"id","op":"eq","value":1}]}`,
		"expected enorme":        `{"op":"update","schema":"public","table":"t","set":{"a":1},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":101}`,
		"expected negativo":      `{"op":"update","schema":"public","table":"t","set":{"a":1},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":-1}`,
		"demasiados predicados":  `{"op":"delete","schema":"public","table":"t","where":[` + strings.Repeat(`{"col":"id","op":"eq","value":1},`, 8) + `{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		"expiración enorme":      `{"op":"delete","schema":"public","table":"t",` + where1 + `,"expires_in_seconds":999999}`,
		"expiración negativa":    `{"op":"delete","schema":"public","table":"t",` + where1 + `,"expires_in_seconds":-1}`,
	}
	for name, raw := range cases {
		if specErr(raw) == "" {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	// el límite de la conexión puede ser MÁS estricto
	if _, err := ParseSpec([]byte(`{"op":"delete","schema":"public","table":"t",`+where1+`}`), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSpec([]byte(`{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"eq","value":1}],"expected_rows":2}`), 1); err == nil {
		t.Fatal("expected_rows sobre el límite de la conexión")
	}
	if _, err := ParseSpec([]byte(`{"op":"insert","schema":"public","table":"t","rows":[{"id":1},{"id":2}]}`), 1); err == nil {
		t.Fatal("insert sobre el límite de la conexión")
	}
	// un límite mayor al tope duro se recorta al tope
	if _, err := ParseSpec([]byte(`{"op":"insert","schema":"public","table":"t","rows":`+manyRows(101)+`}`), 100000); err == nil {
		t.Fatal("el tope duro es 100")
	}
}

func manyRows(n int) string {
	var r []string
	for i := 0; i < n; i++ {
		r = append(r, `{"id":1}`)
	}
	return "[" + strings.Join(r, ",") + "]"
}

// Los errores NUNCA repiten valores del agente.
func TestLosErroresDeSpecNoRepitenValores(t *testing.T) {
	const canary = "VALOR-SECRETO-CANARIO"
	for _, raw := range []string{
		`{"op":"update","schema":"public","table":"t","set":{"` + canary + `":1},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		`{"op":"delete","schema":"public","table":"` + canary + `","where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		`{"op":"delete","schema":"public","table":"t","where":[{"col":"id","op":"` + canary + `","value":1}],"expected_rows":1}`,
		`{"op":"update","schema":"public","table":"t","set":{"a":{"x":"` + canary + `"}},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1}`,
		`{"op":"update","schema":"public","table":"t","set":{"a":1},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1,"` + canary + `":1}`,
	} {
		if e := specErr(raw); e == "" || strings.Contains(e, "CANARIO") {
			t.Errorf("%q", e)
		}
	}
}

func TestBuildDMLParametrizadoSinInterpolacion(t *testing.T) {
	hostile := `x'; DROP TABLE t; -- "q"`
	s := mustSpec(t, `{"op":"update","schema":"public","table":"w_items","set":{"nombre":`+quote(hostile)+`,"notas":null,"cantidad":7},"increment":["version"],
 "where":[{"col":"id","op":"in","values":[1,2]},{"col":"activo","op":"eq","value":true},{"col":"x","op":"is_null"},{"col":"y","op":"ge","value":1.50}],"expected_rows":2}`, 100)
	sql, args, err := s.BuildDML()
	if err != nil {
		t.Fatal(err)
	}
	want := `UPDATE "public"."w_items" SET "cantidad" = $1, "nombre" = $2, "notas" = $3, "version" = "version" + 1 WHERE "id" IN ($4, $5) AND "activo" = $6 AND "x" IS NULL AND "y" >= $7`
	if sql != want {
		t.Fatalf("SQL:\n got  %s\n want %s", sql, want)
	}
	if strings.Contains(sql, "DROP") || strings.Contains(sql, "'") {
		t.Fatal("un valor llegó al SQL")
	}
	if len(args) != 7 || args[0] != "7" || args[1] != hostile || args[2] != nil || args[3] != "1" || args[5] != "true" || args[6] != "1.50" {
		t.Fatalf("%#v", args)
	}
	// insert
	s = mustSpec(t, `{"op":"insert","schema":"public","table":"w_items","rows":[{"id":1,"nombre":"a"},{"id":2,"nombre":null}]}`, 100)
	sql, args, _ = s.BuildDML()
	if sql != `INSERT INTO "public"."w_items" ("id", "nombre") VALUES ($1, $2), ($3, $4)` || len(args) != 4 || args[3] != nil || args[0] != "1" {
		t.Fatalf("%s %#v", sql, args)
	}
	// delete
	s = mustSpec(t, `{"op":"delete","schema":"app","table":"w_app","where":[{"col":"id","op":"eq","value":"a"},{"col":"v","op":"not_null"}],"expected_rows":1}`, 100)
	sql, args, _ = s.BuildDML()
	if sql != `DELETE FROM "app"."w_app" WHERE "id" = $1 AND "v" IS NOT NULL` || len(args) != 1 {
		t.Fatalf("%s", sql)
	}
	// determinista
	a, _, _ := s.BuildDML()
	b, _, _ := s.BuildDML()
	if a != b {
		t.Fatal("no determinista")
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestSnapshotSQLYLista(t *testing.T) {
	s := mustSpec(t, `{"op":"delete","schema":"public","table":"w_compuesta","where":[{"col":"a","op":"eq","value":1}],"expected_rows":2}`, 100)
	sql, args := s.SnapshotSQL([]string{"a", "b"}, false)
	if !strings.Contains(sql, `SELECT * FROM "public"."w_compuesta" WHERE "a" = $1 ORDER BY "a", "b")`) || strings.Contains(sql, "FOR UPDATE") || len(args) != 1 {
		t.Fatal(sql)
	}
	sql, _ = s.SnapshotSQL([]string{"a", "b"}, true)
	if !strings.Contains(sql, `ORDER BY "a", "b" FOR UPDATE)`) {
		t.Fatal(sql)
	}
	sql, _ = s.PKListSQL([]string{"a", "b"}, 2)
	if sql != `SELECT "a"::text, "b"::text FROM "public"."w_compuesta" WHERE "a" = $1 ORDER BY "a", "b" LIMIT 3` {
		t.Fatal(sql)
	}
}

func TestCheckAgainstMetadatos(t *testing.T) {
	meta := TableMeta{Relid: 1, Kind: "r", PK: []string{"id"}, Cols: []ColMeta{
		{Num: 1, Name: "id", Type: "integer", Integer: true}, {Num: 2, Name: "nombre", Type: "text"}, {Num: 3, Name: "version", Type: "integer", Integer: true},
		{Num: 4, Name: "calc", Type: "integer", Generated: true}, {Num: 5, Name: "ident", Type: "integer", Identity: "a"}, {Num: 6, Name: "cant", Type: "numeric"}}}
	ok := func(raw string) error {
		return mustSpec(t, raw, 100).CheckAgainst(meta)
	}
	w := `"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1`
	if err := ok(`{"op":"update","schema":"public","table":"t","set":{"nombre":"x"},"increment":["version"],` + w + `}`); err != nil {
		t.Fatal(err)
	}
	if err := ok(`{"op":"insert","schema":"public","table":"t","rows":[{"id":1,"nombre":"x"}]}`); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"columna inexistente (set)":   `{"op":"update","schema":"public","table":"t","set":{"nada":"x"},` + w + `}`,
		"columna inexistente (where)": `{"op":"update","schema":"public","table":"t","set":{"nombre":"x"},"where":[{"col":"nada","op":"eq","value":1}],"expected_rows":1}`,
		"columna generada":            `{"op":"update","schema":"public","table":"t","set":{"calc":1},` + w + `}`,
		"identidad ALWAYS":            `{"op":"update","schema":"public","table":"t","set":{"ident":1},` + w + `}`,
		"modifica la PK":              `{"op":"update","schema":"public","table":"t","set":{"id":2},` + w + `}`,
		"increment de texto":          `{"op":"update","schema":"public","table":"t","increment":["nombre"],` + w + `}`,
		"increment de numeric":        `{"op":"update","schema":"public","table":"t","increment":["cant"],` + w + `}`,
		"increment de la PK":          `{"op":"update","schema":"public","table":"t","increment":["id"],` + w + `}`,
		"insert sin PK":               `{"op":"insert","schema":"public","table":"t","rows":[{"nombre":"x"}]}`,
		"insert con PK nula":          `{"op":"insert","schema":"public","table":"t","rows":[{"id":null}]}`,
		"insert en generada":          `{"op":"insert","schema":"public","table":"t","rows":[{"id":1,"calc":2}]}`,
	} {
		if err := ok(raw); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
	for name, m := range map[string]TableMeta{
		"vista":         {Kind: "v", PK: []string{"id"}, Cols: meta.Cols},
		"foránea":       {Kind: "f", PK: []string{"id"}, Cols: meta.Cols},
		"con reglas":    {Kind: "r", PK: []string{"id"}, Cols: meta.Cols, HasRules: true},
		"sin PK":        {Kind: "r", Cols: meta.Cols},
		"materializada": {Kind: "m", PK: []string{"id"}, Cols: meta.Cols},
	} {
		if err := mustSpec(t, `{"op":"update","schema":"public","table":"t","set":{"nombre":"x"},`+w+`}`, 100).CheckAgainst(m); err == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
}

func TestPayloadCanonicoDeterministaYSinExpiracion(t *testing.T) {
	s := mustSpec(t, `{"op":"update","schema":"public","table":"t","set":{"b":1,"a":2},"where":[{"col":"id","op":"eq","value":1}],"expected_rows":1,"expires_in_seconds":99}`, 100)
	p := Payload{V: 1, Spec: s, Target: TableMeta{Relid: 7, Kind: "r", PK: []string{"id"}}, Dest: Dest{Database: "d"}}
	a, b := p.Canonical(), p.Canonical()
	if string(a) != string(b) {
		t.Fatal("no determinista")
	}
	if strings.Contains(string(a), "expires_in_seconds") {
		t.Fatal("la expiración no forma parte del payload hasheado")
	}
	// ida y vuelta
	q, err := ParsePayload(a)
	if err != nil || string(q.Canonical()) != string(a) {
		t.Fatalf("%v", err)
	}
	if _, err := ParsePayload([]byte(`{"v":2}`)); err == nil {
		t.Fatal("versión")
	}
	if _, err := ParsePayload([]byte(`{"v":1,"zzz":1}`)); err == nil {
		t.Fatal("campo desconocido")
	}
}

func TestResumenParaElAprobadorOcultaDatosSensibles(t *testing.T) {
	s := mustSpec(t, `{"op":"update","schema":"public","table":"w_items","set":{"nombre":"`+strings.Repeat("a", 100)+`","secreto_token":"tok-muy-secreto","password":"abc","notas":null},"where":[{"col":"id","op":"in","values":[1,2]},{"col":"api_key","op":"eq","value":"clave-xyz"}],"expected_rows":2}`, 100)
	p := Payload{V: 1, Spec: s, Target: TableMeta{PK: []string{"id"}, Triggers: []string{"t1"}, RLS: true}, Snapshot: &Snapshot{Count: 2, PKs: [][]string{{"1"}, {"2"}}}}
	r, err := p.Review()
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(append(append([]string{}, r.Values...), r.Predicate...), "\n") + r.SQL
	for _, leak := range []string{"tok-muy-secreto", "abc", "clave-xyz"} {
		if strings.Contains(all, leak) {
			t.Errorf("la revisión muestra %q", leak)
		}
	}
	if !strings.Contains(all, "‹oculto") || !strings.Contains(all, "…(100 caracteres)") || strings.Count(all, "a") > 200 {
		t.Fatalf("%s", all)
	}
	if len(r.Warnings) != 2 || r.SnapshotRows != 2 || len(r.SamplePKs) != 2 || r.Triggers[0] != "t1" {
		t.Fatalf("%+v", r)
	}
	for _, c := range []string{"password", "secreto_token", "api_key", "hash_pw", "clave", "tarjeta", "dni"} {
		if !Sensitive(c) {
			t.Errorf("%s debe ser sensible", c)
		}
	}
	for _, c := range []string{"nombre", "cantidad", "id", "version"} {
		if Sensitive(c) {
			t.Errorf("%s no debe ser sensible", c)
		}
	}
}
