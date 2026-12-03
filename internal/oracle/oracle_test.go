package oracle

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

func TestDSNContieneLoObligatorioYConservaSecretos(t *testing.T) {
	p := dialPlan{host: "db.example", port: 2484, service: "FREEPDB1", user: "usr", pass: "p@ss:/?#,&=% \"'ñ", wallet: "/run/cred/w", walletPass: "a,b c&d=e", timeoutSec: 15}
	dsn := p.dsn()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := u.User.Password(); pw != p.pass || u.User.Username() != "usr" {
		t.Fatalf("la contraseña no sobrevive al DSN: %q", pw)
	}
	q := u.Query()
	for k, v := range map[string]string{"FAST LOGIN": "false", "SSL": "true", "SSL VERIFY": "true", "SERVER LOCATION": "UTC", "PROGRAM": "secure-executor", "WALLET": "/run/cred/w", "WALLET PASSWORD": "a,b c&d=e", "TIMEOUT": "15"} {
		if q.Get(k) != v {
			t.Errorf("%s = %q, esperado %q", k, q.Get(k), v)
		}
	}
	if len(q["WALLET PASSWORD"]) != 1 {
		t.Errorf("la contraseña del wallet se partió: %v", q["WALLET PASSWORD"])
	}
	for _, bad := range []string{"TRACE FILE", "TRACE DIR", "DBA PRIVILEGE", "AUTH TYPE", "OS USER", "ENCRYPTION"} {
		if q.Has(bad) {
			t.Errorf("el DSN no debe incluir %s", bad)
		}
	}
	// SID: sin ruta de servicio
	p2 := dialPlan{host: "h", port: 1, sid: "FREE", user: "u", pass: "p", plain: true, timeoutSec: 15}
	u2, _ := url.Parse(p2.dsn())
	if u2.Query().Get("SID") != "FREE" || u2.Query().Has("SSL") || u2.Path != "/" {
		t.Errorf("DSN de SID/plano incorrecto: %s", strings.Replace(p2.dsn(), "p@", "*@", 1))
	}
}

func TestPlanNoSeImprime(t *testing.T) {
	p := dialPlan{host: "h", port: 1, service: "S", user: "u", pass: "SECRETO-12345", walletPass: "WALLET-SECRETO"}
	for _, s := range []string{fmt.Sprint(p), fmt.Sprintf("%v %+v %#v %s", p, p, p, p)} {
		if strings.Contains(s, "SECRETO") {
			t.Fatalf("el plan imprime secretos: %s", s)
		}
	}
}

func TestFormatValue(t *testing.T) {
	utc := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	tz := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", -5*3600))
	for _, c := range []struct {
		name string
		v    any
		num  bool
		want string
		kind string
	}{
		{"nulo", nil, false, "<nil>", ""},
		{"number_exacto", "12345678901234567890.1234567891", true, "12345678901234567890.1234567891", "number"},
		{"texto", "ñ", false, "ñ", "text"},
		{"raw", []byte{0xde, 0xad}, false, "dead", "binary"},
		{"raw_vacio_es_nulo", []byte{}, false, "<nil>", "binary"},
		{"fecha_sin_zona", utc, false, "2026-01-02T03:04:05.123456789", "datetime"},
		{"fecha_con_offset", tz, false, "2026-01-02T03:04:05-05:00", "datetime"},
		{"float", 0.1, false, "0.1", "number"},
		{"nan", nanVal(), false, "NaN", "number"},
		{"int64", int64(-7), false, "-7", "number"},
	} {
		s, kind, err := formatValue(c.v, c.num)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := "<nil>"
		if s != nil {
			got = *s
		}
		if got != c.want || kind != c.kind {
			t.Errorf("%s: (%s,%s) esperado (%s,%s)", c.name, got, kind, c.want, c.kind)
		}
	}
	if _, _, err := formatValue(struct{}{}, false); err == nil {
		t.Error("un tipo desconocido debe rechazarse, no convertirse en silencio")
	}
}

func nanVal() float64 { z := 0.0; return z / z }

func TestClassifyNoReproduceTextoDelControlador(t *testing.T) {
	c := New(Options{})
	secret := "Sup3rSecreta!"
	dsn := "oracle://usr:" + secret + "@db.interno.example:2484/SERVICIO?SSL=true&WALLET PASSWORD=" + secret
	for _, err := range []error{
		errors.New(`parse "` + dsn + `": invalid port`),
		errors.New("dial tcp 10.1.2.3:2484: connect: connection refused for " + dsn),
		fmt.Errorf("x509: certificate signed by unknown authority %s", dsn),
		errors.New("asn1: syntax error: " + dsn),
		errors.New("algo inesperado " + dsn),
		errors.New("fallo raro con usr:" + secret + " en db.interno.example:2484 y 10.1.2.3"), // sin palabras clave: llega a la rama genérica
		context.DeadlineExceeded,
	} {
		f := c.classify(err)
		if txt := f.Text(); strings.Contains(txt, secret) || strings.Contains(txt, "db.interno") || strings.Contains(txt, "10.1.2.3") || strings.Contains(txt, "usr") {
			t.Errorf("la clasificación filtra datos: %s", txt)
		}
	}
}

func TestSplitTable(t *testing.T) {
	conn := connections.Connection{Read: connections.Credential{User: "secex_rd"}, Schemas: []string{"SECEX_OWNER", "OTRO"}}
	for in, want := range map[string]string{"SECEX_OWNER.items": "SECEX_OWNER|ITEMS", `secex_owner."Mixto"`: "SECEX_OWNER|Mixto", "otro.t": "OTRO|T"} {
		o, n, f := splitTable(in, conn)
		if f != nil || o+"|"+n != want {
			t.Errorf("%q → %s|%s %v", in, o, n, f)
		}
	}
	for _, bad := range []string{"", "a.b.c", "SYS.USER$", "x y", "t;DROP", `"a"b`, "SECEX_OWNER.", ".t"} {
		if _, _, f := splitTable(bad, conn); f == nil {
			t.Errorf("%q debía rechazarse", bad)
		}
	}
	conn.Schemas = []string{"UNICO"}
	if o, n, f := splitTable("t", conn); f != nil || o != "UNICO" || n != "T" {
		t.Errorf("esquema único: %s %s %v", o, n, f)
	}
	conn.Schemas = nil
	if o, _, f := splitTable("t", conn); f != nil || o != "SECEX_RD" {
		t.Errorf("sin esquemas: %s %v", o, f)
	}
}

func TestSoloLecturaNoHayEscrituras(t *testing.T) {
	c := New(Options{})
	d := c.Descriptor()
	if d.Engine != "oracle" || len(d.Writes) != 0 || len(d.Reads) != 5 {
		t.Fatalf("descriptor: %+v", d)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, f := c.Classify([]byte(`{}`)); f == nil || f.Tag != ErrNoWrites {
		t.Error("Classify debe rechazar")
	}
	if _, f := c.Prepare(context.Background(), connector.Target{}, nil, []byte(`{}`)); f == nil || f.Tag != ErrNoWrites {
		t.Error("Prepare debe rechazar")
	}
	if o := c.Execute(context.Background(), connector.Target{}, nil, connector.Approved{}); o.Result != connector.Failed {
		t.Error("Execute no puede ejecutar nada")
	}
	if _, err := c.Verify(context.Background(), connector.Target{}, nil, connector.Evidence{}); err == nil {
		t.Error("Verify no aplica")
	}
	for _, op := range []string{auth.OpDBTest, auth.OpDBSchemaList, auth.OpDBTableList, auth.OpDBColumnList, auth.OpOraQuery} {
		if o, ok := PolicyOp(op); !ok || o == "" {
			t.Errorf("PolicyOp(%s)", op)
		}
	}
	for _, op := range []string{auth.OpPGQuery, auth.OpOraChange, auth.OpPGChange, "templates.list"} {
		if _, ok := PolicyOp(op); ok {
			t.Errorf("PolicyOp(%s) no debe existir para Oracle", op)
		}
	}
}

func TestReadRechazaConexionAjenaOInexistente(t *testing.T) {
	cat, _ := connections.Parse([]byte(`{"version":1,"connections":[{"id":"pg-1","alias":"pg-dev","engine":"postgresql","project":"lab","environment":"dev","enabled":true,"host":"127.0.0.1","port":5432,"database":"d","credentials":{"read":{"user":"u","secret":"pw-pg"}}}]}`))
	c := New(Options{Catalog: cat})
	for _, id := range []string{"pg-1", "no-existe"} {
		_, f := c.Read(context.Background(), connector.Target{ID: id}, func() (string, error) { return "x", nil }, connector.ReadRequest{Op: OpTest})
		if f == nil || f.Tag != "not_authorized" {
			t.Errorf("%s: %v", id, f)
		}
	}
}

func TestPlanRechazaPlanoFueraDeBucleLocal(t *testing.T) {
	// el catálogo ya lo impide; el conector lo vuelve a comprobar (defensa doble)
	conn := connections.Connection{ID: "x", Engine: connections.Oracle, Enabled: true, Host: "db.example", Port: 1521, ServiceName: "S", Environment: connections.EnvDev,
		Read: connections.Credential{User: "u", Secret: "pw"}, TLS: connections.TLS{Mode: connections.TLSDisable}, Limits: connections.Caps}
	c := New(Options{})
	if _, _, f := c.plan(conn, func() (string, error) { return "p", nil }, conn.Limits); f == nil {
		t.Fatal("TCP sin TLS hacia un host no local debe rechazarse")
	}
	conn.Host, conn.Environment = "127.0.0.1", connections.EnvProd
	if _, _, f := c.plan(conn, func() (string, error) { return "p", nil }, conn.Limits); f == nil {
		t.Fatal("TCP sin TLS en producción debe rechazarse")
	}
	conn.Environment, conn.TLS.Mode = connections.EnvDev, "otro"
	if _, _, f := c.plan(conn, func() (string, error) { return "p", nil }, conn.Limits); f == nil {
		t.Fatal("un modo TLS desconocido no puede degradar a texto plano")
	}
	_ = tls.VersionTLS12
}
