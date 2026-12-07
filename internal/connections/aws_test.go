package connections

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/awscli"
)

// Valores FICTICIOS (cuenta 123456789012 de la documentación de AWS).
const awsConn = `{"id":"conn-aws1","alias":"ejemplo-aws-qa","engine":"aws","project":"ejemplo","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"}},
  "aws":{"region":"us-east-1","account_id":"123456789012",
         "read_role_arn":"arn:aws:iam::123456789012:role/ws-ejemplo-qa-read",
         "write_role_arn":"arn:aws:iam::123456789012:role/ws-ejemplo-qa-write",
         "allowed_writes":["ecs update-service","cloudwatch put-metric-alarm","ecs update-service"]}%s}`

func awsCatalog(conn string) string { return `{"version":1,"connections":[` + conn + `]}` }

func TestAWSValida(t *testing.T) {
	c := mustParse(t, awsCatalog(strings.Replace(awsConn, "%s", "", 1)))
	a, _ := c.ByAlias("ejemplo-aws-qa")
	if a.Engine != AWS || a.AWS == nil || a.AWS.Region != "us-east-1" || !a.CanWrite() {
		t.Fatalf("%+v", a)
	}
	if got := strings.Join(a.AWS.AllowedWrites, ","); got != "cloudwatch put-metric-alarm,ecs update-service" {
		t.Errorf("escrituras no normalizadas: %s", got)
	}
	if !a.AWS.AllowsWrite(awscli.Command{Service: "ecs", Operation: "update-service"}) || a.AWS.AllowsWrite(awscli.Command{Service: "ecs", Operation: "delete-service"}) {
		t.Error("AllowsWrite")
	}
	if a.Schemas != nil || a.TLS.Mode != "" {
		t.Errorf("una conexión aws no tiene esquemas ni TLS: %+v", a)
	}
	// solo lectura: sin rol de escritura no puede escribir
	ro := `{"id":"conn-aws1","alias":"ejemplo-aws-qa","engine":"aws","project":"ejemplo","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"}},
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/ws-ejemplo-qa-read"}%s}`
	c = mustParse(t, awsCatalog(strings.Replace(ro, "%s", "", 1)))
	if a, _ := c.ByAlias("ejemplo-aws-qa"); a.CanWrite() {
		t.Error("sin write_role_arn no debe poder escribir")
	}
}

func TestAWSRechazos(t *testing.T) {
	base := strings.Replace(awsConn, "%s", "", 1)
	cases := []struct{ from, to, want string }{
		{`"engine":"aws"`, `"engine":"aws","host":"x.example.invalid","port":443`, "no usa host"},
		{`AKIAFAKEKEYID00001`, `ASIAIOSFODNN7EXAMPLE`, "largo plazo"},
		{`"region":"us-east-1"`, `"region":"mars-1"`, "aws.region"},
		{`"account_id":"123456789012"`, `"account_id":"1234"`, "12 dígitos"},
		{`role/ws-ejemplo-qa-read`, `user/ws-ejemplo-qa-read`, "read_role_arn no es el ARN"},
		{`iam::123456789012:role/ws-ejemplo-qa-write`, `iam::999999999999:role/ws-ejemplo-qa-write`, "otra cuenta"},
		{`role/ws-ejemplo-qa-write`, `role/ws-ejemplo-qa-read`, "roles distintos"},
		{`"environment":"qa"`, `"environment":"prod","prod_acknowledged":true`, "producción no admite"},
		{`"ecs update-service","cloudwatch`, `"iam create-access-key","cloudwatch`, "no admite escrituras"},
		{`"ecs update-service","cloudwatch`, `"ecs describe-services","cloudwatch`, "es una lectura"},
		{`"credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"}}`,
			`"credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"},"write":{"user":"AKIAFAKEKEYID00002","secret":"awsk-w"}}`, "credentials.write"},
		{`"enabled":true,`, `"enabled":true,"schemas":["public"],`, "no se aplican"},
		{`"enabled":true,`, `"enabled":true,"limits":{"max_rows":5},`, "solo admite los límites"},
	}
	for _, c := range cases {
		doc := strings.Replace(base, c.from, c.to, 1)
		if doc == base {
			t.Fatalf("el caso %q no cambió el documento", c.want)
		}
		_, err := Parse([]byte(awsCatalog(doc)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", c.want, err)
		}
	}
	// el bloque aws en otro motor
	pg := `{"id":"conn-0001","alias":"ejemplo-pg-dev","engine":"postgresql","project":"ejemplo","environment":"dev","enabled":true,
  "host":"db1.dev.example.invalid","port":5432,"database":"appdb","aws":{"region":"us-east-1"},
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-dev-ro"}}}`
	if _, err := Parse([]byte(awsCatalog(pg))); err == nil || !strings.Contains(err.Error(), "solo es válido con el motor aws") {
		t.Errorf("bloque aws en postgresql: %v", err)
	}
	// sin bloque aws
	noBlock := `{"id":"conn-aws1","alias":"ejemplo-aws-qa","engine":"aws","project":"ejemplo","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"}}}`
	if _, err := Parse([]byte(awsCatalog(noBlock))); err == nil || !strings.Contains(err.Error(), "falta el bloque") {
		t.Errorf("sin bloque aws: %v", err)
	}
}

func TestAWSClaveCompartidaEntreConexionesAWS(t *testing.T) {
	one := func(id, alias, key, ref string) string {
		return `{"id":"` + id + `","alias":"` + alias + `","engine":"aws","project":"ejemplo","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"` + key + `","secret":"` + ref + `"}},
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/` + alias + `"}}`
	}
	if _, err := Parse([]byte(awsCatalog(one("conn-aws1", "aws-a", "AKIAFAKEKEYID00001", "awsk") + "," + one("conn-aws2", "aws-b", "AKIAFAKEKEYID00001", "awsk")))); err != nil {
		t.Fatalf("dos conexiones aws con la misma clave: %v", err)
	}
	if _, err := Parse([]byte(awsCatalog(one("conn-aws1", "aws-a", "AKIAFAKEKEYID00001", "awsk") + "," + one("conn-aws2", "aws-b", "AKIAFAKEKEYID00002", "awsk")))); err == nil || !strings.Contains(err.Error(), "otro id de clave") {
		t.Fatalf("misma referencia con otro id de clave: %v", err)
	}
	pg := `{"id":"conn-0001","alias":"pg-dev","engine":"postgresql","project":"ejemplo","environment":"dev","enabled":true,
  "host":"db1.dev.example.invalid","port":5432,"database":"appdb","credentials":{"read":{"user":"secex_ro","secret":"awsk"}}}`
	if _, err := Parse([]byte(awsCatalog(one("conn-aws1", "aws-a", "AKIAFAKEKEYID00001", "awsk") + "," + pg))); err == nil {
		t.Fatal("una conexión postgresql reutilizó la clave de aws")
	}
}

// An aws connection has its own time limit: 30 s by default, up to 60 s; SQL connections keep the 10 s cap.
func TestAWSCallTimeout(t *testing.T) {
	timeout := func(limits string) (int, error) {
		c, err := Parse([]byte(awsCatalog(strings.Replace(awsConn, "%s", limits, 1))))
		if err != nil {
			return 0, err
		}
		a, _ := c.ByAlias("ejemplo-aws-qa")
		return a.Limits.StatementTimeoutMs, nil
	}
	if got, err := timeout(""); err != nil || got != AWSCallTimeoutMs {
		t.Errorf("default = %d, %v; want %d", got, err, AWSCallTimeoutMs)
	}
	if got, err := timeout(`,"limits":{"statement_timeout_ms":60000}`); err != nil || got != AWSCallTimeoutCapMs {
		t.Errorf("at the cap = %d, %v", got, err)
	}
	if _, err := timeout(`,"limits":{"statement_timeout_ms":60001}`); err == nil {
		t.Error("above the aws cap must be refused")
	}
	if Caps.StatementTimeoutMs != 10000 {
		t.Errorf("the SQL cap changed: %d", Caps.StatementTimeoutMs)
	}
}
