package auth

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/connections"
)

const catAWS = `{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-dev","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}}},
 {"id":"conn-0010","alias":"aws-qa","engine":"aws","project":"proj","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"s-aws-qa"}},
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/r",
         "write_role_arn":"arn:aws:iam::123456789012:role/w","allowed_writes":["ecs update-service"]}},
 {"id":"conn-0011","alias":"aws-ro","engine":"aws","project":"proj","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"AKIAFAKEKEYID00002","secret":"s-aws-ro"}},
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/r2"}}]}`

func TestPermisosAWS(t *testing.T) {
	cat, err := connections.Parse([]byte(catAWS))
	if err != nil {
		t.Fatal(err)
	}
	pol := func(grants string) string {
		return `{"version":2,` + polHead + `,"grants":[],"connection_grants":[` + grants + `]}`
	}
	ok := mustPol(t, pol(`{"identity":"slim","connection":"aws-qa","operations":["aws.call","aws.change.prepare","aws.change.auto"]},{"identity":"slim","connection":"aws-ro","operations":["aws.call"]}`))
	if err := ok.CheckConnections(cat, nil); err != nil {
		t.Fatal(err)
	}
	if !ok.AutoApproved(1000, "aws-qa", OpAWSChange) {
		t.Error("aws.change.auto debería aprobar automáticamente")
	}
	for _, c := range []struct{ grants, want string }{
		{`{"identity":"slim","connection":"aws-qa","operations":["db.test"]}`, "no corresponde al motor"},
		{`{"identity":"slim","connection":"pg-dev","operations":["aws.call"]}`, "no corresponde al motor"},
		{`{"identity":"slim","connection":"aws-ro","operations":["aws.call","aws.change.prepare"]}`, "escritura"},
	} {
		err := mustPol(t, pol(c.grants)).CheckConnections(cat, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.grants, err)
		}
	}
	if _, err := Parse([]byte(pol(`{"identity":"slim","connection":"aws-qa","operations":["aws.change.auto"]}`))); err == nil || !strings.Contains(err.Error(), "exige aws.change.prepare") {
		t.Errorf("auto sin prepare: %v", err)
	}
}

func TestPermisoTerraformExigeRolDeDespliegue(t *testing.T) {
	cat, err := connections.Parse([]byte(strings.Replace(catAWS, `"allowed_writes":["ecs update-service"]}`, `"allowed_writes":["ecs update-service"],"deploy_role_arn":"arn:aws:iam::123456789012:role/d"}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	pol := func(conn string) string {
		return `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"` + conn + `","operations":["aws.call","aws.tf.prepare"]}]}`
	}
	if err := mustPol(t, pol("aws-qa")).CheckConnections(cat, nil); err != nil {
		t.Fatal(err)
	}
	if err := mustPol(t, pol("aws-ro")).CheckConnections(cat, nil); err == nil || !strings.Contains(err.Error(), "deploy_role_arn") {
		t.Fatalf("sin rol de despliegue: %v", err)
	}
}
