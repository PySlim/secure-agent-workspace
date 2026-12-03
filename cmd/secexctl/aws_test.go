package main

import (
	"strings"
	"testing"
)

// M5: conexiones aws por propuesta. Valores FICTICIOS (cuenta y clave de ejemplo de la documentación de AWS).
const awsSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

func awsArgs(alias string, extra ...string) []string {
	return append([]string{"--alias", alias, "--engine", "aws", "--project", "demo", "--env", "qa", "--read-user", "AKIAFAKEKEYID00001",
		"--region", "us-east-1", "--account-id", "123456789012", "--read-role-arn", "arn:aws:iam::123456789012:role/ws-demo-qa-read"}, extra...)
}

func TestProposeApplyAWS(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error {
		_, e := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 0 }; e.SudoUID = "1000" }, "policy", "migrate-v2")
		return e
	}())
	prop, _, err := f.propose("aws.json", awsArgs("demo-aws-qa", "--write-role-arn", "arn:aws:iam::123456789012:role/ws-demo-qa-write",
		"--allowed-writes", "ecs update-service, cloudwatch put-metric-alarm", "--enable", "--grant-agent", "call,change")...)
	if err != nil {
		t.Fatal(err)
	}
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY demo-aws-qa " + sha[:8], awsSecretKey, awsSecretKey}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	rev := tm.log.String()
	for _, want := range []string{"AWS (AWS CLI with an assumed role)", "123456789012 / us-east-1", "AKIAFAKEKEYID00001", "ws-demo-qa-read", "ws-demo-qa-write",
		"ecs update-service, cloudwatch put-metric-alarm", "call, change", "ENABLED", "AWS secret access key"} {
		if !strings.Contains(rev, want) {
			t.Errorf("la revisión no muestra %q:\n%s", want, rev)
		}
	}
	if strings.Contains(rev, awsSecretKey) {
		t.Fatal("la revisión muestra la clave secreta")
	}
	conns := f.read("/etc/secure-executor/connections.json")
	for _, want := range []string{`"engine": "aws"`, `"region": "us-east-1"`, `"read_role_arn": "arn:aws:iam::123456789012:role/ws-demo-qa-read"`, `"cloudwatch put-metric-alarm"`} {
		if !strings.Contains(conns, want) {
			t.Errorf("catálogo sin %s:\n%s", want, conns)
		}
	}
	if strings.Contains(conns, `"host"`) || strings.Contains(conns, awsSecretKey) {
		t.Errorf("catálogo con host o con la clave:\n%s", conns)
	}
	if got := f.read("/etc/secure-executor/credentials/db_demo_aws_qa_read"); strings.TrimSpace(got) != awsSecretKey {
		t.Error("clave secreta no guardada")
	}
	pol := f.read("/etc/secure-executor/policy.json")
	if !strings.Contains(pol, `"aws.call"`) || !strings.Contains(pol, `"aws.change.prepare"`) || strings.Contains(pol, `"aws.change.auto"`) {
		t.Errorf("permisos del agente:\n%s", pol)
	}
	out, err = f.ctlX("", asRoot(nil), "connection", "list", "--json")
	mustOK(t, out, err)
	if !strings.Contains(out, `"account_id": "123456789012"`) || !strings.Contains(out, `"can_write": true`) {
		t.Errorf("connection list --json:\n%s", out)
	}
}

func TestProposeAWSRechazos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	for _, c := range []struct {
		args []string
		want string
	}{
		{awsArgs("a-aws", "--host", "x.example.test", "--port", "443"), "uses no host"},
		{awsArgs("a-aws", "--grant-agent", "query"), "does not apply to aws"},
		{awsArgs("a-aws", "--grant-agent", "call,change"), "write role"},
		{awsArgs("a-aws", "--write-role-arn", "arn:aws:iam::123456789012:role/w"), "allowed_writes"},
		{awsArgs("a-aws", "--write-role-arn", "arn:aws:iam::123456789012:role/w", "--allowed-writes", "iam create-access-key"), "no admite escrituras"},
		{awsArgs("a-aws", "--region", "nowhere"), "aws.region"},
		{[]string{"--alias", "a-aws", "--engine", "aws", "--project", "demo", "--env", "qa", "--read-user", "AKIAFAKEKEYID00001"}, "--region"},
	} {
		_, _, err := f.propose("p.json", c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	// un bloque aws en otro motor
	if _, _, err := f.propose("p.json", append(pgArgs("pg-x"), "--region", "us-east-1")...); err == nil || !strings.Contains(err.Error(), "goes with the aws engine") {
		t.Errorf("aws en postgresql: %v", err)
	}
}

func TestProposeApplyAWSConTerraform(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error {
		_, e := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 0 }; e.SudoUID = "1000" }, "policy", "migrate-v2")
		return e
	}())
	prop, _, err := f.propose("aws.json", awsArgs("demo-aws-qa", "--deploy-role-arn", "arn:aws:iam::123456789012:role/ws-demo-qa-deploy", "--enable", "--grant-agent", "call,terraform")...)
	if err != nil {
		t.Fatal(err)
	}
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY demo-aws-qa " + sha[:8], awsSecretKey, awsSecretKey}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "Deploy role:           arn:aws:iam::123456789012:role/ws-demo-qa-deploy") {
		t.Errorf("revisión:\n%s", tm.log.String())
	}
	if pol := f.read("/etc/secure-executor/policy.json"); !strings.Contains(pol, `"aws.tf.prepare"`) {
		t.Errorf("política:\n%s", pol)
	}
	if conns := f.read("/etc/secure-executor/connections.json"); !strings.Contains(conns, `"deploy_role_arn": "arn:aws:iam::123456789012:role/ws-demo-qa-deploy"`) {
		t.Errorf("catálogo:\n%s", conns)
	}
	// sin rol de despliegue no se concede terraform
	if _, _, err := f.propose("p2.json", awsArgs("otra-aws", "--grant-agent", "call,terraform")...); err == nil || !strings.Contains(err.Error(), "deploy role") {
		t.Errorf("terraform sin rol: %v", err)
	}
}
