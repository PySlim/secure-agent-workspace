package ws

import (
	"strings"
	"testing"
)

const awsManifest = `version: 1
project: acme
connections:
  acme-aws-qa:
    engine: aws
    env: qa
    account_id: "123456789012"
    region: us-east-1
    read_role: arn:aws:iam::123456789012:role/ws-acme-qa-read
    write_role: arn:aws:iam::123456789012:role/ws-acme-qa-write
    allowed_writes: [ecs update-service, cloudwatch put-metric-alarm]
    agent: write
`

func TestManifestAWS(t *testing.T) {
	_, conns, err := ParseManifest([]byte(awsManifest))
	if err != nil {
		t.Fatal(err)
	}
	c := conns[0]
	if c.Engine != "aws" || c.Region != "us-east-1" || strings.Join(c.AllowedWrites, ",") != "cloudwatch put-metric-alarm,ecs update-service" {
		t.Fatalf("%+v", c)
	}
	if got := strings.Join(c.GrantOps(), ","); got != "call,change" {
		t.Errorf("GrantOps = %s", got)
	}
	for _, bad := range []struct{ from, to, want string }{
		{`account_id: "123456789012"`, `account_id: 123`, "12-digit"},
		{`region: us-east-1`, `region: earth`, "not an AWS region"},
		{`role/ws-acme-qa-read`, `user/ws-acme-qa-read`, "read_role"},
		{`iam::123456789012:role/ws-acme-qa-write`, `iam::999999999999:role/ws-acme-qa-write`, "write_role"},
		{`agent: write`, `agent: write` + "\n    url: postgres://u@h/d", "does not use url"},
		{`allowed_writes: [ecs update-service, cloudwatch put-metric-alarm]`, `allowed_writes: [ecs describe-services]`, "es una lectura"},
		{`env: qa`, `env: prod`, "prod is not allowed"},
		{`engine: aws`, `engine: mongo`, "expected postgresql or aws"},
	} {
		doc := strings.Replace(awsManifest, bad.from, bad.to, 1)
		if _, _, err := ParseManifest([]byte(doc)); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v", bad.want, err)
		}
	}
	ro := strings.Replace(strings.Replace(awsManifest, "    write_role: arn:aws:iam::123456789012:role/ws-acme-qa-write\n", "", 1),
		"    allowed_writes: [ecs update-service, cloudwatch put-metric-alarm]\n", "", 1)
	if _, _, err := ParseManifest([]byte(ro)); err == nil || !strings.Contains(err.Error(), "needs write_role") {
		t.Errorf("write sin rol: %v", err)
	}
	if _, conns, err := ParseManifest([]byte(strings.Replace(ro, "agent: write", "agent: read", 1))); err != nil || conns[0].GrantOps()[0] != "call" {
		t.Errorf("solo lectura: %v", err)
	}
}

func TestPlanAWS(t *testing.T) {
	_, conns, err := ParseManifest([]byte(awsManifest))
	if err != nil {
		t.Fatal(err)
	}
	out := `{"format":"secure-executor/connection-list","schema_version":1,"connections":[
 {"alias":"acme-aws-qa","engine":"aws","project":"acme","environment":"qa","enabled":true,"read_user":"AKIAFAKEKEYID0000001",
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/ws-acme-qa-read",
         "write_role_arn":"arn:aws:iam::123456789012:role/ws-acme-qa-write","allowed_writes":["cloudwatch put-metric-alarm","ecs update-service"]},
  "grants":[{"identity":"claude-acme","operations":["aws.call"]}]}]}`
	ex, err := ParseExecConns(out)
	if err != nil {
		t.Fatal(err)
	}
	acts := Plan("acme", conns, ex, "claude-acme")
	if len(acts) != 1 || acts[0].Kind != ActGrants || strings.Join(acts[0].Grant, ",") != "change" {
		t.Fatalf("%+v", acts)
	}
	// otro rol de lectura en el ejecutor: conflicto, nunca se cambia solo
	ex[0].AWS.ReadRoleARN = "arn:aws:iam::123456789012:role/otro"
	if acts := Plan("acme", conns, ex, "claude-acme"); acts[0].Kind != ActConflict || !strings.Contains(acts[0].Why, "read_role") {
		t.Fatalf("%+v", acts)
	}
	// sin conexión en el ejecutor: alta
	if acts := Plan("acme", conns, nil, "claude-acme"); acts[0].Kind != ActAdd {
		t.Fatalf("%+v", acts)
	}
}

func TestApplyAddsAWSConnection(t *testing.T) {
	_, conns, err := ParseManifest([]byte(awsManifest))
	if err != nil {
		t.Fatal(err)
	}
	// sin id de clave configurado: no propone nada y explica qué falta
	rt := &recRuntime{}
	x, out := newTestExecutor(rt)
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: conns[0].Alias, Conn: conns[0]}}); err == nil || !strings.Contains(out.String(), "WS_AWS_ACCESS_KEY_ID") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Contains(strings.Join(rt.calls, "\n"), "propose") {
		t.Fatal("propuso sin id de clave")
	}
	rt = &recRuntime{resp: map[string]string{
		"exec --user 1001:1001 claude-ws-acme secure-exec aws call --connection acme-aws-qa sts get-caller-identity": `{"Account": "123456789012"}`,
	}}
	x, out = newTestExecutor(rt)
	x.Cfg.AWSAccessKeyID = "AKIAFAKEKEYID0000001"
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: conns[0].Alias, Conn: conns[0]}}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	all := strings.Join(rt.calls, "\n")
	for _, want := range []string{
		"secex-ctl connection propose --alias acme-aws-qa --engine aws --project acme --env qa --read-user AKIAFAKEKEYID0000001 --region us-east-1 --account-id 123456789012 --read-role-arn arn:aws:iam::123456789012:role/ws-acme-qa-read --write-role-arn arn:aws:iam::123456789012:role/ws-acme-qa-write --allowed-writes cloudwatch put-metric-alarm,ecs update-service --enable --grant-agent call,change --grant-identity claude-acme",
		"TTY exec -it claude-ws-executor secex-ctl connection apply --proposal",
		"secure-exec aws call --connection acme-aws-qa sts get-caller-identity",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("falta %q en:\n%s", want, all)
		}
	}
	if !strings.Contains(out.String(), "✓ acme-aws-qa") {
		t.Errorf("salida:\n%s", out.String())
	}
}

func TestManifestAWSTerraform(t *testing.T) {
	doc := strings.Replace(awsManifest, "    agent: write\n", "    agent: write\n    deploy_role: arn:aws:iam::123456789012:role/ws-acme-qa-deploy\n    terraform: approve\n", 1)
	_, conns, err := ParseManifest([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(conns[0].GrantOps(), ","); got != "call,change,terraform" {
		t.Errorf("GrantOps = %s", got)
	}
	for _, bad := range []struct{ from, to, want string }{
		{"terraform: approve", "terraform: auto", "expected none or approve"},
		{"    deploy_role: arn:aws:iam::123456789012:role/ws-acme-qa-deploy\n", "", "needs deploy_role"},
		{"role/ws-acme-qa-deploy", "role/ws-acme-qa-read", "must differ"},
	} {
		if _, _, err := ParseManifest([]byte(strings.Replace(doc, bad.from, bad.to, 1))); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v", bad.want, err)
		}
	}
	rt := &recRuntime{resp: map[string]string{"exec --user 1001:1001 claude-ws-acme secure-exec aws call": `{"Account": "123456789012"}`}}
	x, _ := newTestExecutor(rt)
	x.Cfg.AWSAccessKeyID = "AKIAFAKEKEYID0000001"
	if err := x.Apply([]Action{{Kind: ActAdd, Alias: conns[0].Alias, Conn: conns[0]}}); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(rt.calls, "\n"); !strings.Contains(all, "--deploy-role-arn arn:aws:iam::123456789012:role/ws-acme-qa-deploy --enable --grant-agent call,change,terraform") {
		t.Errorf("%s", all)
	}
}

func TestProfileAWS(t *testing.T) {
	for want, ops := range map[string][]string{
		"read":                 {"aws.call"},
		"read+terraform":       {"aws.call", "aws.tf.prepare"},
		"write":                {"aws.call", "aws.change.prepare"},
		"write-auto+terraform": {"aws.call", "aws.change.prepare", "aws.change.auto", "aws.tf.prepare"},
		"custom":               {"aws.call", "pg.query"},
	} {
		if got := Profile(ops); got != want {
			t.Errorf("Profile(%v) = %s; quería %s", ops, got, want)
		}
	}
}

func TestManifestAWSAnyWrite(t *testing.T) {
	doc := strings.Replace(strings.Replace(awsManifest, "[ecs update-service, cloudwatch put-metric-alarm]", `["*", ecs update-service]`, 1), "agent: write", "agent: write-auto", 1)
	_, conns, err := ParseManifest([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(conns[0].AllowedWrites, ","); got != "*" {
		t.Errorf("allowed_writes normalizadas: %q", got)
	}
	a := Plan("acme", conns, nil, "claude")[0]
	if !strings.Contains(a.Escalation, `allowed_writes "*"`) || !strings.Contains(a.Escalation, "without human approval") {
		t.Errorf("el plan debe avisar de «*» y de write-auto: %q", a.Escalation)
	}
	if _, _, err := ParseManifest([]byte(strings.Replace(doc, `"*"`, `"ec2 *"`, 1))); err == nil {
		t.Error("«ec2 *» no es una escritura válida")
	}
}
