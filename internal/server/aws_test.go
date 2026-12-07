package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/secrets"
)

// Valores FICTICIOS: cuenta 123456789012 y clave de ejemplo de la documentación de AWS.
const (
	awsKeyID  = "AKIAFAKEKEYID00001"
	awsSecret = "wJalrXUtnFEMI-K7MDENG-bPxRfiCYEXAMPLEKEY"
	awsSess   = "FAKE-SESSION-SECRET-000000000001"
	awsTok    = "FAKE-SESSION-TOKEN-0000000000001"
)

const awsConns = `{"version":1,"connections":[
 {"id":"conn-aws1","alias":"aws-qa","engine":"aws","project":"prueba","environment":"qa","enabled":true,
  "credentials":{"read":{"user":"` + awsKeyID + `","secret":"awsk-qa"}},
  "aws":{"region":"us-east-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/ws-prueba-qa-read",
         "write_role_arn":"arn:aws:iam::123456789012:role/ws-prueba-qa-write","allowed_writes":["ecs update-service"],
         "deploy_role_arn":"arn:aws:iam::123456789012:role/ws-prueba-qa-deploy"}},
 {"id":"conn-aws2","alias":"aws-auto","engine":"aws","project":"prueba","environment":"dev","enabled":true,
  "credentials":{"read":{"user":"` + awsKeyID + `","secret":"awsk-qa"}},
  "aws":{"region":"eu-west-1","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/ws-prueba-dev-read",
         "write_role_arn":"arn:aws:iam::123456789012:role/ws-prueba-dev-write","allowed_writes":["ecs update-service","ec2 create-key-pair","ssm send-command"]}}]}`

const awsPolicy = `{"version":2,
 "identities":[{"name":"claude-agent","uid":2001,"role":"agent"},{"name":"op-admin","uid":3001,"role":"approver"}],
 "grants":[],
 "connection_grants":[
  {"identity":"claude-agent","connection":"aws-qa","operations":["aws.call","aws.change.prepare","aws.tf.prepare"]},
  {"identity":"claude-agent","connection":"aws-auto","operations":["aws.call","aws.change.prepare","aws.change.auto"]},
  {"identity":"op-admin","connection":"aws-qa","operations":["operations.approve"]},
  {"identity":"op-admin","connection":"aws-auto","operations":["operations.approve"]}]}`

type awsCall struct {
	argv []string
	env  []string
}

type awsRig struct {
	t      *testing.T
	srv    *Server
	store  *dbops.Store
	opsDir string
	audit  *syncBuf
	agent  string
	admin  string
	mu     sync.Mutex
	calls  []awsCall
	result func(argv []string) ([]byte, []byte, int, error) // respuesta de la llamada (no de assume-role)
}

func newAWSRig(t *testing.T) *awsRig {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "awsk-qa"), []byte(awsSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cat, err := config.Parse([]byte(`{"version":1,"accounts":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	conns, err := connections.Parse([]byte(awsConns))
	if err != nil {
		t.Fatal(err)
	}
	pol := mustPolicy(t, awsPolicy)
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	opsDir := filepath.Join(t.TempDir(), "operations-db")
	store, err := dbops.Open(opsDir, StoreLimits(pol), red, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	r := &awsRig{t: t, store: store, opsDir: opsDir, audit: &syncBuf{}}
	r.result = func([]string) ([]byte, []byte, int, error) { return []byte(`{"ok":true}`), nil, 0, nil }
	run := awscli.NewRunner("aws", 0, 5*time.Second, red.Add).WithExec(func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
		r.mu.Lock()
		r.calls = append(r.calls, awsCall{argv, env})
		r.mu.Unlock()
		if argv[0] == "sts" && argv[1] == "assume-role" {
			b, _ := json.Marshal(map[string]any{"Credentials": map[string]any{"AccessKeyId": "ASIAFAKEFAKEFAKE", "SecretAccessKey": awsSess,
				"SessionToken": awsTok, "Expiration": time.Now().Add(15 * time.Minute)}})
			return b, nil, 0, nil
		}
		return r.result(argv)
	})
	r.srv = New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: brevotest.New(t).Client(), Logger: log.New(&syncBuf{}, "", 0),
		Policy: pol, Audit: audit.Multi{audit.NewLines(r.audit, "")}, Connections: conns, ConnStore: connections.NewStore(dir, red),
		Redactor: red, DBOps: store, AdminChannel: true, AWSRunner: run})
	a := httptest.NewServer(injectCred(r.srv.AgentHandler(), auth.Cred{PID: 4001, UID: 2001, GID: 2001}))
	b := httptest.NewServer(injectCred(r.srv.AdminHandler(), auth.Cred{PID: 4002, UID: 3001, GID: 3001}))
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	r.agent, r.admin = a.URL, b.URL
	return r
}

func (r *awsRig) do(method, path string, body any) (int, string) {
	r.t.Helper()
	return doReq(r.t, r.agent, method, path, body)
}

func (r *awsRig) adm(method, path string, body any) (int, string) {
	r.t.Helper()
	return doReq(r.t, r.admin, method, path, body)
}

// opCalls: llamadas que no son assume-role.
func (r *awsRig) opCalls() []awsCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []awsCall
	for _, c := range r.calls {
		if !(c.argv[0] == "sts" && c.argv[1] == "assume-role") {
			out = append(out, c)
		}
	}
	return out
}

func (r *awsRig) assumedRoles() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var roles []string
	for _, c := range r.calls {
		if c.argv[0] == "sts" && c.argv[1] == "assume-role" {
			roles = append(roles, c.argv[3]+"@"+c.argv[5])
		}
	}
	return strings.Join(roles, " ")
}

func (r *awsRig) noLeak(bodies ...string) {
	r.t.Helper()
	for _, b := range append(bodies, r.audit.String()) {
		for _, s := range []string{awsSecret, awsSess, awsTok} {
			if strings.Contains(b, s) {
				r.t.Fatalf("se filtró un secreto: %s", b)
			}
		}
	}
}

func TestAWSLecturaPermitida(t *testing.T) {
	r := newAWSRig(t)
	code, body := r.do("POST", "/v1/connections/aws-qa/aws/call", map[string]any{"service": "ecs", "operation": "describe-services", "args": []string{"--cluster", "main", "--services", "api"}})
	if code != 200 || !strings.Contains(body, `"output":{"ok":true}`) || !strings.Contains(body, `"region":"us-east-1"`) {
		t.Fatalf("%d %s", code, body)
	}
	calls := r.opCalls()
	if len(calls) != 1 || strings.Join(calls[0].argv, " ") != "ecs describe-services --cluster main --services api --region us-east-1 --output json --no-paginate" {
		t.Fatalf("%+v", calls)
	}
	if got := r.assumedRoles(); got != "arn:aws:iam::123456789012:role/ws-prueba-qa-read@secex-read-aws-qa" {
		t.Errorf("rol asumido: %s", got)
	}
	if !strings.Contains(r.audit.String(), `"operation":"aws.call"`) || !strings.Contains(r.audit.String(), `"payload_sha256"`) {
		t.Errorf("auditoría: %s", r.audit.String())
	}
	// la lista de conexiones informa región, cuenta y escrituras permitidas
	code, body = r.do("GET", "/v1/connections", nil)
	if code != 200 || !strings.Contains(body, `"allowedWrites":["ecs update-service"]`) || !strings.Contains(body, `"operations":["aws.call"]`) || !strings.Contains(body, `"writes":"approval"`) {
		t.Fatalf("%d %s", code, body)
	}
	r.noLeak(body)
}

func TestAWSLecturasRechazadasNoLleganALaCLI(t *testing.T) {
	r := newAWSRig(t)
	for _, c := range []struct {
		req  map[string]any
		code int
		tag  string
	}{
		{map[string]any{"service": "ecs", "operation": "describe-services", "args": []string{"--endpoint-url", "http://169.254.169.254"}}, 400, "aws_call_rejected"},
		{map[string]any{"service": "ecs", "operation": "describe-services", "args": []string{"--services", "file:///run/secex/x"}}, 400, "aws_call_rejected"},
		{map[string]any{"service": "secretsmanager", "operation": "get-secret-value", "args": []string{"--secret-id", "x"}}, 403, "aws_operation_forbidden"},
		{map[string]any{"service": "ecs", "operation": "update-service", "args": []string{"--service", "api"}}, 403, "aws_operation_forbidden"},
		{map[string]any{"service": "ecs", "operation": "describe-services", "extra": 1}, 400, "invalid_request"},
	} {
		code, body := r.do("POST", "/v1/connections/aws-qa/aws/call", c.req)
		if code != c.code || !strings.Contains(body, c.tag) {
			t.Errorf("%v: %d %s", c.req, code, body)
		}
	}
	if n := len(r.calls); n != 0 {
		t.Fatalf("la CLI se ejecutó %d veces", n)
	}
	// una conexión sin permiso: denegación uniforme
	if code, body := r.do("POST", "/v1/connections/no-existe/aws/call", map[string]any{"service": "sts", "operation": "get-caller-identity"}); code != 403 || !strings.Contains(body, "not_authorized") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAWSErrorDeLaCLISeInforma(t *testing.T) {
	r := newAWSRig(t)
	r.result = func([]string) ([]byte, []byte, int, error) {
		return nil, []byte("An error occurred (ClusterNotFoundException) when calling the DescribeServices operation: Cluster not found."), 254, nil
	}
	code, body := r.do("POST", "/v1/connections/aws-qa/aws/call", map[string]any{"service": "ecs", "operation": "describe-services", "args": []string{"--cluster", "x"}})
	if code != 422 || !strings.Contains(body, "aws_exit_254") || !strings.Contains(body, "ClusterNotFoundException") {
		t.Fatalf("%d %s", code, body)
	}
}

func (r *awsRig) prepare(alias string, args ...string) (int, map[string]any) {
	r.t.Helper()
	code, body := r.do("POST", "/v1/connections/"+alias+"/aws/changes", map[string]any{"service": "ecs", "operation": "update-service", "args": args})
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	if m == nil {
		m = map[string]any{"raw": body}
	}
	return code, m
}

func (r *awsRig) approve(id string) (int, string) {
	r.t.Helper()
	code, body := r.adm("GET", "/admin/v1/db-operations/"+id, nil)
	if code != 200 {
		r.t.Fatalf("%d %s", code, body)
	}
	var v struct {
		PayloadSHA256 string         `json:"payloadSHA256"`
		Review        map[string]any `json:"review"`
	}
	_ = json.Unmarshal([]byte(body), &v)
	if v.Review["command"] != "aws ecs update-service --cluster main --service api --desired-count 2" || v.Review["role"] != "arn:aws:iam::123456789012:role/ws-prueba-qa-write" {
		r.t.Fatalf("revisión del operador: %s", body)
	}
	return r.adm("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": v.PayloadSHA256})
}

func TestAWSEscrituraConAprobacion(t *testing.T) {
	r := newAWSRig(t)
	code, m := r.prepare("aws-qa", "--cluster", "main", "--service", "api", "--desired-count", "2")
	if code != 202 || m["state"] != "pending" || m["requiresApproval"] != true {
		t.Fatalf("%d %v", code, m)
	}
	if n := len(r.calls); n != 0 {
		t.Fatalf("preparar ejecutó la CLI %d veces", n)
	}
	id := m["opId"].(string)
	code, body := r.approve(id)
	if code != 200 || !strings.Contains(body, `"executed":true`) {
		t.Fatalf("%d %s", code, body)
	}
	calls := r.opCalls()
	if len(calls) != 1 || calls[0].argv[0] != "ecs" || calls[0].argv[1] != "update-service" {
		t.Fatalf("%+v", calls)
	}
	if got := r.assumedRoles(); got != "arn:aws:iam::123456789012:role/ws-prueba-qa-write@secex-"+id {
		t.Errorf("rol asumido: %s", got)
	}
	// uso único
	if code, _ := r.adm("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": m["payloadSHA256"].(string)}); code == 200 {
		t.Fatal("una operación se aprobó dos veces")
	}
	r.noLeak(body)
}

func TestAWSEscrituraFueraDeLaLista(t *testing.T) {
	r := newAWSRig(t)
	code, body := r.do("POST", "/v1/connections/aws-qa/aws/changes", map[string]any{"service": "ecs", "operation": "delete-service", "args": []string{"--service", "api"}})
	if code != 403 || !strings.Contains(body, "aws_operation_forbidden") || !strings.Contains(body, "ecs update-service") {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(r.store.List(nil, "")); n != 0 {
		t.Fatalf("se guardaron %d operaciones", n)
	}
}

func TestAWSAutoAprobacionEjecutaAlPreparar(t *testing.T) {
	r := newAWSRig(t)
	code, m := r.prepare("aws-auto", "--cluster", "main", "--service", "api", "--force-new-deployment")
	if code != 200 || m["executed"] != true || m["autoApproved"] != true {
		t.Fatalf("%d %v", code, m)
	}
	if calls := r.opCalls(); len(calls) != 1 || !strings.Contains(strings.Join(calls[0].argv, " "), "--region eu-west-1") {
		t.Fatalf("%+v", calls)
	}
}

func TestAWSResultadosDeEscritura(t *testing.T) {
	for _, c := range []struct {
		exit  int
		state string
	}{{254, "failed"}, {255, "indeterminate"}} {
		r := newAWSRig(t)
		r.result = func([]string) ([]byte, []byte, int, error) { return nil, []byte("error"), c.exit, nil }
		_, m := r.prepare("aws-qa", "--cluster", "main", "--service", "api", "--desired-count", "2")
		id := m["opId"].(string)
		_, body := r.approve(id)
		if !strings.Contains(body, `"state":"`+c.state+`"`) {
			t.Fatalf("salida %d: %s", c.exit, body)
		}
		if c.state != "indeterminate" {
			continue
		}
		// una indeterminada bloquea otra igual y solo se concilia declarándolo (AWS no permite verificarlo)
		if code, m := r.prepare("aws-qa", "--cluster", "main", "--service", "api", "--desired-count", "3"); code != 409 {
			t.Fatalf("no bloqueó otra escritura equivalente: %d %v", code, m)
		}
		code, body := r.adm("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "visto en la consola de ECS"})
		if code != 503 || !strings.Contains(body, "attest") {
			t.Fatalf("%d %s", code, body)
		}
		code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "visto en la consola de ECS", "attest": true})
		if code != 200 {
			t.Fatalf("%d %s", code, body)
		}
	}
}

func TestAWSExecuteExigeElMismoDestino(t *testing.T) {
	r := newAWSRig(t)
	_, m := r.prepare("aws-qa", "--cluster", "main", "--service", "api", "--desired-count", "2")
	id := m["opId"].(string)
	// la conexión cambia de rol de escritura tras preparar (reinicio con otro catálogo)
	changed := strings.Replace(awsConns, "ws-prueba-qa-write", "ws-otro-write", 1)
	conns, err := connections.Parse([]byte(changed))
	if err != nil {
		t.Fatal(err)
	}
	*r.srv.conns = *conns
	code, body := r.adm("GET", "/admin/v1/db-operations/"+id, nil)
	var v struct {
		PayloadSHA256 string `json:"payloadSHA256"`
	}
	_ = json.Unmarshal([]byte(body), &v)
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": v.PayloadSHA256})
	if code == 200 || !strings.Contains(body, "connection_changed") {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(r.opCalls()); n != 0 {
		t.Fatal("se ejecutó contra un destino distinto del aprobado")
	}
}

// La respuesta de una escritura llega al agente en el estado de la operación, salvo la de las que devuelven un secreto.
func TestAWSSalidaDeEscritura(t *testing.T) {
	const keyMaterial = "-----BEGIN RSA PRIVATE KEY-----FAKEFAKEFAKE"
	for _, c := range []struct {
		svc, op, stdout string
		want, wantNote  string
		absent          string
	}{
		{"ssm", "send-command", `{"Command":{"CommandId":"0b1c-fake","Status":"Pending"}}`, `"CommandId":"0b1c-fake"`, "", ""},
		{"ec2", "create-key-pair", `{"KeyName":"k","KeyMaterial":"` + keyMaterial + `"}`, "", "withheld", keyMaterial},
		// tachado por nombre de campo en una escritura cualquiera
		{"ecs", "update-service", `{"service":{"serviceName":"api","Password":"hunter2-fake-value"}}`, `[REDACTED]`, "redacted", "hunter2-fake-value"},
	} {
		r := newAWSRig(t)
		r.result = func([]string) ([]byte, []byte, int, error) { return []byte(c.stdout), nil, 0, nil }
		code, body := r.do("POST", "/v1/connections/aws-auto/aws/changes", map[string]any{"service": c.svc, "operation": c.op, "args": []string{"--x", "y"}})
		if code != 200 || !strings.Contains(body, `"executed":true`) {
			t.Fatalf("%s %s: %d %s", c.svc, c.op, code, body)
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(body), &m)
		code, status := r.do("GET", "/v1/connection-operations/"+m["opId"].(string), nil)
		if code != 200 {
			t.Fatalf("%d %s", code, status)
		}
		for _, b := range []string{body, status} {
			if c.want != "" && !strings.Contains(b, strings.ReplaceAll(c.want, `"`, `\"`)) {
				t.Errorf("%s %s: falta %s en %s", c.svc, c.op, c.want, b)
			}
			if c.wantNote != "" && !strings.Contains(b, `"outputNote":"`+c.wantNote+`"`) {
				t.Errorf("%s %s: falta la nota %s en %s", c.svc, c.op, c.wantNote, b)
			}
			if c.absent != "" && strings.Contains(b, c.absent) {
				t.Fatalf("%s %s: se devolvió el secreto: %s", c.svc, c.op, b)
			}
		}
		if c.absent != "" {
			files, _ := filepath.Glob(filepath.Join(r.opsDir, "*"))
			if len(files) == 0 {
				t.Fatal("el almacén está vacío")
			}
			for _, f := range files {
				if raw, _ := os.ReadFile(f); strings.Contains(string(raw), c.absent) {
					t.Fatalf("el secreto quedó en el almacén: %s", f)
				}
			}
		}
		r.noLeak(body, status)
	}
}

// Si la escritura falla, el agente ve el mensaje de la CLI.
func TestAWSErrorDeEscrituraSeDevuelve(t *testing.T) {
	r := newAWSRig(t)
	r.result = func([]string) ([]byte, []byte, int, error) {
		return nil, []byte("An error occurred (InvalidInstanceId) when calling the SendCommand operation"), 254, nil
	}
	_, body := r.do("POST", "/v1/connections/aws-auto/aws/changes", map[string]any{"service": "ssm", "operation": "send-command", "args": []string{"--x", "y"}})
	if !strings.Contains(body, `"state":"failed"`) || !strings.Contains(body, "InvalidInstanceId") {
		t.Fatalf("%s", body)
	}
}

// An indeterminate AWS write is checked in CloudTrail (session secex-<id>) with the read role: the operator sees the
// conclusion first (verify changes nothing) and reconciles without attesting; stating the opposite is refused.
func TestAWSIndeterminateCheckedInCloudTrail(t *testing.T) {
	r := newAWSRig(t)
	r.result = func([]string) ([]byte, []byte, int, error) { return nil, []byte("error"), 255, nil }
	_, m := r.prepare("aws-qa", "--cluster", "main", "--service", "api", "--desired-count", "2")
	id := m["opId"].(string)
	if _, body := r.approve(id); !strings.Contains(body, `"state":"indeterminate"`) {
		t.Fatal(body)
	}
	ev, _ := json.Marshal(map[string]any{"eventName": "UpdateService", "eventTime": "2026-12-07T01:42:01Z", "readOnly": false})
	r.result = func(argv []string) ([]byte, []byte, int, error) {
		if argv[0] != "cloudtrail" || !strings.Contains(strings.Join(argv, " "), "AttributeValue=secex-"+id) {
			return nil, []byte("unexpected call"), 255, nil
		}
		b, _ := json.Marshal(map[string]any{"Events": []map[string]string{{"CloudTrailEvent": string(ev)}}})
		return b, nil, 0, nil
	}
	code, body := r.adm("POST", "/admin/v1/db-operations/"+id+"/verify", nil)
	if code != 200 || !strings.Contains(body, `"state":"applied"`) || !strings.Contains(body, "UpdateService") {
		t.Fatalf("%d %s", code, body)
	}
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "not_applied", "evidence": "nothing in the console"})
	if code != 409 || !strings.Contains(body, "evidence_conflict") {
		t.Fatalf("%d %s", code, body)
	}
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/reconcile", map[string]any{"resolution": "applied", "evidence": "CloudTrail: UpdateService accepted"})
	if code != 200 || !strings.Contains(body, `"verification":"remote-verified"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/verify", nil); code != 409 {
		t.Fatalf("an operation already reconciled is not checked again: %d %s", code, body)
	}
}
