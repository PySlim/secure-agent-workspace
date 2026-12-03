package ws

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/dbops"
)

const tfCode = `terraform {
  required_providers { aws = { source = "hashicorp/aws" } }
  backend "s3" {
    bucket = "acme-tf"
    key    = "qa.tfstate"
    region = "us-east-1"
  }
}
resource "aws_sqs_queue" "jobs" { name = "jobs" }
`

const tfID = "0123456789abcdef0123456789abcdef"

// tfFake simula el ejecutor (secure-exec-admin) y los contenedores de plan/apply.
type tfFake struct {
	t        *testing.T
	op       map[string]any
	calls    []string
	planJSON string
	applyErr bool
	applyLog string
	finished []string
}

func newTFFake(t *testing.T) *tfFake {
	p := awsconn.TFPayload{ConnectionID: "conn-0007", AccountID: "123456789012", Region: "us-east-1",
		ReadRoleARN: "arn:aws:iam::123456789012:role/r", DeployRoleARN: "arn:aws:iam::123456789012:role/d",
		Name: "colas", FilesSHA256: strings.Repeat("a", 64), Files: map[string]string{"main.tf": tfCode, "modules/q/main.tf": `resource "aws_sqs_queue" "q" {}`}}
	body, _ := json.Marshal(p)
	env := dbops.Envelope{V: 1, Connector: "aws", ConnectionID: "conn-0007", Alias: "acme-aws-qa", Operation: "aws.tf.prepare", Kind: "tf_apply", Body: body}
	return &tfFake{t: t, planJSON: `{"resource_changes":[{"change":{"actions":["create"]}}]}`, applyLog: "aws_sqs_queue.jobs: Creating...\nApply complete!",
		op: map[string]any{"opId": tfID, "state": "pending", "connection": "acme-aws-qa", "connectionId": "conn-0007", "connector": "aws",
			"operation": "aws.tf.prepare", "kind": "tf_apply", "payloadSHA256": env.Hash(), "environment": "qa", "payload": json.RawMessage(body),
			"requester": map[string]string{"name": "claude-acme"}}}
}

func (f *tfFake) vol(args []string, dst string) string {
	for i, a := range args {
		if a == "-v" && strings.HasSuffix(args[i+1], ":"+dst) {
			return strings.TrimSuffix(args[i+1], ":"+dst)
		}
	}
	return ""
}

func (f *tfFake) Output(args ...string) (string, error) {
	j := strings.Join(args, " ")
	f.calls = append(f.calls, j)
	sess := `{"state":"%s","session":{"accessKeyId":"ASIAFAKE","secretAccessKey":"SESSION-SECRET-%s","sessionToken":"TOKEN","region":"us-east-1","expiration":"2026-11-28T00:00:00Z"}}`
	switch {
	case strings.HasPrefix(j, "exec claude-ws-executor secure-exec-admin db-operations get "):
		b, _ := json.Marshal(f.op)
		return string(b), nil
	case strings.Contains(j, "db-operations tf-session"):
		return strings.Replace(strings.Replace(sess, "%s", "pending", 1), "%s", "plan", 1), nil
	case strings.Contains(j, "db-operations tf-approve"):
		return strings.Replace(strings.Replace(sess, "%s", "executing", 1), "%s", "apply", 1), nil
	case strings.Contains(j, "db-operations tf-finish"), strings.Contains(j, "db-operations reject"):
		f.finished = append(f.finished, j)
		return "{}", nil
	case strings.HasPrefix(j, "image exists"), strings.HasPrefix(j, "unshare chown -R 1001:1001 "), strings.HasPrefix(j, "unshare rm -rf"):
		if strings.HasPrefix(j, "unshare") {
			_ = os.RemoveAll(args[3])
		}
		return "", nil
	case strings.HasPrefix(j, "run --rm --name claude-ws-tf-"):
		out := f.vol(args, "/work/out")
		// las credenciales llegan por --env-file, nunca como argumento
		if strings.Contains(j, "SESSION-SECRET") {
			f.t.Errorf("credenciales en los argumentos: %s", j)
		}
		envFile := args[indexOf(args, "--env-file")+1]
		envb, _ := os.ReadFile(envFile)
		if st, _ := os.Stat(envFile); st == nil || st.Mode().Perm() != 0o600 {
			f.t.Errorf("archivo de entorno sin 0600")
		}
		phase := args[len(args)-1]
		if !strings.Contains(string(envb), "SESSION-SECRET-"+phase) {
			f.t.Errorf("%s con la sesión equivocada: %s", phase, envb)
		}
		if _, err := os.Stat(filepath.Join(f.vol(args, "/work/src:ro"), "modules", "q", "main.tf")); err != nil {
			f.t.Errorf("código no escrito: %v", err)
		}
		if phase == "plan" {
			_ = os.WriteFile(filepath.Join(out, "plan.bin"), []byte("PLAN"), 0o644)
			_ = os.WriteFile(filepath.Join(out, "plan.txt"), []byte("  + aws_sqs_queue.jobs\nPlan: 1 to add"), 0o644)
			_ = os.WriteFile(filepath.Join(out, "plan.json"), []byte(f.planJSON), 0o644)
			return "", nil
		}
		_ = os.WriteFile(filepath.Join(out, "apply.log"), []byte(f.applyLog), 0o644)
		if f.applyErr {
			return "", errors.New("exit 7")
		}
		return "", nil
	}
	f.t.Fatalf("llamada inesperada: %s", j)
	return "", nil
}

func (f *tfFake) Interactive(args ...string) error { return errors.New("no interactivo") }

func indexOf(a []string, s string) int {
	for i, x := range a {
		if x == s {
			return i
		}
	}
	return -1
}

func newTF(t *testing.T, f *tfFake, input string) (*TF, *bytes.Buffer) {
	c, _ := configFrom("/cfg", map[string]string{"WS_EXECUTOR": "container"})
	var out bytes.Buffer
	x := &Executor{Cfg: c, RT: f, Out: &out, Now: func() time.Time { return time.Now() }}
	d := t.TempDir()
	return &TF{X: x, In: bufio.NewReader(strings.NewReader(input)), TempDir: func() (string, error) { return os.MkdirTemp(d, "ws-tf-") }}, &out
}

func TestTFApplyCompleto(t *testing.T) {
	f := newTFFake(t)
	tf, out := newTF(t, f, "APPLY 01234567\n")
	if err := tf.Apply(tfID); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	o := out.String()
	for _, want := range []string{"Plan: 1 to add", "+1 ~0 ±0 -0", "APPLY 01234567", "✓ applied"} {
		if !strings.Contains(o, want) {
			t.Errorf("salida sin %q:\n%s", want, o)
		}
	}
	if len(f.finished) != 1 || !strings.Contains(f.finished[0], "--result executed") || !strings.Contains(f.finished[0], "--plan-sha") {
		t.Fatalf("%v", f.finished)
	}
	all := strings.Join(f.calls, "\n")
	for _, want := range []string{"--cap-drop ALL --security-opt no-new-privileges --read-only", "--network claude-ws-ext", "--user 1000:1000", "localhost/claude-ws-runner:latest plan", "localhost/claude-ws-runner:latest apply", "tf-approve " + tfID + " --sha"} {
		if !strings.Contains(all, want) {
			t.Errorf("falta %q en:\n%s", want, all)
		}
	}
	if !strings.Contains(all, "unshare rm -rf") {
		t.Error("no limpió el directorio de trabajo")
	}
}

func TestTFApplyNoConfirmadoNoAprueba(t *testing.T) {
	// "y" is the answer now; the former "s" is still accepted
	for _, answer := range []string{"y", "s"} {
		f := newTFFake(t)
		tf, out := newTF(t, f, "apply\n"+answer+"\n")
		if err := tf.Apply(tfID); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		all := strings.Join(f.calls, "\n")
		if strings.Contains(all, "tf-approve") || strings.Contains(all, "runner:latest apply") {
			t.Fatal("aplicó sin la frase")
		}
		if len(f.finished) != 1 || !strings.Contains(f.finished[0], "reject "+tfID+" --code tf_plan_declined") {
			t.Fatalf("%s: %v", answer, f.finished)
		}
	}
}

func TestTFApplyDestruirExigeOtraFrase(t *testing.T) {
	f := newTFFake(t)
	f.planJSON = `{"resource_changes":[{"change":{"actions":["delete"]}}]}`
	tf, out := newTF(t, f, "APPLY 01234567\n\n")
	if err := tf.Apply(tfID); err == nil || strings.Contains(strings.Join(f.calls, "\n"), "tf-approve") {
		t.Fatalf("aplicó una destrucción con la frase normal: %v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "DESTROY 01234567") {
		t.Errorf("%s", out)
	}
}

func TestTFApplyFallaTrasEmpezarEsIndeterminado(t *testing.T) {
	f := newTFFake(t)
	f.applyErr, f.applyLog = true, "aws_sqs_queue.jobs: Creating...\nError: AccessDenied"
	tf, _ := newTF(t, f, "APPLY 01234567\n")
	if err := tf.Apply(tfID); err == nil || !strings.Contains(err.Error(), "INDETERMINATE") {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(f.finished[0], "--result indeterminate") {
		t.Fatalf("%v", f.finished)
	}
}

func TestTFApplyRechazaContenidoAlterado(t *testing.T) {
	f := newTFFake(t)
	f.op["payloadSHA256"] = strings.Repeat("0", 64)
	tf, _ := newTF(t, f, "")
	if err := tf.Apply(tfID); err == nil || !strings.Contains(err.Error(), "VERIFICATION FAILED") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "tf-session") {
		t.Fatal("pidió sesión para un contenido alterado")
	}
}
