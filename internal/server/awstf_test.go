package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const tfMain = `terraform {
  required_providers { aws = { source = "hashicorp/aws" } }
  backend "s3" {
    bucket = "prueba-tf"
    key    = "qa.tfstate"
    region = "us-east-1"
  }
}
resource "aws_sqs_queue" "jobs" { name = "jobs" }
`

func (r *awsRig) tfPrepare(files map[string]string) (int, map[string]any) {
	r.t.Helper()
	code, body := r.do("POST", "/v1/connections/aws-qa/aws/tf", map[string]any{"name": "colas", "files": files})
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	if m == nil {
		m = map[string]any{"raw": body}
	}
	return code, m
}

func TestTerraformFlujoCompleto(t *testing.T) {
	r := newAWSRig(t)
	code, m := r.tfPrepare(map[string]string{"main.tf": tfMain})
	if code != 202 || m["state"] != "pending" || !strings.Contains(m["message"].(string), "ws tf apply") {
		t.Fatalf("%d %v", code, m)
	}
	if len(r.calls) != 0 {
		t.Fatal("preparar tocó AWS")
	}
	id := m["opId"].(string)
	if exp, _ := time.Parse(time.RFC3339Nano, m["expiresAt"].(string)); time.Until(exp) < 23*time.Hour {
		t.Fatalf("un cambio de Terraform debe esperar 24 h: expira %v", m["expiresAt"])
	}
	// el operador ve el código completo y la revisión
	code, body := r.adm("GET", "/admin/v1/db-operations/"+id, nil)
	if code != 200 || !strings.Contains(body, `"deployRole":"arn:aws:iam::123456789012:role/ws-prueba-qa-deploy"`) || !strings.Contains(body, "aws_sqs_queue") {
		t.Fatalf("%d %s", code, body)
	}
	var v struct {
		PayloadSHA256 string `json:"payloadSHA256"`
	}
	_ = json.Unmarshal([]byte(body), &v)
	// sesión de plan: rol de lectura, la operación sigue pendiente
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/tf-session", map[string]string{})
	if code != 200 || !strings.Contains(body, `"phase":"plan"`) || !strings.Contains(body, awsSess) {
		t.Fatalf("%d %s", code, body)
	}
	if got := r.assumedRoles(); got != "arn:aws:iam::123456789012:role/ws-prueba-qa-read@secex-plan-"+id {
		t.Fatalf("rol del plan: %s", got)
	}
	// el apply no se ejecuta en el demonio: aprobar entrega la sesión de despliegue y deja la operación en ejecución
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": v.PayloadSHA256})
	if code != 200 || !strings.Contains(body, `"state":"executing"`) || !strings.Contains(body, `"phase":"apply"`) {
		t.Fatalf("%d %s", code, body)
	}
	if !strings.Contains(r.assumedRoles(), "ws-prueba-qa-deploy@secex-"+id) || len(r.opCalls()) != 0 {
		t.Fatalf("despliegue: %s / %d llamadas", r.assumedRoles(), len(r.opCalls()))
	}
	// la sesión de plan ya no se entrega (no está pendiente)
	if code, _ := r.adm("POST", "/admin/v1/db-operations/"+id+"/tf-session", map[string]string{}); code != 409 {
		t.Fatalf("sesión de plan tras aprobar: %d", code)
	}
	// resultado informado por el operador
	code, body = r.adm("POST", "/admin/v1/db-operations/"+id+"/tf-finish", map[string]any{"result": "executed", "planSHA256": strings.Repeat("ab", 32), "detail": "+1 ~0 ±0 -0", "durationMs": 1200})
	if code != 200 || !strings.Contains(body, `"state":"executed"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := r.adm("POST", "/admin/v1/db-operations/"+id+"/tf-finish", map[string]any{"result": "executed"}); code != 409 {
		t.Fatal("se cerró dos veces")
	}
	// el agente ve el resultado; nunca las credenciales
	code, body = r.do("GET", "/v1/connection-operations/"+id, nil)
	if code != 200 || !strings.Contains(body, `"state":"executed"`) {
		t.Fatalf("%d %s", code, body)
	}
	r.noLeak(body)
}

func TestTerraformRechazos(t *testing.T) {
	r := newAWSRig(t)
	for _, c := range []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"main.tf": tfMain + `resource "null_resource" "x" { provisioner "local-exec" { command = "id" } }`}, "provisioners"},
		{map[string]string{"main.tf": strings.Replace(tfMain, `backend "s3"`, `backend "local"`, 1)}, "backend"},
		{map[string]string{"main.tf": tfMain, "x.tf.json": "{}"}, "solo se admite código"},
	} {
		code, m := r.tfPrepare(c.files)
		if code != 400 || !strings.Contains(m["raw"].(string), c.want) {
			t.Errorf("%s: %d %v", c.want, code, m)
		}
	}
	// conexión sin rol de despliegue
	code, body := r.do("POST", "/v1/connections/aws-auto/aws/tf", map[string]any{"name": "x", "files": map[string]string{"main.tf": tfMain}})
	if code != 403 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestTerraformRechazoTrasElPlan(t *testing.T) {
	r := newAWSRig(t)
	_, m := r.tfPrepare(map[string]string{"main.tf": tfMain})
	id := m["opId"].(string)
	code, body := r.adm("POST", "/admin/v1/db-operations/"+id+"/reject", map[string]string{"code": "tf_plan_declined"})
	if code != 200 || !strings.Contains(body, `"errorCode":"tf_plan_declined"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := r.adm("POST", "/admin/v1/db-operations/"+id+"/reject", map[string]string{"code": "inventado"}); code != 400 {
		t.Fatalf("código de rechazo libre: %d", code)
	}
}

func TestTerraformApplyIncierto(t *testing.T) {
	r := newAWSRig(t)
	_, m := r.tfPrepare(map[string]string{"main.tf": tfMain})
	id := m["opId"].(string)
	_, body := r.adm("GET", "/admin/v1/db-operations/"+id, nil)
	var v struct {
		PayloadSHA256 string `json:"payloadSHA256"`
	}
	_ = json.Unmarshal([]byte(body), &v)
	if code, body := r.adm("POST", "/admin/v1/db-operations/"+id+"/approve", map[string]string{"payloadSHA256": v.PayloadSHA256}); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	code, body := r.adm("POST", "/admin/v1/db-operations/"+id+"/tf-finish", map[string]any{"result": "indeterminate", "detail": "falló tras crear recursos"})
	if code != 200 || !strings.Contains(body, `"state":"indeterminate"`) {
		t.Fatalf("%d %s", code, body)
	}
	// otro cambio con el mismo nombre queda bloqueado hasta conciliar
	if code, m := r.tfPrepare(map[string]string{"main.tf": tfMain}); code != 409 {
		t.Fatalf("%d %v", code, m)
	}
}
