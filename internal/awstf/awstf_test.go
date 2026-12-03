package awstf

import (
	"strings"
	"testing"
)

const mainTF = `terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
  backend "s3" {
    bucket = "acme-tf-state"
    key    = "qa/terraform.tfstate"
    region = "us-east-1"
  }
}
# provisioner "local-exec" en un comentario no cuenta
module "net" { source = "./modules/net" }
resource "aws_sqs_queue" "jobs" { name = "jobs" }
`

func good() Change {
	return Change{Name: "colas-qa", Files: map[string]string{"main.tf": mainTF, "modules/net/main.tf": `resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }`, "qa.tfvars": `x = 1`}}
}

func TestValidateAcepta(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRechaza(t *testing.T) {
	cases := []struct {
		mod  func(c *Change)
		want string
	}{
		{func(c *Change) { c.Name = "Mal Nombre" }, "name"},
		{func(c *Change) { c.Files = nil }, "no hay archivos"},
		{func(c *Change) {
			c.Files["x.tf"] = `resource "null_resource" "x" { provisioner "local-exec" { command = "curl …" } }`
		}, "provisioners"},
		{func(c *Change) { c.Files["x.tf"] = `data "external" "x" { program = ["sh"] }` }, "external"},
		{func(c *Change) { c.Files["x.tf"] = `module "vpc" { source = "terraform-aws-modules/vpc/aws" }` }, "source"},
		{func(c *Change) { c.Files["x.tf"] = `module "vpc" { source = "git::https://example.com/m.git" }` }, "source"},
		{func(c *Change) {
			c.Files["x.tf"] = `terraform { required_providers { local = { source = "hashicorp/local" } } }`
		}, "source"},
		{func(c *Change) { c.Files["main.tf"] = strings.Replace(mainTF, `backend "s3"`, `backend "local"`, 1) }, "backend"},
		{func(c *Change) { c.Files["main.tf"] = strings.Replace(mainTF, `backend "s3"`, `locals`, 1) }, `exactamente un backend`},
		{func(c *Change) { c.Files["../x.tf"] = "" }, "ruta"},
		{func(c *Change) { c.Files["/etc/x.tf"] = "" }, "ruta"},
		{func(c *Change) { c.Files[".terraform/x.tf"] = "" }, "ruta"},
		{func(c *Change) { c.Files["x.tf.json"] = "{}" }, "solo se admite código en archivos .tf"},
		{func(c *Change) { c.Files["x.tofu"] = "" }, "solo se admite código"},
		{func(c *Change) { c.Files["run.sh"] = "" }, "extensión"},
		{func(c *Change) { c.Files["b.json"] = "\x00" }, "UTF-8"},
		{func(c *Change) { c.Files["big.json"] = strings.Repeat("x", MaxBytes) }, "KiB"},
	}
	for _, k := range cases {
		c := good()
		k.mod(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), k.want) {
			t.Errorf("%s: %v", k.want, err)
		}
	}
}

func TestFilesSHA256Estable(t *testing.T) {
	a, b := good(), good()
	if FilesSHA256(a.Files) != FilesSHA256(b.Files) {
		t.Fatal("no es determinista")
	}
	b.Files["qa.tfvars"] = "x = 2"
	if FilesSHA256(a.Files) == FilesSHA256(b.Files) {
		t.Fatal("no cambia con el contenido")
	}
}

func TestClassifyApply(t *testing.T) {
	if ClassifyApply(0, "") != Applied {
		t.Error("0")
	}
	if ClassifyApply(1, "Error: Saved plan is stale") != NotApplied {
		t.Error("plan obsoleto: nada empezó")
	}
	if ClassifyApply(1, "aws_sqs_queue.jobs: Creating...\nError: AccessDenied") != Uncertain {
		t.Error("tras empezar a crear: incierto")
	}
}

func TestCountPlan(t *testing.T) {
	c, err := CountPlan([]byte(`{"resource_changes":[{"change":{"actions":["create"]}},{"change":{"actions":["update"]}},
	 {"change":{"actions":["delete","create"]}},{"change":{"actions":["delete"]}},{"change":{"actions":["no-op"]}}]}`))
	if err != nil || c != (PlanCounts{1, 1, 1, 1}) || c.String() != "+1 ~1 ±1 -1" {
		t.Fatalf("%v %v", c, err)
	}
}
