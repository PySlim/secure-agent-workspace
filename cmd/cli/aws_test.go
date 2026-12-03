package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestAWSArgsSeparaOpcionesDeLaLlamada(t *testing.T) {
	opts, svc, op, args := awsArgs([]string{"--connection", "aws-qa", "--output=r.json", "logs", "filter-log-events", "--log-group-name", "/ecs/api", "--max-items", "5"}, "connection", "output")
	if opts["connection"] != "aws-qa" || opts["output"] != "r.json" || svc != "logs" || op != "filter-log-events" || strings.Join(args, " ") != "--log-group-name /ecs/api --max-items 5" {
		t.Fatalf("%v %s %s %v", opts, svc, op, args)
	}
	// «--» separa explícitamente
	_, svc, op, args = awsArgs([]string{"--connection", "x", "--", "sts", "get-caller-identity"}, "connection")
	if svc != "sts" || op != "get-caller-identity" || len(args) != 0 {
		t.Fatalf("%s %s %v", svc, op, args)
	}
}

func TestTFFilesLeeSoloCodigo(t *testing.T) {
	d := t.TempDir()
	w := func(p, c string) {
		full := d + "/" + p
		_ = os.MkdirAll(filepath.Dir(full), 0700)
		if err := os.WriteFile(full, []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w("main.tf", "x")
	w("qa.tfvars", "y")
	w("modules/net/main.tf", "z")
	w(".terraform/providers/x.tf", "no")
	w("terraform.tfstate", "no")
	w(".terraform.lock.hcl", "no")
	w("README.md", "no")
	_ = os.Symlink(d+"/main.tf", d+"/link.tf")
	files, err := tfFiles(d)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for p := range files {
		got = append(got, p)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "main.tf,modules/net/main.tf,qa.tfvars" {
		t.Fatalf("%v", got)
	}
}
