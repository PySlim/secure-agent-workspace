package ws

import (
	"reflect"
	"strings"
	"testing"
)

const goodManifest = `# comments are allowed
version: 1
project: acme
repos:
  - acme-org/acme-backend
connections:
  acme-qa:
    env: qa
    url: postgres://acme_readonly@acme.abc123.us-east-1.rds.amazonaws.com/acme
    write_user: acme_readwrite
    agent: write-auto
    migrations: approve
  billing-dev:
    env: dev
    url: postgresql://ro@127.0.0.1:5433/billing
    tls: disable
    agent: read
allowed_domains: [registry.npmjs.org, "*.pkg.dev"]
`

func TestParseManifest(t *testing.T) {
	m, conns, err := ParseManifest([]byte(goodManifest))
	if err != nil {
		t.Fatal(err)
	}
	if m.Project != "acme" || len(conns) != 2 {
		t.Fatalf("manifest: %+v %+v", m, conns)
	}
	qa := conns[0] // sorted by alias
	if qa.Alias != "acme-qa" || qa.Engine != "postgresql" || qa.Port != 5432 || qa.Database != "acme" || qa.ReadUser != "acme_readonly" ||
		qa.TLS != "verify-full" || qa.CA != "rds" || qa.Project != "acme" {
		t.Errorf("acme-qa: %+v", qa)
	}
	if want := []string{"test", "schemas", "tables", "columns", "query", "change", "auto", "migrate"}; !reflect.DeepEqual(qa.GrantOps(), want) {
		t.Errorf("ops: %v", qa.GrantOps())
	}
	dev := conns[1]
	if dev.Port != 5433 || dev.TLS != "disable" || dev.CA != "" || !reflect.DeepEqual(dev.GrantOps(), profileOps["read"]) {
		t.Errorf("billing-dev: %+v", dev)
	}
}

func TestParseManifestDefaultsCAToSystemOutsideRDS(t *testing.T) {
	_, conns, err := ParseManifest([]byte("version: 1\nproject: p1\nconnections:\n  p1-qa:\n    env: qa\n    url: postgres://ro@db.example.internal/app\n    agent: read\n"))
	if err != nil || conns[0].CA != "system" {
		t.Fatalf("%v %+v", err, conns)
	}
}

func TestParseManifestRejects(t *testing.T) {
	conn := func(body string) string {
		return "version: 1\nproject: p1\nconnections:\n  p1-qa:\n" + body
	}
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown key":           {conn("    env: qa\n    url: postgres://ro@h/app\n    agent: read\n    agnet: write\n"), "agnet"},
		"password in url":       {conn("    env: qa\n    url: postgres://ro:secret@h/app\n    agent: read\n"), "password"},
		"prod":                  {conn("    env: prod\n    url: postgres://ro@h/app\n    agent: read\n"), "prod"},
		"no env":                {conn("    url: postgres://ro@h/app\n    agent: read\n"), "env is required"},
		"write without user":    {conn("    env: qa\n    url: postgres://ro@h/app\n    agent: write\n"), "write_user"},
		"migrate without user":  {conn("    env: qa\n    url: postgres://ro@h/app\n    agent: read\n    migrations: auto\n"), "write_user"},
		"bad profile":           {conn("    env: qa\n    url: postgres://ro@h/app\n    agent: admin\n"), "agent"},
		"no user in url":        {conn("    env: qa\n    url: postgres://h/app\n    agent: read\n"), "read-only user"},
		"oracle url":            {conn("    env: qa\n    url: oracle://ro@h/svc\n    agent: read\n"), "scheme"},
		"query params":          {conn("    env: qa\n    url: postgres://ro@h/app?sslmode=disable\n    agent: read\n"), "query"},
		"tls disable remote":    {conn("    env: dev\n    url: postgres://ro@db.example.com/app\n    tls: disable\n    agent: read\n"), "loopback"},
		"tls disable qa":        {conn("    env: qa\n    url: postgres://ro@localhost/app\n    tls: disable\n    agent: read\n"), "loopback"},
		"bad ca":                {conn("    env: qa\n    url: postgres://ro@h/app\n    ca: /etc/ssl/x.pem\n    agent: read\n"), "ca"},
		"rds ca without region": {conn("    env: qa\n    url: postgres://ro@db.example.com/app\n    ca: rds\n    agent: read\n"), "regional RDS endpoint"},
		"bad alias":             {"version: 1\nproject: p1\nconnections:\n  P1_QA:\n    env: qa\n    url: postgres://ro@h/app\n    agent: read\n", "alias"},
		"version":               {"version: 2\nproject: p1\n", "version"},
		"project":               {"version: 1\nproject: Acme Corp\n", "project"},
		"two documents":         {"version: 1\nproject: p1\n---\nversion: 1\nproject: p2\n", "one YAML document"},
		"same database": {"version: 1\nproject: p1\nconnections:\n  a-qa:\n    env: qa\n    url: postgres://ro@h/app\n    agent: read\n" +
			"  b-qa:\n    env: qa\n    url: postgres://other@H:5432/app\n    agent: read\n", "same database"},
		"bad domain": {"version: 1\nproject: p1\nallowed_domains: [\"https://x.com\"]\n", "allowed_domains"},
		"bad repo":   {"version: 1\nproject: p1\nrepos: [\"git@github.com:a/b.git\"]\n", "repos"},
	} {
		_, _, err := ParseManifest([]byte(tc.yaml))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.want, err)
		}
	}
}

func TestIsRDSHost(t *testing.T) {
	for h, want := range map[string]bool{
		"x.abc.us-east-1.rds.amazonaws.com": true, "X.ABC.EU-WEST-1.RDS.AMAZONAWS.COM.": true,
		"rds.amazonaws.com.evil.com": false, "db.example.com": false, "x.abc.cn-north-1.rds.amazonaws.com.cn": false,
	} {
		if IsRDSHost(h) != want {
			t.Errorf("IsRDSHost(%q) != %v", h, want)
		}
	}
	for h, want := range map[string]string{
		"x.abc.us-east-1.rds.amazonaws.com": "us-east-1", "y.def.ap-southeast-2.rds.amazonaws.com": "ap-southeast-2",
		"proxy.rds.amazonaws.com": "", "x.abc.notaregion.rds.amazonaws.com": "",
	} {
		if got, ok := RDSRegion(h); got != want && (ok || want != "") {
			t.Errorf("RDSRegion(%q) = %q, %v; want %q", h, got, ok, want)
		}
	}
	c := Conn{Host: "x.abc.us-east-1.rds.amazonaws.com", CA: "rds"}
	if c.CAPath() != "/opt/secex/ca/rds/us-east-1.pem" {
		t.Errorf("CAPath: %s", c.CAPath())
	}
	if (Conn{CA: "system"}).CAPath() != "" {
		t.Error("system roots need no CA file")
	}
}
