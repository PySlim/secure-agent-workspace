package main

import (
	"strings"
	"testing"
)

// Aprobación automática de escrituras (pg.change.auto): se concede con el mismo flujo de propuestas, exige «change»,
// se advierte en la revisión, revocar «change» la retira y nunca aplica a producción.
func TestGrantAutoAprobacion(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "query")

	// auto sin change: se rechaza antes de pedir confirmación y sin tocar nada
	before := f.read("/etc/secure-executor/policy.json")
	prop, o, err := f.change("a0.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "auto")
	mustOK(t, o, err)
	cp, sha := changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(cp, sha)}}
	if out, err := f.applyChange(tm, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "auto requires change") {
		t.Fatalf("debía rechazarse: %v\n%s", err, out)
	}
	if len(tm.prompts) != 0 || f.read("/etc/secure-executor/policy.json") != before {
		t.Fatal("no debe pedir confirmación ni cambiar la política")
	}

	// change + auto en la misma propuesta: la revisión lo advierte
	prop, o, err = f.change("a1.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change,auto")
	mustOK(t, o, err)
	cp, sha = changeSha(f, prop)
	tm = &fakeTerm{answers: []string{phraseOf(cp, sha)}}
	out, err := f.applyChange(tm, "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "WITHOUT HUMAN APPROVAL") {
		t.Errorf("la revisión debe advertir la ejecución sin aprobación:\n%s", tm.log.String())
	}
	got := strings.Join(f.cgOf()["claude-worker→pg-dev"], ",")
	if !strings.Contains(got, "pg.change.prepare") || !strings.Contains(got, "pg.change.auto") {
		t.Fatalf("permisos: %s", got)
	}
	if ap := f.cgOf()["root→pg-dev"]; len(ap) != 1 || ap[0] != "operations.approve" {
		t.Errorf("el aprobador conserva operations.approve (conciliación de indeterminadas): %v", ap)
	}

	// revocar change retira también auto (y la aprobación, porque ya nadie escribe)
	f.doChange("revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "change")
	got = strings.Join(f.cgOf()["claude-worker→pg-dev"], ",")
	if strings.Contains(got, "pg.change") || !strings.Contains(got, "pg.query") {
		t.Fatalf("revocar change debe retirar también auto: %s", got)
	}
	if _, ok := f.cgOf()["root→pg-dev"]; ok {
		t.Error("sin escrituras no debe quedar aprobación")
	}

	// producción: nunca
	mustOK(t, "", func() error {
		_, e := f.ctl("connection", "add", "--alias", "pg-prod", "--engine", "postgresql", "--project", "demo", "--env", "prod", "--host", "p.example.test", "--port", "5432", "--database", "app", "--read-user", "ro", "--read-password-file", f.src2("ppw", pwRead))
		return e
	}())
	prop, o, err = f.change("a2.json", "grant", "--alias", "pg-prod", "--identity", "claude-worker", "--ops", "change,auto")
	mustOK(t, o, err)
	cp, sha = changeSha(f, prop)
	if out, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(cp, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("producción debía rechazarse: %v\n%s", err, out)
	}
}

func TestGrantMigraciones(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	// migrate-auto sin migrate: rechazo
	prop, o, err := f.change("m0.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "migrate-auto")
	mustOK(t, o, err)
	cp, sha := changeSha(f, prop)
	if out, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(cp, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), "migrate-auto requires migrate") {
		t.Fatalf("%v\n%s", err, out)
	}
	prop, o, err = f.change("m1.json", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "migrate,migrate-auto")
	mustOK(t, o, err)
	cp, sha = changeSha(f, prop)
	tm := &fakeTerm{answers: []string{phraseOf(cp, sha)}}
	out, err := f.applyChange(tm, "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "MIGRATIONS that claude-worker prepares") || !strings.Contains(tm.log.String(), "rw_user") {
		t.Errorf("la revisión debe advertir las migraciones automáticas y el rol:\n%s", tm.log.String())
	}
	got := strings.Join(f.cgOf()["claude-worker→pg-dev"], ",")
	if !strings.Contains(got, "pg.migrate.prepare") || !strings.Contains(got, "pg.migrate.auto") {
		t.Fatal(got)
	}
	if ap := f.cgOf()["root→pg-dev"]; len(ap) != 1 {
		t.Errorf("el aprobador recibe operations.approve: %v", ap)
	}
	f.doChange("revoke", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "migrate")
	if got := strings.Join(f.cgOf()["claude-worker→pg-dev"], ","); strings.Contains(got, "pg.migrate") {
		t.Fatalf("revocar migrate retira migrate-auto: %s", got)
	}
}
