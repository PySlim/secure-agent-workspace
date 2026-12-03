package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// connection.remove: catalog, grants, drop-in and material go in one reviewed change; operations in flight block it.

func TestConnectionRemoveDropsCatalogGrantsDropinAndMaterial(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.setupConn("pg-qa", "--database", "app2")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,query,change,auto")
	f.doChange("grant", "--alias", "pg-qa", "--identity", "claude-worker", "--ops", "query")
	f.doChange("enable", "--alias", "pg-dev")
	nm := connNamesFor("pg-dev")
	dropin := pathDropinDir + "/" + managedDropin
	for _, p := range []string{credDir + "/" + nm.read, credDir + "/" + nm.write} {
		if !f.has(p) {
			t.Fatalf("setup: falta %s", p)
		}
	}
	if !strings.Contains(f.read(dropin), nm.read) {
		t.Fatalf("setup: el drop-in no carga %s:\n%s", nm.read, f.read(dropin))
	}
	backupsBefore := (f.lsCount("/var/backups/secure-executor"))

	out := f.doChange("remove", "--alias", "pg-dev")
	if !strings.Contains(out, "material of pg-dev deleted") {
		t.Errorf("salida:\n%s", out)
	}
	if strings.Contains(f.read(pathConns), `"pg-dev"`) || !strings.Contains(f.read(pathConns), `"pg-qa"`) {
		t.Errorf("catálogo:\n%s", f.read(pathConns))
	}
	pol := f.read(pathPolicy)
	if strings.Contains(pol, `"pg-dev"`) {
		t.Errorf("quedaron permisos sobre pg-dev (agente o aprobador):\n%s", pol)
	}
	if !strings.Contains(pol, `"pg-qa"`) {
		t.Error("se tocaron los permisos de otra conexión")
	}
	if d := f.read(dropin); strings.Contains(d, nm.read) || strings.Contains(d, nm.write) {
		t.Errorf("el drop-in sigue cargando credenciales de pg-dev:\n%s", d)
	}
	for _, p := range []string{credDir + "/" + nm.read, credDir + "/" + nm.write} {
		if f.has(p) {
			t.Errorf("no se borró %s", p)
		}
	}
	if !f.has(credDir + "/" + connNamesFor("pg-qa").read) {
		t.Error("se borró material de otra conexión")
	}
	if (f.lsCount("/var/backups/secure-executor")) <= backupsBefore {
		t.Error("no se creó respaldo antes de eliminar")
	}
	if got := outcomes(f.auditLines()); !strings.HasSuffix(got, "started,applied") {
		t.Errorf("auditoría: %s", got)
	}
	noSecrets(t, "auditoría", f.auditLog())

	// removing it again: the alias no longer exists
	prop, o, err := f.change("again.json", "remove", "--alias", "pg-dev")
	mustOK(t, o, err)
	c, sha := changeSha(f, prop)
	if _, err := f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop); err == nil || !strings.Contains(err.Error(), `connection "pg-dev" does not exist`) {
		t.Errorf("segunda eliminación: %v", err)
	}
}

func TestConnectionRemoveLastConnectionLeavesValidCatalog(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	f.doChange("remove", "--alias", "pg-dev")
	if f.has(pathConns) {
		t.Errorf("sin conexiones, el catálogo debía desaparecer:\n%s", f.read(pathConns))
	}
	if d := f.read(pathDropinDir + "/" + managedDropin); strings.Contains(d, "connections.json") || strings.Contains(d, "db_pg_dev") {
		t.Errorf("el drop-in sigue cargando el catálogo o credenciales retiradas:\n%s", d)
	}
	// the alias can be registered again from scratch (the recovery that was impossible before)
	f.setupConn("pg-dev")
	if !strings.Contains(f.read(pathConns), `"pg-dev"`) {
		t.Error("no se pudo volver a dar de alta el alias")
	}
}

func TestConnectionRemoveBlockedByOperationsInFlight(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		expiresIn   time.Duration
		reconciled  bool
		blocks      bool
	}{
		{"pendiente vigente", "pending", time.Hour, false, true},
		{"en ejecución", "executing", time.Hour, false, true},
		{"indeterminada sin conciliar", "indeterminate", 0, false, true},
		{"indeterminada conciliada", "indeterminate", 0, true, false},
		{"pendiente caducada", "pending", -time.Hour, false, false},
		{"ejecutada", "executed", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t, "")
			f.base()
			f.setupConn("pg-dev", "--write-user", "rw_user")
			f.addDBOp(hex32(1), tc.state, f.clock.Add(tc.expiresIn), tc.reconciled)
			before := f.read(pathConns)
			prop, o, err := f.change("r.json", "remove", "--alias", "pg-dev")
			mustOK(t, o, err)
			c, sha := changeSha(f, prop)
			_, err = f.applyChange(&fakeTerm{answers: []string{phraseOf(c, sha)}}, "--proposal", prop)
			if tc.blocks {
				if err == nil || !strings.Contains(err.Error(), "database operations still open") {
					t.Fatalf("debía bloquear: %v", err)
				}
				if f.read(pathConns) != before {
					t.Error("el bloqueo cambió el catálogo")
				}
				if !f.has(credDir + "/" + connNamesFor("pg-dev").read) {
					t.Error("el bloqueo borró material")
				}
				return
			}
			if err != nil {
				t.Fatalf("no debía bloquear: %v", err)
			}
		})
	}
}

func TestConnectionRemoveIgnoresOtherConnectionsOperations(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")                      // conn-0001: the fixture's pending operation belongs to it
	f.setupConn("pg-qa", "--database", "app2") // conn-0002
	f.addDBOp(hex32(1), "pending", f.clock.Add(time.Hour), false)
	f.doChange("remove", "--alias", "pg-qa")
	if strings.Contains(f.read(pathConns), `"pg-qa"`) {
		t.Error("pg-qa debía eliminarse: la operación pendiente es de otra conexión")
	}
}

func TestConnectionRemoveWrongPhraseChangesNothing(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev")
	before := f.state()
	prop, o, err := f.change("r.json", "remove", "--alias", "pg-dev")
	mustOK(t, o, err)
	if _, err := f.applyChange(&fakeTerm{answers: []string{"APPLY otra cosa"}}, "--proposal", prop); err == nil {
		t.Fatal("una frase incorrecta debía cancelar")
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		// the audit log may record the cancellation; nothing else may change
		for _, p := range d {
			if !strings.Contains(p, auditFile) {
				t.Errorf("cambió %s", p)
			}
		}
	}
}

func (f *fx) lsCount(sys string) int {
	ents, _ := os.ReadDir(f.p(sys))
	return len(ents)
}

func TestConnectionListJSON(t *testing.T) {
	f := newFx(t, "")
	f.base()
	out, err := f.ctlX("", nil, "connection", "list", "--json")
	mustOK(t, out, err)
	var empty connListDoc
	if err := json.Unmarshal([]byte(out), &empty); err != nil || empty.Format != connListFormat || len(empty.Connections) != 0 {
		t.Fatalf("sin catálogo: %v\n%s", err, out)
	}
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,query,change,auto")
	out, err = f.ctlX("", nil, "connection", "list", "--json")
	mustOK(t, out, err)
	var doc connListDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("JSON: %v\n%s", err, out)
	}
	if len(doc.Identities) == 0 || doc.Identities[0].Name == "" {
		t.Errorf("identities missing: %+v", doc.Identities)
	}
	if doc.PolicyVersion != 2 || len(doc.Connections) != 1 {
		t.Fatalf("doc: %+v", doc)
	}
	c := doc.Connections[0]
	if c.Alias != "pg-dev" || !c.CanWrite || c.Enabled || c.Database != "app" || len(c.Problems) != 0 || c.ReadUser != "ro_user" || c.WriteUser != "rw_user" || c.TLSCA {
		t.Errorf("conexión: %+v", c)
	}
	var agent *connListGrant
	for i := range c.Grants {
		if c.Grants[i].Identity == "claude-worker" {
			agent = &c.Grants[i]
		}
	}
	if agent == nil || !hasOp(agent.Operations, "pg.change.auto") || !hasOp(agent.Operations, "pg.query") {
		t.Errorf("permisos: %+v", c.Grants)
	}
	noSecrets(t, "connection list --json", out)
}

// ---------- --confirm yes-no ----------

func (f *fx) applyYesNo(answer string, args ...string) (string, error) {
	f.t.Helper()
	prop, o, err := f.change("yn.json", args...)
	mustOK(f.t, o, err)
	tm := &fakeTerm{answers: []string{answer}}
	return f.ctlX("", asRoot(tm), "--confirm", "yes-no", "change", "apply", "--proposal", prop)
}

func TestConfirmYesNoForOrdinaryChanges(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	for _, no := range []string{"", "n", "no", "APPLY algo"} {
		if _, err := f.applyYesNo(no, "migrate-v2"); err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Fatalf("answer %q must cancel: %v", no, err)
		}
	}
	out, err := f.applyYesNo("s", "migrate-v2")
	mustOK(t, out, err)
	out, err = f.applyYesNo("Sí", "grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,query,change")
	mustOK(t, out, err)
	out, err = f.applyYesNo("y", "enable", "--alias", "pg-dev")
	mustOK(t, out, err)
	if !strings.Contains(f.read(pathConns), `"enabled": true`) || !strings.Contains(f.read(pathPolicy), "pg.change.prepare") {
		t.Error("the confirmed changes were not applied")
	}
}

func TestConfirmYesNoStillRequiresPhraseForEscalations(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.doChange("migrate-v2")
	f.doChange("grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "test,query,change")
	for _, args := range [][]string{
		{"grant", "--alias", "pg-dev", "--identity", "claude-worker", "--ops", "auto"},
		{"remove", "--alias", "pg-dev"},
	} {
		before := f.state()
		if _, err := f.applyYesNo("s", args...); err == nil || !strings.Contains(err.Error(), "wrong confirmation") {
			t.Fatalf("%v: a yes must not be enough: %v", args, err)
		}
		for _, p := range diffState(before, f.state()) {
			if !strings.Contains(p, auditFile) {
				t.Errorf("%v: changed %s", args, p)
			}
		}
		// the full phrase works
		prop, o, err := f.change("ph.json", args...)
		mustOK(t, o, err)
		c, sha := changeSha(f, prop)
		out, err := f.ctlX("", asRoot(&fakeTerm{answers: []string{phraseOf(c, sha)}}), "--confirm", "yes-no", "change", "apply", "--proposal", prop)
		mustOK(t, out, err)
	}
}

func TestConfirmFlagRejectsUnknownMode(t *testing.T) {
	f := newFx(t, "")
	f.base()
	if _, err := f.ctlX("", nil, "--confirm", "always", "connection", "list"); err == nil {
		t.Error("an unknown --confirm mode must be rejected")
	}
}

func TestConfirmYesNoForConnectionApply(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, err := f.propose("pg-dev.json", pgArgs("pg-dev")...)
	if err != nil {
		t.Fatal(err)
	}
	tm := &fakeTerm{answers: []string{"s", pwRead, pwRead}}
	out, err := f.ctlX("", asRoot(tm), "--confirm", "yes-no", "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(f.read(pathConns), `"pg-dev"`) {
		t.Error("connection not added")
	}
}

// ---------- one reviewed proposal: add + grant + enable, CA from --ca-file ----------

func TestConnectionProposalWithGrantsEnableAndCAFile(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.doChange("migrate-v2")
	ca := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(ca, []byte(pemCrt), 0600); err != nil {
		t.Fatal(err)
	}
	prop, _, err := f.propose("p.json", append(pgArgs("pg-dev"), "--write-user", "rw_user", "--tls-mode", "verify-full", "--with-ca",
		"--enable", "--grant-agent", "test,schemas,tables,columns,query,change")...)
	if err != nil {
		t.Fatal(err)
	}
	// one [y/N] (no auto), two passwords; no CA prompt thanks to --ca-file
	tm := &fakeTerm{answers: []string{"s", pwRead, pwRead, pwWrite, pwWrite}}
	out, err := f.ctlX("", asRoot(tm), "--confirm", "yes-no", "connection", "apply", "--proposal", prop, "--ca-file", ca)
	mustOK(t, out, err)
	for _, p := range tm.prompts {
		if strings.Contains(p, "CA certificate") {
			t.Errorf("asked for the CA path despite --ca-file: %q", p)
		}
	}
	conns, pol := f.read(pathConns), f.read(pathPolicy)
	if !strings.Contains(conns, `"enabled": true`) || !strings.Contains(conns, "db_pg_dev_ca") {
		t.Errorf("catalog:\n%s", conns)
	}
	if !strings.Contains(pol, "pg.change.prepare") || !strings.Contains(pol, "operations.approve") || strings.Contains(pol, "pg.change.auto") {
		t.Errorf("policy (agent grants + approver for writes, no auto):\n%s", pol)
	}
	if f.read(credDir+"/db_pg_dev_ca") != pemCrt {
		t.Error("CA material not stored")
	}
}

func TestConnectionProposalWithAutoNeedsPhrase(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.doChange("migrate-v2")
	prop, _, err := f.propose("p.json", append(pgArgs("pg-dev"), "--write-user", "rw_user", "--enable", "--grant-agent", "test,query,change,auto")...)
	if err != nil {
		t.Fatal(err)
	}
	tm := &fakeTerm{answers: []string{"s"}}
	if _, err := f.ctlX("", asRoot(tm), "--confirm", "yes-no", "connection", "apply", "--proposal", prop); err == nil || !strings.Contains(err.Error(), "wrong confirmation") {
		t.Fatalf("auto must require the phrase: %v", err)
	}
	if f.has(pathConns) {
		t.Error("nothing may be written on a cancelled confirmation")
	}
	sha := shaOf(f, prop)
	tm = &fakeTerm{answers: []string{"APPLY pg-dev " + sha[:8], pwRead, pwRead, pwWrite, pwWrite}}
	out, err := f.ctlX("", asRoot(tm), "--confirm", "yes-no", "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(f.read(pathPolicy), "pg.change.auto") {
		t.Error("auto not granted after the phrase")
	}
}

func TestContainerContextMessages(t *testing.T) {
	f := newFx(t, "")
	f.base()
	prop, _, err := f.propose("p.json", pgArgs("pg-dev")...)
	if err != nil {
		t.Fatal(err)
	}
	tm := &fakeTerm{answers: []string{"s", pwRead, pwRead}}
	out, err := f.ctlX("", asRoot(tm), "--context", "container", "--confirm", "yes-no", "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	review := tm.log.String()
	if !strings.Contains(review, "podman exec from the host") || strings.Contains(review, "SUDO_UID") {
		t.Errorf("container review origin:\n%s", review)
	}
	if strings.Contains(out, "systemctl") || !strings.Contains(out, "ws restart") {
		t.Errorf("container restart hint:\n%s", out)
	}
	// host (default) keeps the native wording
	f2 := newFx(t, "")
	f2.base()
	prop2, _, _ := f2.propose("p.json", pgArgs("pg-dev")...)
	tm2 := &fakeTerm{answers: []string{"APPLY pg-dev " + shaOf(f2, prop2)[:8], pwRead, pwRead}}
	out, err = f2.ctlX("", asRoot(tm2), "connection", "apply", "--proposal", prop2)
	mustOK(t, out, err)
	if !strings.Contains(tm2.log.String(), "SUDO_UID") || !strings.Contains(out, "systemctl") {
		t.Errorf("host wording changed:\n%s\n%s", tm2.log.String(), out)
	}
	if _, err := f.ctlX("", nil, "--context", "cloud", "connection", "list"); err == nil {
		t.Error("an unknown --context must be rejected")
	}
}
