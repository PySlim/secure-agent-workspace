package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// asV02 sustituye el ejecutable instalado por uno «v0.2» (sin el marcador de v2).
func (f *fx) asV02() {
	f.t.Helper()
	f.writeBytes(f.p("/usr/local/libexec/secure-executor"), elfBytes(hostMachine()), 0755)
}

func (f *fx) backupID(suffix string) string {
	var id string
	for _, b := range newEnvAt(f).listBackups() {
		if strings.HasSuffix(b, "-"+suffix) {
			id = b
		}
	}
	if id == "" {
		f.t.Fatalf("no hay respaldo -%s", suffix)
	}
	return id
}

func TestMigracionExplicitaV1aV2SinPermisosNuevos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	var before map[string]any
	pol0 := f.read("/etc/secure-executor/policy.json")
	_ = json.Unmarshal([]byte(pol0), &before)
	if strings.Contains(pol0, `"version": 2`) {
		t.Fatal("la base debe ser v1")
	}
	// un upgrade NO migra
	if out, err := f.ctl("upgrade", "--src", f.src, "--no-activate"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.read("/etc/secure-executor/policy.json") != pol0 {
		t.Fatal("el upgrade no debe migrar la política")
	}
	// simulacro: nada cambia
	st := f.state()
	if out, err := f.ctl("--dry-run", "policy", "migrate-v2"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := diffState(st, f.state()); len(d) != 0 {
		t.Errorf("el simulacro cambió: %v", d)
	}
	// sin root: denegado, sin cambios
	if out, err := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 1000 } }, "policy", "migrate-v2"); err == nil || f.read("/etc/secure-executor/policy.json") != pol0 {
		t.Errorf("sin root debía denegarse sin cambios:\n%s", out)
	}
	// con un ejecutable v0.2 instalado se niega (el servicio dejaría de arrancar)
	f.asV02()
	st = f.state()
	if out, err := f.ctl("policy", "migrate-v2"); err == nil || !strings.Contains(out, "does not understand policy v2") {
		t.Fatalf("con v0.2 debe negarse:\n%v\n%s", err, out)
	}
	if d := diffState(st, f.state()); len(d) != 0 {
		t.Errorf("cambios: %v", d)
	}
	if out, err := f.ctl("upgrade", "--src", f.src, "--no-activate"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := f.ctl("policy", "migrate-v2", "--apply")
	mustOK(t, out, err)
	var after map[string]any
	if err := json.Unmarshal([]byte(f.read("/etc/secure-executor/policy.json")), &after); err != nil {
		t.Fatal(err)
	}
	if after["version"] != float64(2) {
		t.Errorf("versión: %v", after["version"])
	}
	if !reflect.DeepEqual(after["connection_grants"], []any{}) {
		t.Errorf("connection_grants debe quedar vacío: %v", after["connection_grants"])
	}
	for _, k := range []string{"identities", "grants", "limits"} { // ningún permiso nuevo ni cambio de identidades
		if !reflect.DeepEqual(before[k], after[k]) {
			t.Errorf("%s cambió:\n%v\n%v", k, before[k], after[k])
		}
	}
	if _, err := f.ctl("policy", "migrate-v2"); err == nil {
		t.Error("migrar dos veces debe fallar")
	}
	_ = f.backupID("policy-migrate-v2")
	if out, err = f.ctl("doctor"); err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("doctor:\n%s", out)
	}
}

// Escenario de migración desde v0.2: réplica v0.2 → upgrade → migración → rollback al estado v0.2 exacto.
func TestUpgradeDesdeV02MigracionYRollbackRestauraLaPoliticaV1(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.asV02() // la instalación «actual» es v0.2
	snap0 := f.state()
	pol0 := f.read("/etc/secure-executor/policy.json")
	// operaciones históricas de Brevo y una operación DB ya terminada: deben sobrevivir
	f.addOp(hex32(1), "executed", f.clock, false)
	f.addDBOp(hex32(2), "executed", f.clock, false)
	hist, _ := treeSnapshot(f.p("/var/lib/secure-executor"))
	if out, err := f.ctl("upgrade", "--src", f.src); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	upID := f.backupID("upgrade")
	if f.read("/etc/secure-executor/policy.json") != pol0 || f.has("/etc/secure-executor/connections.json") {
		t.Fatal("el upgrade no migra la política ni crea conexiones")
	}
	mustOK(t, "", func() error { _, e := f.ctl("policy", "migrate-v2"); return e }())
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	// rollback al respaldo del upgrade: vuelve la política v1 EXACTA y el ejecutable v0.2
	out, err := f.ctl("rollback", "--backup", upID)
	mustOK(t, out, err)
	if f.read("/etc/secure-executor/policy.json") != pol0 {
		t.Error("la política v1 respaldada debe restaurarse byte a byte")
	}
	if ok, _ := fileSupportsV2(f.p("/usr/local/libexec/secure-executor")); ok {
		t.Error("debe volver el ejecutable v0.2")
	}
	if f.has("/etc/secure-executor/connections.json") {
		t.Error("connections.json debe retirarse (apartado, no destruido)")
	}
	after, _ := treeSnapshot(f.p("/var/lib/secure-executor"))
	if !reflect.DeepEqual(hist, after) {
		t.Errorf("el estado (operaciones históricas Brevo y DB) debe conservarse idéntico")
	}
	cmp := f.state()
	for k := range snap0 { // lo que existía antes de v0.3 sigue idéntico (salvo lo que el propio upgrade reescribe)
		if strings.Contains(k, "credentials/brevo_") || strings.HasSuffix(k, "accounts.json") || strings.HasSuffix(k, "policy.json") {
			if cmp[k] != snap0[k] {
				t.Errorf("cambió %s", k)
			}
		}
	}
}

func TestRollbackNoRestauraPoliticaIncompatibleConElEjecutableV02(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.asV02()
	// estado raro: ejecutable v0.2 con política v2 (p. ej. editada a mano) y conexiones; se toma un respaldo con una operación
	mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
	f.v2Policy(`[{"identity":"claude-worker","connection":"pg-dev","operations":["db.test"]}]`)
	if out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b")); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	id := f.backupID("account-add")
	before := f.state()
	out, err := f.ctl("rollback", "--backup", id)
	if err == nil || !strings.Contains(out+err.Error(), "incompatible") {
		t.Fatalf("debía bloquearse por incompatibilidad:\n%v\n%s", err, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("el bloqueo dejó cambios: %v", d)
	}
}

func TestRollbackNoIniciaElServicioAntiguoSiSuValidacionFalla(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.asV02()
	if out, err := f.ctl("upgrade", "--src", f.src); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	id := f.backupID("upgrade")
	before := f.state()
	restarts := f.called("systemctl restart")
	out, err := f.ctlX("", func(e *Env) {
		e.CheckConfigFn = func(execPath string, args []string) error {
			return errors.New("check-config del ejecutable antiguo: rechazado")
		}
	}, "rollback", "--backup", id)
	if err == nil || !strings.Contains(out+err.Error(), "rechazado") {
		t.Fatalf("debía abortar:\n%v\n%s", err, out)
	}
	if d := diffState(before, f.state()); len(d) != 0 {
		t.Errorf("tras abortar debe volver el estado v0.3: %v", d)
	}
	if ok, _ := fileSupportsV2(f.p("/usr/local/libexec/secure-executor")); !ok {
		t.Error("debe seguir instalado el ejecutable v0.3")
	}
	// el único reinicio posible es el del servicio v0.3 restaurado por failSafe, nunca el del antiguo
	if f.called("systemctl restart")-restarts > 1 {
		t.Errorf("reinicios inesperados: %d", f.called("systemctl restart")-restarts)
	}
	// y con un verificador que acepta, el rollback procede
	if out, err = f.ctlX("", func(e *Env) { e.CheckConfigFn = func(string, []string) error { return nil } }, "rollback", "--backup", id); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestRollbackConEntregaParcialDeCredencialesYCertificados(t *testing.T) {
	f := newFx(t, "")
	f.base()
	if out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b")); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	id := f.backupID("account-add")
	// una operación interrumpida dejó material sin catálogo (credenciales, PEM y wallet a medias, un temporal)
	f.write("/etc/secure-executor/credentials/db_zz_read", "Parcial-Ficticia\n", 0600)
	f.write("/etc/secure-executor/credentials/db_zz_ca", pemCrt, 0600)
	f.write("/etc/secure-executor/wallets/db_zz_wallet/cwallet.sso", "SSO-FICTICIO", 0600)
	_ = os.Chmod(f.p("/etc/secure-executor/wallets/db_zz_wallet"), 0700)
	_ = os.Chmod(f.p("/etc/secure-executor/wallets"), 0700)
	f.write("/etc/secure-executor/credentials/.db_zz_write.secexctl-tmp", "x", 0600)
	out, err := f.ctl("rollback", "--backup", id)
	mustOK(t, out, err)
	for _, p := range []string{"/etc/secure-executor/credentials/db_zz_read", "/etc/secure-executor/credentials/db_zz_ca", "/etc/secure-executor/wallets/db_zz_wallet", "/etc/secure-executor/credentials/.db_zz_write.secexctl-tmp"} {
		if f.has(p) {
			t.Errorf("debía retirarse: %s", p)
		}
	}
	ex := filepath.Join(f.root, defaultBackup, id, "rolled-back-extras")
	n := 0
	_ = filepath.WalkDir(ex, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(p, "db_zz_") {
			if fi, _ := d.Info(); fi.Mode().Perm() == 0600 {
				n++
			}
		}
		return nil
	})
	if n < 3 {
		t.Errorf("el material apartado debe conservarse en el respaldo con 0600 (encontrados %d)", n)
	}
	noSecrets(t, "rollback", out)
}

func TestRollbackFalloDuranteLaRestauracionConEstadoV03Completo(t *testing.T) {
	for _, point := range []string{"rb-after-revoke", "rb-after-restore"} {
		f := newFx(t, "")
		f.base()
		f.asV02()
		if out, err := f.ctl("upgrade", "--src", f.src); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		id := f.backupID("upgrade")
		wal := f.walletSrc(map[string]string{"cwallet.sso": "SSO-FICTICIO"})
		mustOK(t, "", func() error {
			_, e := f.ctl("connection", "add", "--alias", "ora-dev", "--engine", "oracle", "--project", "demo", "--env", "dev", "--host", "o.example.test", "--port", "2484",
				"--service-name", "FREEPDB1", "--read-user", "RO", "--read-password-file", f.src2("o", pwRead), "--wallet-dir", wal)
			return e
		}())
		f.addDBOp(hex32(7), "executed", f.clock, false)
		before := f.state()
		db0, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
		out, err := f.ctlFail(point, "rollback", "--backup", id)
		if err == nil {
			t.Fatalf("%s: debía fallar:\n%s", point, out)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: el estado v0.3 no se restauró: %v", point, d)
		}
		db1, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
		if !reflect.DeepEqual(db0, db1) {
			t.Errorf("%s: se alteró operations-db/", point)
		}
		if ok, _ := fileSupportsV2(f.p("/usr/local/libexec/secure-executor")); !ok {
			t.Errorf("%s: debe seguir instalado el ejecutable v0.3", point)
		}
		noSecrets(t, point, out)
		// repetir sin fallo continúa hacia el mismo destino (idempotente)
		if out, err = f.ctl("rollback", "--backup", id); err != nil {
			t.Fatalf("%s: reintento: %v\n%s", point, err, out)
		}
		db2, _ := treeSnapshot(f.p("/var/lib/secure-executor/operations-db"))
		if !reflect.DeepEqual(db0, db2) {
			t.Errorf("%s: el reintento alteró operations-db/", point)
		}
	}
}

// Cada motivo de incompatibilidad se prueba POR SEPARADO (si no, uno enmascara al otro).
func TestRollbackIncompatibleSoloPorPoliticaV2OSoloPorConexiones(t *testing.T) {
	casos := map[string]func(f *fx){
		"solo política v2 (sin connections.json)": func(f *fx) {
			f.v2Policy(`[]`)
		},
		"solo connections.json (política v1)": func(f *fx) {
			mustOK(t, "", func() error { _, e := f.addPG("pg-dev", "db1.example.test"); return e }())
		},
	}
	for name, prep := range casos {
		f := newFx(t, "")
		f.base()
		f.asV02()
		prep(f)
		if out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b")); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		id := f.backupID("account-add")
		before := f.state()
		out, err := f.ctl("rollback", "--backup", id)
		if err == nil || !strings.Contains(out+err.Error(), "incompatible") {
			t.Errorf("%s: debía bloquearse por incompatibilidad:\n%v\n%s", name, err, out)
		}
		if d := diffState(before, f.state()); len(d) != 0 {
			t.Errorf("%s: el bloqueo dejó cambios: %v", name, d)
		}
	}
	// y el caso permitido: política v1 sin conexiones sobre un ejecutable v0.2
	f := newFx(t, "")
	f.base()
	f.asV02()
	if out, err := f.ctl("account", "add", "--alias", "tienda-b", "--key-file", f.key("b")); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := f.ctl("rollback", "--backup", f.backupID("account-add")); err != nil {
		t.Errorf("v1 sin conexiones sobre v0.2 debe permitirse: %v\n%s", err, out)
	}
}
