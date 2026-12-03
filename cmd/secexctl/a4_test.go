package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// U46 (A4): una orden administrativa RECHAZADA antes de cambiar nada no debe reiniciar el servicio (reiniciarlo interrumpe al agente:
// su siguiente llamada cae en la ventana de arranque y recibe «no se pudo conectar»).
func TestOrdenRechazadaSinCambiosNoReiniciaElServicio(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.active, f.enabled = true, true
	mustOK(t, "", func() error { _, e := f.ctl("policy", "migrate-v2"); return e }())
	casos := map[string][]string{
		"política ya v2":           {"policy", "migrate-v2"},
		"alias de cuenta repetido": {"account", "add", "--alias", "tienda-a", "--key-file", f.key("a")},
		"conexión inexistente":     {"connection", "enable", "--alias", "no-existe"},
		"conexión sin catálogo":    {"connection", "disable", "--alias", "no-existe"},
	}
	for name, args := range casos {
		antes := f.state()
		r0 := f.called("systemctl restart")
		out, err := f.ctl(args...)
		if err == nil {
			t.Errorf("%s: debía rechazarse:\n%s", name, out)
			continue
		}
		if f.called("systemctl restart") != r0 {
			t.Errorf("%s: una orden rechazada NO debe reiniciar el servicio:\n%s", name, out)
		}
		if !strings.Contains(out, "nothing to restore") {
			t.Errorf("%s: debía informar que no había nada que restaurar:\n%s", name, out)
		}
		if d := diffState(antes, f.state()); len(d) != 0 {
			t.Errorf("%s: cambió el estado: %v", name, d)
		}
	}
}

// Contraprueba: si la operación SÍ escribió algo antes de fallar, se restaura y se reinicia el servicio (comportamiento previo).
func TestFalloTrasEscribirSigueRestaurandoYReiniciando(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.active, f.enabled = true, true
	antes := f.state()
	r0 := f.called("systemctl restart")
	out, err := f.ctlFail("after-config", "account", "add", "--alias", "tienda-c", "--key-file", f.key("c"), "--apply")
	if err == nil || !strings.Contains(out, "the previous state was restored") {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.called("systemctl restart") <= r0 {
		t.Errorf("tras cambiar y fallar debe reiniciarse el servicio restaurado")
	}
	if d := diffState(antes, f.state()); len(d) != 0 {
		t.Errorf("estado no restaurado: %v", d)
	}
}

// unchangedSince decide si hace falta restaurar/reiniciar: contenido, MODO y archivos nuevos cuentan como cambio.
func TestUnchangedSinceDetectaContenidoModoYArchivosNuevos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	e := newEnvAt(f)
	e.NoSystemd, e.NoChown = true, true
	e.Now = func() time.Time { return f.clock }
	b, err := e.createBackup("prueba", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !e.unchangedSince(b) {
		t.Fatal("recién respaldado: no debe haber cambios")
	}
	pol := f.p("/etc/secure-executor/policy.json")
	if err := os.Chmod(pol, 0o644); err != nil {
		t.Fatal(err)
	}
	if e.unchangedSince(b) {
		t.Error("un cambio de MODO es un cambio")
	}
	_ = os.Chmod(pol, 0o600)
	if !e.unchangedSince(b) {
		t.Error("restaurado el modo vuelve a ser idéntico")
	}
	f.write("/etc/secure-executor/credentials/db_nueva_read", "x\n", 0o600)
	if e.unchangedSince(b) {
		t.Error("un archivo NUEVO en un directorio rastreado es un cambio")
	}
	_ = os.Remove(f.p("/etc/secure-executor/credentials/db_nueva_read"))
	old, _ := os.ReadFile(pol)
	_ = os.WriteFile(pol, append(old, ' '), 0o600)
	if e.unchangedSince(b) {
		t.Error("un cambio de CONTENIDO es un cambio")
	}
}
