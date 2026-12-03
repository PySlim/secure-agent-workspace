package connections

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/secrets"
)

// Credenciales FICTICIAS en un directorio temporal. No hay conexiones reales.
const (
	pwRO = "ro-contraseña-FICTICIA-1"
	pwRW = "rw-contraseña-FICTICIA-2"
)

func credDir(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func conn(t *testing.T, alias string) Connection {
	t.Helper()
	c, ok := mustParse(t, goodCatalog).ByAlias(alias)
	if !ok {
		t.Fatal(alias)
	}
	return c
}

func TestLecturaYEscrituraUsanCredencialesSeparadas(t *testing.T) {
	red := secrets.Default()
	st := NewStore(credDir(t, map[string]string{"pgc-ejemplo-dev-ro": pwRO + "\n", "pgc-ejemplo-dev-rw": pwRW}), red)
	c := conn(t, "ejemplo-pg-dev")
	ro, err := st.Load(c, RoleRead)
	if err != nil || string(ro.Bytes()) != pwRO {
		t.Fatalf("%v", err)
	}
	rw, err := st.Load(c, RoleWrite)
	if err != nil || string(rw.Bytes()) != pwRW || string(ro.Bytes()) == string(rw.Bytes()) {
		t.Fatalf("%v", err)
	}
	// los valores quedan registrados en el depurador
	if !red.Registered(pwRO) || !red.Registered(pwRW) {
		t.Fatal("los secretos leídos deben registrarse en el depurador")
	}
	ro.Zero()
	if ro.Bytes() != nil {
		t.Fatal("Zero")
	}
	rd, wr := st.Status(c)
	if rd != StatusAvailable || wr != StatusAvailable {
		t.Fatalf("%s %s", rd, wr)
	}
}

func TestSecretoOpacoNoSeImprimeNiSeSerializa(t *testing.T) {
	st := NewStore(credDir(t, map[string]string{"pgc-ejemplo-dev-ro": pwRO}), nil)
	s, err := st.Load(conn(t, "ejemplo-pg-dev"), RoleRead)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprintf("%s", s), fmt.Sprintf("%q", s), fmt.Sprintf("%x", s)} {
		if strings.Contains(out, "FICTICIA") || strings.Contains(out, "contraseña") {
			t.Errorf("el secreto se imprimió: %q", out)
		}
	}
	type wrap struct{ S *Secret }
	if fmt.Sprintf("%+v %v", wrap{s}, []*Secret{s}) != "{S:[secreto]} [[secreto]]" {
		t.Fatalf("anidado: %+v", wrap{s})
	}
	var nilS *Secret
	if nilS.Bytes() != nil {
		t.Fatal("nil")
	}
	nilS.Zero()
}

func TestSinCredencialDeEscrituraNoSePuedeObtenerLaDeEscritura(t *testing.T) {
	st := NewStore(credDir(t, map[string]string{"orac-ejemplo-qa-ro": pwRO}), nil)
	c := conn(t, "ejemplo-ora-qa")
	c.Enabled = true // aislar la regla de escritura de la de habilitación
	if _, err := st.Load(c, RoleWrite); !errors.Is(err, ErrWriteNotConfigured) {
		t.Fatalf("%v", err)
	}
	if _, err := st.Load(c, RoleRead); err != nil {
		t.Fatal(err)
	}
	_, w := st.Status(c)
	if w != StatusNoWrite {
		t.Fatal(w)
	}
	if _, err := st.Load(c, Role("admin")); err == nil {
		t.Fatal("rol desconocido")
	}
}

func TestConexionDeshabilitadaYProduccionNoEntreganSecretos(t *testing.T) {
	files := map[string]string{"orac-ejemplo-qa-ro": pwRO, "pgc-ejemplo-prod-ro": pwRO + "x", "pgc-ejemplo-prod-rw": pwRW}
	st := NewStore(credDir(t, files), nil)
	if _, err := st.Load(conn(t, "ejemplo-ora-qa"), RoleRead); !errors.Is(err, ErrConnDisabled) {
		t.Fatalf("deshabilitada: %v", err)
	}
	prod := conn(t, "ejemplo-pg-prod")
	if _, err := st.Load(prod, RoleRead); !errors.Is(err, ErrConnDisabled) {
		t.Fatalf("producción nace deshabilitada: %v", err)
	}
	// aun forzando Enabled y declarando escritura, producción no entrega la credencial de escritura
	prod.Enabled, prod.Write = true, &Credential{User: "secex_rw", Secret: "pgc-ejemplo-prod-rw"}
	if _, err := st.Load(prod, RoleWrite); !errors.Is(err, ErrWriteInProd) {
		t.Fatalf("%v", err)
	}
	if rd, wr := st.Status(Connection{Enabled: false}); rd != StatusDisabled || wr != StatusDisabled {
		t.Fatal(rd, wr)
	}
}

func TestCredencialesAusentesInvalidasEInseguras(t *testing.T) {
	c := conn(t, "ejemplo-pg-dev")
	for name, tc := range map[string]struct {
		files map[string]string
		want  error
	}{
		"ausente":          {map[string]string{}, ErrCredentialMissing},
		"vacía":            {map[string]string{"pgc-ejemplo-dev-ro": "\n"}, ErrCredentialInvalid},
		"con control":      {map[string]string{"pgc-ejemplo-dev-ro": "a\x00b"}, ErrCredentialInvalid},
		"varias líneas":    {map[string]string{"pgc-ejemplo-dev-ro": "uno\ndos"}, ErrCredentialInvalid},
		"demasiado grande": {map[string]string{"pgc-ejemplo-dev-ro": strings.Repeat("x", maxSecret+1)}, ErrCredentialInvalid},
		"archivo enorme":   {map[string]string{"pgc-ejemplo-dev-ro": strings.Repeat("x", maxFile+10)}, ErrCredentialInvalid},
	} {
		_, err := NewStore(credDir(t, tc.files), nil).Load(c, RoleRead)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "xxx") || strings.Contains(err.Error(), "dos")) {
			t.Errorf("%s: el error revela contenido: %v", name, err)
		}
	}
	// enlace simbólico y permisos: no seguro
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "real"), []byte(pwRO), 0600)
	_ = os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "pgc-ejemplo-dev-ro"))
	if _, err := NewStore(d, nil).Load(c, RoleRead); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("enlace simbólico: %v", err)
	}
	if rd, _ := NewStore(d, nil).Status(c); rd != StatusCredentialInvalid {
		t.Fatal(rd)
	}
	// referencia con ruta (catálogo manipulado en memoria): jamás sale del directorio
	bad := c
	bad.Read.Secret = "../etc/passwd"
	if _, err := NewStore(d, nil).Load(bad, RoleRead); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("%v", err)
	}
}

func TestLosErroresDeCredencialNoIncluyenElValor(t *testing.T) {
	st := NewStore(credDir(t, map[string]string{"pgc-ejemplo-dev-ro": "contraseña-secreta\nlinea2"}), nil)
	_, err := st.Load(conn(t, "ejemplo-pg-dev"), RoleRead)
	if err == nil || strings.Contains(err.Error(), "contraseña") || strings.Contains(err.Error(), "linea2") {
		t.Fatalf("%v", err)
	}
}
