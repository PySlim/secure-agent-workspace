package connections

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func oraDoc(extra string) []byte {
	return []byte(`{"version":1,"connections":[{"id":"ora-0001","alias":"ora-dev","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"db.example.com","port":2484,"service_name":"SVC",` +
		`"credentials":{"read":{"user":"APP_RO","secret":"ora-ro"}}` + extra + `}]}`)
}

func TestOracleCatalogoValido(t *testing.T) {
	for name, extra := range map[string]string{
		"por defecto TCPS":   ``,
		"con CA":             `,"tls":{"ca_credential":"ora-ca"}`,
		"mTLS":               `,"tls":{"ca_credential":"ora-ca","client_cert_credential":"ora-cert","client_key_credential":"ora-key"}`,
		"wallet":             `,"tls":{"wallet":"ora-wallet"}`,
		"wallet con clave":   `,"tls":{"wallet":"ora-wallet","wallet_password_credential":"ora-wpw"}`,
		"identidad esperada": `,"identity_pin":{"pdb":"FREEPDB1","instance":"FREE"}`,
		"esquemas":           `,"schemas":["APP","REPORTS"]`,
		"límites más bajos":  `,"limits":{"max_rows":10,"statement_timeout_ms":2000}`,
	} {
		cat, err := Parse(oraDoc(extra))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		c := cat.Connections[0]
		if c.TLS.Mode != TLSTCPS || c.CanWrite() {
			t.Errorf("%s: %+v", name, c.TLS)
		}
	}
	cat, _ := Parse(oraDoc(`,"identity_pin":{"pdb":"freepdb1"},"schemas":["APP"]`))
	if c := cat.Connections[0]; c.PDB != "FREEPDB1" || len(c.Schemas) != 1 {
		t.Errorf("%+v", c)
	}
	cat, _ = Parse(oraDoc(``))
	if len(cat.Connections[0].Schemas) != 0 {
		t.Error("por defecto, sin esquemas adicionales (solo el del usuario)")
	}
}

func TestOracleCatalogoInvalido(t *testing.T) {
	for name, c := range map[string]struct{ extra, want string }{
		"credencial de escritura":     {`,"credentials":{"read":{"user":"APP_RO","secret":"ora-ro"},"write":{"user":"APP_RW","secret":"ora-rw"}}`, ""},
		"tls desactivado en remoto":   {`,"tls":{"mode":"disable"}`, "bucle local"},
		"modo TLS desconocido":        {`,"tls":{"mode":"ssl"}`, "tls.mode"},
		"verify-full no es de oracle": {`,"tls":{"mode":"verify-full"}`, "tls.mode"},
		"CA y wallet a la vez":        {`,"tls":{"ca_credential":"ora-ca","wallet":"ora-wallet"}`, "una sola fuente"},
		"certificado sin clave":       {`,"tls":{"client_cert_credential":"ora-cert"}`, "juntas"},
		"clave de wallet sin wallet":  {`,"tls":{"wallet_password_credential":"ora-wpw"}`, "exige tls.wallet"},
		"wallet con ruta":             {`,"tls":{"wallet":"/etc/wallet"}`, "NOMBRE"},
		"wallet con traversal":        {`,"tls":{"wallet":"../x"}`, "NOMBRE"},
		"pin de postgres":             {`,"identity_pin":{"system_identifier":"123"}`, "pdb e instance"},
		"pin vacío":                   {`,"identity_pin":{}`, "vacío"},
		"esquema en minúsculas":       {`,"schemas":["app"]`, "MAYÚSCULAS"},
		"esquema del sistema":         {`,"schemas":["SYS"]`, "sistema"},
		"esquemas repetidos":          {`,"schemas":["APP","APP"]`, "repetido"},
		"CA igual a credencial":       {`,"tls":{"ca_credential":"ora-ro"}`, "coincide"},
		"límite por encima del tope":  {`,"limits":{"max_rows":501}`, "tope"},
	} {
		_, err := Parse(oraDoc(c.extra))
		if err == nil {
			t.Errorf("%s: debía rechazarse", name)
			continue
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(err.Error(), "ora-ro") && !strings.Contains(name, "CA igual") {
			t.Errorf("%s: el error repite un valor del archivo: %v", name, err)
		}
	}
	// TLS desactivado solo en bucle local + dev
	loop := strings.Replace(string(oraDoc(`,"tls":{"mode":"disable"}`)), "db.example.com", "127.0.0.1", 1)
	if _, err := Parse([]byte(loop)); err != nil {
		t.Errorf("bucle local dev: %v", err)
	}
	prod := strings.Replace(loop, `"environment":"dev"`, `"environment":"qa"`, 1)
	if _, err := Parse([]byte(prod)); err == nil {
		t.Error("TCP sin TLS fuera de dev")
	}
}

func TestWalletDirPermisosYContenido(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, dirMode os.FileMode, files map[string]os.FileMode) string {
		d := filepath.Join(root, name)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		for f, m := range files {
			if err := os.WriteFile(filepath.Join(d, f), []byte("x"), m); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(filepath.Join(d, f), m)
		}
		_ = os.Chmod(d, dirMode)
		t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
		return d
	}
	euid := os.Geteuid()
	st := NewStore(root, nil)
	for name, c := range map[string]struct {
		dir   os.FileMode
		files map[string]os.FileMode
		want  error
	}{
		"ok sso":        {0o700, map[string]os.FileMode{"cwallet.sso": 0o600}, nil},
		"ok p12":        {0o500, map[string]os.FileMode{"ewallet.p12": 0o400}, nil},
		"ok ambos":      {0o700, map[string]os.FileMode{"cwallet.sso": 0o600, "ewallet.p12": 0o600}, nil},
		"archivo 0644":  {0o700, map[string]os.FileMode{"cwallet.sso": 0o644}, ErrWalletInsecure},
		"archivo 0640":  {0o700, map[string]os.FileMode{"cwallet.sso": 0o640}, ErrWalletInsecure},
		"dir 0755":      {0o755, map[string]os.FileMode{"cwallet.sso": 0o600}, ErrWalletInsecure},
		"dir 0750":      {0o750, map[string]os.FileMode{"cwallet.sso": 0o600}, ErrWalletInsecure},
		"archivo ajeno": {0o700, map[string]os.FileMode{"cwallet.sso": 0o600, "notas.txt": 0o600}, ErrWalletInsecure},
		"vacio":         {0o700, map[string]os.FileMode{}, ErrWalletMissing},
		"solo sqlnet":   {0o700, map[string]os.FileMode{"sqlnet.ora": 0o600}, ErrWalletMissing},
	} {
		n := strings.ReplaceAll(name, " ", "-")
		mk(n, c.dir, c.files)
		_, err := st.WalletDir(n)
		if c.want == nil && err != nil || c.want != nil && !errorsIs(err, c.want) {
			t.Errorf("%s: %v (esperado %v)", name, err, c.want)
		}
	}
	// enlace simbólico (directorio y archivo) y propietario ajeno
	mk("real", 0o700, map[string]os.FileMode{"cwallet.sso": 0o600})
	_ = os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "enlace"))
	if _, err := st.WalletDir("enlace"); !errorsIs(err, ErrWalletInsecure) {
		t.Errorf("enlace al directorio: %v", err)
	}
	mk("conlink", 0o700, nil)
	_ = os.Symlink(filepath.Join(root, "real", "cwallet.sso"), filepath.Join(root, "conlink", "cwallet.sso"))
	if _, err := st.WalletDir("conlink"); !errorsIs(err, ErrWalletInsecure) {
		t.Errorf("enlace al archivo: %v", err)
	}
	if _, err := CheckWalletDir(filepath.Join(root, "real"), euid+12345); !errorsIs(err, ErrWalletInsecure) && euid != 0 {
		t.Errorf("propietario ajeno: %v", err)
	}
	if _, err := st.WalletDir("../real"); err == nil {
		t.Error("traversal")
	}
	if _, err := st.WalletDir("no-existe"); !errorsIs(err, ErrWalletMissing) {
		t.Errorf("inexistente: %v", err)
	}
}

func errorsIs(err, target error) bool {
	return err != nil && strings.Contains(err.Error(), target.Error())
}

// systemd LoadCredential=ID:DIR APLANA el directorio (ID_cwallet.sso…): WalletPath debe reconstruir un wallet válido.
func TestWalletPathDisposicionAplanadaDeSystemd(t *testing.T) {
	root := t.TempDir()
	put := func(name string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, name), []byte("contenido"), mode); err != nil {
			t.Fatal(err)
		}
	}
	put("wal_cwallet.sso", 0o400)
	put("wal_ewallet.p12", 0o400)
	put("wal_sqlnet.ora", 0o400)
	st := NewStore(root, nil)
	dir, release, err := st.WalletPath("wal")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("directorio temporal: %v %v", fi, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 3 {
		t.Fatalf("archivos: %d", len(ents))
	}
	for _, e := range ents {
		i, _ := e.Info()
		if i.Mode().Perm() != 0o600 {
			t.Errorf("%s modo %o", e.Name(), i.Mode().Perm())
		}
	}
	if _, err := CheckWalletDir(dir, os.Geteuid()); err != nil {
		t.Errorf("el wallet materializado no pasa CheckWalletDir: %v", err)
	}
	release()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("release no eliminó el directorio temporal")
	}
	if _, rel, err := st.WalletPath("otro"); !errorsIs(err, ErrWalletMissing) {
		t.Errorf("ausente: %v", err)
	} else {
		rel()
	}
	_ = os.Symlink(filepath.Join(root, "wal_cwallet.sso"), filepath.Join(root, "enl_cwallet.sso"))
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "secex-wallet-*"))
	if _, rel, err := st.WalletPath("enl"); !errorsIs(err, ErrWalletInsecure) {
		t.Errorf("enlace: %v", err)
	} else {
		rel()
	}
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), "secex-wallet-*"))
	if len(after) != len(before) {
		t.Errorf("residuos de temporales: %d → %d", len(before), len(after))
	}
	if _, rel, err := st.WalletPath("../wal"); err == nil {
		rel()
		t.Error("traversal")
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "sub", "cwallet.sso"), []byte("x"), 0o600)
	if d, rel, err := st.WalletPath("sub"); err != nil || d != filepath.Join(root, "sub") {
		t.Errorf("subdirectorio: %v %v", d, err)
	} else {
		rel()
	}
}
