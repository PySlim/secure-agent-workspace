package connections

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWalletChild es el «hijo» que se ejecuta DENTRO de la unidad transitoria de systemd: allí $CREDENTIALS_DIRECTORY es el
// directorio real que systemd arma con LoadCredential (aplanado, tmpfs, solo el usuario de la unidad). No hace nada fuera de ella.
func TestWalletChild(t *testing.T) {
	if os.Getenv("SECEX_WALLET_CHILD") != "1" {
		t.Skip("solo se ejecuta dentro de la unidad de systemd")
	}
	cd := os.Getenv("CREDENTIALS_DIRECTORY")
	if cd == "" {
		t.Fatal("sin CREDENTIALS_DIRECTORY")
	}
	ents, _ := os.ReadDir(cd)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	fmt.Println("CRED_FILES=" + strings.Join(names, ","))
	if _, err := os.Stat(filepath.Join(cd, "wal")); err == nil {
		t.Fatal("systemd creó un subdirectorio: la premisa del diseño cambió")
	}
	st := NewStore(cd, nil)
	dir, release, err := st.WalletPath("wal")
	if err != nil {
		t.Fatalf("WalletPath: %v", err)
	}
	fi, _ := os.Stat(dir)
	fmt.Printf("DIR_MODE=%o\n", fi.Mode().Perm())
	ds, _ := os.ReadDir(dir)
	for _, d := range ds {
		i, _ := d.Info()
		fmt.Printf("FILE=%s MODE=%o\n", d.Name(), i.Mode().Perm())
	}
	release()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("release no eliminó el temporal")
	}
	// cancelación/señal: un wallet sin liberar se retira con ReleaseAllWallets
	dir2, _, err := st.WalletPath("wal")
	if err != nil {
		t.Fatal(err)
	}
	ReleaseAllWallets()
	if _, err := os.Stat(dir2); !os.IsNotExist(err) {
		t.Fatal("ReleaseAllWallets no eliminó el temporal vigente")
	}
	fmt.Println("CHILD_OK")
}

func TestWalletPathConLoadCredentialRealDeSystemd(t *testing.T) {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("sin systemd-run")
	}
	if out, _ := exec.Command("systemctl", "--user", "is-system-running").CombinedOutput(); !strings.Contains(string(out), "running") && !strings.Contains(string(out), "degraded") {
		t.Skip("sin gestor de usuario de systemd: " + strings.TrimSpace(string(out)))
	}
	src := filepath.Join(t.TempDir(), "w1")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	for n, c := range map[string]string{"cwallet.sso": "SSO-FICTICIO", "ewallet.p12": "P12-FICTICIO", "sqlnet.ora": "# nada"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), walletTmpPrefix+"*"))
	out, err := exec.Command("systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
		"-p", "LoadCredential=wal:"+src, "-E", "SECEX_WALLET_CHILD=1", "--",
		os.Args[0], "-test.run=^TestWalletChild$", "-test.count=1", "-test.v").CombinedOutput()
	s := string(out)
	if err != nil || !strings.Contains(s, "CHILD_OK") {
		t.Fatalf("hijo en systemd: %v\n%s", err, s)
	}
	for _, w := range []string{"CRED_FILES=wal_cwallet.sso,wal_ewallet.p12,wal_sqlnet.ora", "DIR_MODE=700", "FILE=cwallet.sso MODE=600", "FILE=ewallet.p12 MODE=600", "FILE=sqlnet.ora MODE=600"} {
		if !strings.Contains(s, w) {
			t.Errorf("falta %q en:\n%s", w, s)
		}
	}
	if strings.Contains(s, "SSO-FICTICIO") || strings.Contains(s, "P12-FICTICIO") {
		t.Error("el contenido del wallet apareció en la salida")
	}
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), walletTmpPrefix+"*"))
	if len(after) != len(before) {
		t.Errorf("residuos de temporales tras la unidad: %d → %d", len(before), len(after))
	}
}

func TestSweepStaleWalletsRetiraSoloResiduosPropios(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	stale := filepath.Join(tmp, walletTmpPrefix+"viejo")
	other := filepath.Join(tmp, "otra-cosa")
	for _, d := range []string{stale, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(stale, "cwallet.sso"), []byte("x"), 0o600)
	// un enlace con el prefijo no se sigue ni se borra su destino
	_ = os.Symlink(other, filepath.Join(tmp, walletTmpPrefix+"enlace"))
	if n := SweepStaleWallets(); n != 1 {
		t.Errorf("retirados: %d", n)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("el residuo no se retiró")
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("se tocó un directorio ajeno (destino del enlace)")
	}
}

func TestWriteExclNoSigueEnlacesNiSobrescribe(t *testing.T) {
	d := t.TempDir()
	victim := filepath.Join(d, "victima")
	_ = os.WriteFile(victim, []byte("intacta"), 0o600)
	if err := os.Symlink(victim, filepath.Join(d, "x")); err != nil {
		t.Fatal(err)
	}
	if err := writeExcl(filepath.Join(d, "x"), []byte("pwn")); err == nil {
		t.Error("siguió un enlace simbólico")
	}
	if b, _ := os.ReadFile(victim); string(b) != "intacta" {
		t.Error("se sobrescribió el destino del enlace")
	}
	if err := writeExcl(victim, []byte("pwn")); err == nil {
		t.Error("sobrescribió un archivo existente")
	}
}
