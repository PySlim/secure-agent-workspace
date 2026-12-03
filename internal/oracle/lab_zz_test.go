package oracle

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestZZSinFiltraciones examina todo lo que las pruebas anteriores vieron salir del conector. Va al final (orden de archivo).
func TestZZSinFiltraciones(t *testing.T) {
	need(t)
	corpusMu.Lock()
	all := append([]string(nil), corpus...)
	corpusMu.Unlock()
	if len(all) < 50 {
		t.Skip("el corpus es demasiado pequeño: ejecute el paquete completo para esta prueba")
	}
	secrets := []string{wPwd, pPwd, sysPwd, "Co,ma-Ficticia1", "PRIVATE KEY", "oracle://", "BEGIN CERTIFICATE", "WALLET PASSWORD", "ewallet", "cwallet.sso", "127.0.0.1:" + "1", "secex-ora-cred"}
	for _, p := range userPw {
		secrets = append(secrets, p)
	}
	for _, f := range []string{"client-good.key", "client-bad.key", "server-good.key", "ca-a.key"} {
		if b, err := os.ReadFile(filepath.Join(work(), "pki", f)); err == nil {
			for _, ln := range strings.Split(string(b), "\n") {
				if ln = strings.TrimSpace(ln); len(ln) > 20 && !strings.HasPrefix(ln, "-----") {
					secrets = append(secrets, ln)
				}
			}
		}
	}
	leaks := 0
	for _, s := range all {
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				leaks++
				t.Errorf("FILTRACIÓN: el texto contiene un secreto (%d caracteres coinciden): %.80q", len(sec), s)
			}
		}
	}
	rec(t, "ningun_error_resultado_ni_registro_contiene_secretos", verdict(leaks == 0), "textos examinados="+itoa(len(all))+" filtraciones="+itoa(leaks))
	// archivos temporales del host creados durante las pruebas: ni claves privadas ni contraseñas de laboratorio
	found := 0
	_ = filepath.WalkDir(os.TempDir(), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			n := d.Name()
			if strings.HasPrefix(n, "claude-") || n == "x" || strings.HasPrefix(n, "go-build") || strings.HasPrefix(n, "go-link") || n == "gocache" {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 || info.ModTime().Before(startAt) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, sec := range []string{"PRIVATE KEY", wPwd, pPwd, "Rd-Ficticia1", "Co,ma-Ficticia1", "Owner-Ficticia1"} {
			if strings.Contains(string(b), sec) {
				found++
				t.Errorf("secreto en un archivo temporal del host: %s", p)
				break
			}
		}
		return nil
	})
	rec(t, "ningun_archivo_temporal_con_secretos", verdict(found == 0), "archivos con secretos="+itoa(found))
}

func itoa(n int) string { return strconv.Itoa(n) }
