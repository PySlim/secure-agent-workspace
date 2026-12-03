package connections

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"example.com/secure-executor/internal/config"
)

// Material TLS de las conexiones Oracle (F5-D): CA y certificado de cliente en PEM, clave privada de cliente, y wallets.
// Todo se lee del directorio de credenciales del servicio con las mismas protecciones que el resto de credenciales; los
// wallets son DIRECTORIOS cuyo contenido y permisos se validan ANTES de entregar su ruta al controlador (que no los valida).

var (
	// ErrWalletInsecure: el wallet o su directorio son accesibles por otros usuarios, no son del servicio o contienen enlaces.
	ErrWalletInsecure = errors.New("wallet_insecure_permissions")
	// ErrWalletMissing: el directorio del wallet no existe o no contiene cwallet.sso ni ewallet.p12.
	ErrWalletMissing = errors.New("wallet_missing")
)

const maxPEM = 64 << 10

// LoadPEM devuelve un archivo PEM (certificado, cadena o clave privada) del directorio de credenciales.
func (s *Store) LoadPEM(ref string) ([]byte, error) {
	if !secretRe.MatchString(ref) {
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	b, err := config.ReadCredentialFile(s.dir, ref, maxPEM)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w", ErrCredentialMissing)
		}
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	if s.red != nil && strings.Contains(string(b), "PRIVATE KEY") {
		// la clave privada es un secreto: el texto completo y cada línea base64 se vigilan en el depurador
		s.red.Add(string(b))
		for _, ln := range strings.Split(string(b), "\n") {
			if ln = strings.TrimSpace(ln); len(ln) >= 24 && !strings.HasPrefix(ln, "-----") {
				s.red.Add(ln)
			}
		}
	}
	return b, nil
}

// LoadNamed devuelve el valor de una credencial por nombre (p. ej. la contraseña de un wallet .p12). Registra el valor
// en el depurador. Quien llama debe llamar a Zero.
func (s *Store) LoadNamed(ref string) (*Secret, error) { return s.read(ref) }

// WalletDir valida el directorio de wallet «ref» dentro del directorio de credenciales y devuelve su ruta.
//
// Reglas: ruta absoluta sin enlaces simbólicos; el directorio y sus archivos pertenecen al usuario efectivo del
// servicio (o a root) y no son accesibles por grupo ni por otros (modo & 077 == 0); contiene cwallet.sso y/o
// ewallet.p12 como archivos regulares; no contiene otros archivos con material (solo se admiten esos nombres y los
// ficheros de apoyo «sqlnet.ora» / «tnsnames.ora» sin ser leídos).
func (s *Store) WalletDir(ref string) (string, error) {
	if !secretRe.MatchString(ref) {
		return "", fmt.Errorf("%w", ErrCredentialInvalid)
	}
	return CheckWalletDir(filepath.Join(s.dir, ref), os.Geteuid())
}

const walletTmpPrefix = "secex-wallet-"

// liveWallets registra los directorios temporales de wallet vigentes para poder retirarlos todos al terminar el servicio
// (señal de parada, cancelación) sin esperar a que cada consulta ejecute su release.
var liveWallets sync.Map

// ReleaseAllWallets elimina todos los directorios temporales de wallet vigentes (idempotente). El servicio la llama al terminar.
func ReleaseAllWallets() {
	liveWallets.Range(func(k, _ any) bool {
		_ = os.RemoveAll(k.(string))
		liveWallets.Delete(k)
		return true
	})
}

// SweepStaleWallets retira los temporales de wallet que dejó un proceso anterior que terminó sin limpiar (p. ej. SIGKILL):
// solo directorios «secex-wallet-*» propiedad del usuario actual, sin seguir enlaces. Devuelve cuántos retiró.
func SweepStaleWallets() int {
	ents, err := os.ReadDir(os.TempDir())
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), walletTmpPrefix) || !e.IsDir() {
			continue
		}
		p := filepath.Join(os.TempDir(), e.Name())
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !ownerOK(fi, os.Geteuid()) {
			continue
		}
		if uid, ok := fileOwner(fi); ok && int(uid) != os.Geteuid() {
			continue
		}
		if os.RemoveAll(p) == nil {
			n++
		}
	}
	return n
}

// writeExcl crea el archivo con O_EXCL|O_NOFOLLOW y modo 0600 (nunca sobrescribe ni sigue enlaces).
func writeExcl(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// walletFiles son los únicos archivos que un wallet puede aportar (los mismos que admite CheckWalletDir).
var walletFiles = []string{"cwallet.sso", "ewallet.p12", "sqlnet.ora", "tnsnames.ora"}

// WalletPath devuelve un directorio de wallet utilizable por el controlador y una función que lo libera.
//
// Dos disposiciones del directorio de credenciales:
//   - «<ref>/» como subdirectorio (pruebas, laboratorio): se valida con WalletDir; release no hace nada.
//   - archivos aplanados «<ref>_cwallet.sso», «<ref>_ewallet.p12»…: es lo que entrega systemd con
//     LoadCredential=<ref>:/ruta/al/directorio (aplana el contenido; NO crea el subdirectorio).
//     Se materializan en un directorio temporal 0700 del propio servicio (PrivateTmp), con archivos 0600, se
//     validan con CheckWalletDir y release los elimina.
func (s *Store) WalletPath(ref string) (string, func(), error) {
	noop := func() {}
	if !secretRe.MatchString(ref) {
		return "", noop, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	if _, err := os.Lstat(filepath.Join(s.dir, ref)); err == nil {
		d, err := s.WalletDir(ref)
		return d, noop, err
	}
	var present []string
	for _, n := range walletFiles {
		if _, err := os.Lstat(filepath.Join(s.dir, ref+"_"+n)); err == nil {
			present = append(present, n)
		}
	}
	if len(present) == 0 {
		return "", noop, fmt.Errorf("%w", ErrWalletMissing)
	}
	tmp, err := os.MkdirTemp("", walletTmpPrefix) // nombre aleatorio, creado con O_EXCL y 0700: nadie puede anticiparlo
	if err != nil {
		return "", noop, fmt.Errorf("%w", ErrWalletInsecure)
	}
	liveWallets.Store(tmp, struct{}{})
	release := func() { liveWallets.Delete(tmp); _ = os.RemoveAll(tmp) }
	if err := os.Chmod(tmp, 0o700); err != nil {
		release()
		return "", noop, fmt.Errorf("%w", ErrWalletInsecure)
	}
	for _, n := range present {
		b, err := config.ReadCredentialFile(s.dir, ref+"_"+n, maxPEM)
		if err != nil {
			release()
			return "", noop, fmt.Errorf("%w", ErrWalletInsecure)
		}
		werr := writeExcl(filepath.Join(tmp, n), b)
		for i := range b {
			b[i] = 0
		}
		if werr != nil {
			release()
			return "", noop, fmt.Errorf("%w", ErrWalletInsecure)
		}
	}
	d, err := CheckWalletDir(tmp, os.Geteuid())
	if err != nil {
		release()
		return "", noop, err
	}
	return d, release, nil
}

// CheckWalletDir es la comprobación pura (también la usan las pruebas y el diagnóstico).
func CheckWalletDir(dir string, euid int) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", fmt.Errorf("%w", ErrWalletInsecure)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w", ErrWalletMissing)
		}
		return "", fmt.Errorf("%w", ErrWalletInsecure)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || !ownerOK(fi, euid) || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w", ErrWalletInsecure)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("%w", ErrWalletInsecure)
	}
	found := 0
	for _, e := range ents {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || !ownerOK(info, euid) || info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%w", ErrWalletInsecure)
		}
		switch e.Name() {
		case "cwallet.sso", "ewallet.p12":
			found++
		case "sqlnet.ora", "tnsnames.ora":
		default:
			return "", fmt.Errorf("%w", ErrWalletInsecure) // archivos desconocidos: no se entregan al controlador
		}
	}
	if found == 0 {
		return "", fmt.Errorf("%w", ErrWalletMissing)
	}
	return dir, nil
}

func ownerOK(fi os.FileInfo, euid int) bool {
	uid, ok := fileOwner(fi)
	if !ok {
		return false
	}
	return int(uid) == euid || uid == 0
}
