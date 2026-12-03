// Package config define el catálogo local de cuentas (JSON, sin secretos) y la
// lectura segura de archivos entregados por systemd (CREDENTIALS_DIRECTORY).
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const (
	// CatalogCredential es el nombre, dentro de CREDENTIALS_DIRECTORY, del catálogo
	// (se entrega con LoadCredential=accounts.json:/etc/secure-executor/accounts.json).
	CatalogCredential = "accounts.json"
	// LegacyCredential es la credencial única de v0.1.
	LegacyCredential = "brevo_api_key"
	// LegacyAlias es el alias de la cuenta sintetizada cuando no hay catálogo (modo v0.1).
	LegacyAlias = "legacy"

	SchemaVersion   = 1
	MaxCatalogBytes = 64 << 10
	MaxAccounts     = 64
	MaxNameLen      = 80
)

var (
	aliasRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)
	// Identificador de credencial systemd: sin puntos, barras ni mayúsculas.
	credRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
)

// Account describe una cuenta Brevo. Nunca contiene la API Key.
type Account struct {
	ID         string `json:"id"`
	Alias      string `json:"alias"`
	Name       string `json:"name,omitempty"`
	Enabled    bool   `json:"enabled"`
	Credential string `json:"credential"`
}

// Legacy enlaza las rutas de LECTURA v0.1 (/brevo/templates…) a UNA cuenta fija del
// catálogo. El cliente nunca puede elegir otra. Desde F3 la escritura directa por rutas
// antiguas fue retirada: Writes solo admite false (true es un error de catálogo) y
// POST/PUT antiguos responden 410. Toda escritura exige preparación + aprobación.
type Legacy struct {
	Alias  string `json:"alias"`
	Writes bool   `json:"writes"`
}

type Catalog struct {
	Version  int
	Accounts []Account
	Legacy   *Legacy
	// Synthesized es true cuando no existe catálogo y se aplica el modo v0.1.
	Synthesized bool
}

type rawAccount struct {
	ID         string `json:"id"`
	Alias      string `json:"alias"`
	Name       string `json:"name"`
	Enabled    *bool  `json:"enabled"`
	Credential string `json:"credential"`
}

type rawCatalog struct {
	Version  int          `json:"version"`
	Accounts []rawAccount `json:"accounts"`
	Legacy   *Legacy      `json:"legacy"`
}

func ValidateAlias(s string) error {
	if !aliasRe.MatchString(s) {
		return fmt.Errorf("alias %q no válido (formato %s)", truncate(s), aliasRe.String())
	}
	return nil
}

func truncate(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// Parse valida estrictamente el catálogo. Devuelve todos los problemas encontrados.
func Parse(data []byte) (*Catalog, error) {
	if len(data) > MaxCatalogBytes {
		return nil, fmt.Errorf("catálogo supera %d bytes", MaxCatalogBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawCatalog
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("catálogo JSON inválido: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("catálogo JSON inválido: datos tras el documento")
	}
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if raw.Version != SchemaVersion {
		bad("version %d no soportada (se espera %d)", raw.Version, SchemaVersion)
	}
	// An empty list is valid: an executor used only for databases has no Brevo accounts (every Brevo request is then
	// denied, as for an account that does not exist). Without a catalog file at all, v0.1 compatibility still applies.
	if raw.Accounts == nil {
		bad("falta «accounts» (use [] si no hay cuentas de Brevo)")
	}
	if len(raw.Accounts) > MaxAccounts {
		bad("más de %d cuentas", MaxAccounts)
	}
	cat := &Catalog{Version: raw.Version, Legacy: raw.Legacy}
	ids, aliases, creds := map[string]int{}, map[string]int{}, map[string]int{}
	for i, a := range raw.Accounts {
		where := fmt.Sprintf("cuentas[%d]", i)
		if !idRe.MatchString(a.ID) {
			bad("%s: id %q no válido (formato %s)", where, truncate(a.ID), idRe.String())
		} else if j, dup := ids[a.ID]; dup {
			bad("%s: id %q duplicado (cuentas[%d])", where, a.ID, j)
		}
		ids[a.ID] = i
		if err := ValidateAlias(a.Alias); err != nil {
			bad("%s: %v", where, err)
		} else if j, dup := aliases[a.Alias]; dup {
			bad("%s: alias %q duplicado (cuentas[%d])", where, a.Alias, j)
		}
		aliases[a.Alias] = i
		if !credRe.MatchString(a.Credential) {
			bad("%s: credencial %q no válida (formato %s)", where, truncate(a.Credential), credRe.String())
		} else if j, dup := creds[a.Credential]; dup {
			bad("%s: la credencial %q ya la usa cuentas[%d]; cada cuenta necesita la suya", where, a.Credential, j)
		}
		creds[a.Credential] = i
		if a.Enabled == nil {
			bad("%s: falta «enabled» (true o false)", where)
		}
		if len(a.Name) > MaxNameLen || strings.IndexFunc(a.Name, unicode.IsControl) >= 0 {
			bad("%s: nombre demasiado largo o con caracteres de control", where)
		}
		acc := Account{ID: a.ID, Alias: a.Alias, Name: a.Name, Credential: a.Credential}
		if a.Enabled != nil {
			acc.Enabled = *a.Enabled
		}
		cat.Accounts = append(cat.Accounts, acc)
	}
	if raw.Legacy != nil {
		if _, ok := aliases[raw.Legacy.Alias]; !ok {
			bad("legacy.alias %q no existe en el catálogo", truncate(raw.Legacy.Alias))
		}
		if raw.Legacy.Writes {
			bad("legacy.writes=true ya no está soportado: la escritura directa por rutas v0.1 fue retirada (use preparación y aprobación)")
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("catálogo inválido: %w", errors.Join(errs...))
	}
	return cat, nil
}

// Synthesize reproduce v0.1 en SOLO LECTURA: una cuenta con la credencial brevo_api_key
// y las rutas antiguas de lectura vinculadas a ella.
func Synthesize() *Catalog {
	return &Catalog{
		Version:     SchemaVersion,
		Synthesized: true,
		Accounts: []Account{{ID: LegacyAlias, Alias: LegacyAlias, Name: "Cuenta v0.1 (modo compatibilidad)",
			Enabled: true, Credential: LegacyCredential}},
		Legacy: &Legacy{Alias: LegacyAlias, Writes: false},
	}
}

// ByID busca por identificador estable (los alias pueden renombrarse; el ID no).
func (c *Catalog) ByID(id string) (Account, bool) {
	for _, a := range c.Accounts {
		if a.ID == id {
			return a, true
		}
	}
	return Account{}, false
}

func (c *Catalog) ByAlias(alias string) (Account, bool) {
	for _, a := range c.Accounts {
		if a.Alias == alias {
			return a, true
		}
	}
	return Account{}, false
}

// Load lee el catálogo de dir/accounts.json. Si no existe, aplica el modo v0.1.
// Cualquier otro problema (ilegible, enlace, JSON/semántica inválidos) es error crítico.
func Load(dir string) (*Catalog, error) {
	data, err := ReadCredentialFile(dir, CatalogCredential, MaxCatalogBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return Synthesize(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer el catálogo: %w", err)
	}
	return Parse(data)
}

var ErrUnsafe = errors.New("archivo no seguro")

var fileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ReadCredentialFile lee dir/name rechazando rutas relativas, traversal, enlaces
// simbólicos, no regulares y archivos mayores que max. name nunca viene del cliente.
func ReadCredentialFile(dir, name string, max int64) ([]byte, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("%w: directorio de credenciales no absoluto", ErrUnsafe)
	}
	if !fileNameRe.MatchString(name) || strings.Contains(name, "..") || filepath.Base(name) != name {
		return nil, fmt.Errorf("%w: nombre no válido", ErrUnsafe)
	}
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: no es un archivo regular", ErrUnsafe)
	}
	f, err := os.OpenFile(p, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: no se pudo abrir", ErrUnsafe)
	}
	defer f.Close()
	fi2, err := f.Stat()
	if err != nil || !os.SameFile(fi, fi2) {
		return nil, fmt.Errorf("%w: el archivo cambió durante la apertura", ErrUnsafe)
	}
	if fi2.Size() > max {
		return nil, fmt.Errorf("%w: supera %d bytes", ErrUnsafe, max)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, fmt.Errorf("%w: lectura fallida", ErrUnsafe)
	}
	return b, nil
}
