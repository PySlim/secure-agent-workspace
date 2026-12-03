// Package accounts resuelve alias → cuenta → credencial entregada por systemd.
// El cliente solo aporta el alias; el nombre del archivo de credencial sale
// únicamente del catálogo validado.
package accounts

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"example.com/secure-executor/internal/config"
)

// Errores distinguibles (errors.Is). Ninguno contiene secretos.
var (
	ErrInvalidAlias      = errors.New("invalid_alias")
	ErrUnknownAccount    = errors.New("unknown_account")
	ErrDisabled          = errors.New("account_disabled")
	ErrCredentialMissing = errors.New("credential_missing")
	ErrCredentialInvalid = errors.New("credential_invalid")
)

const (
	StatusAvailable         = "available"
	StatusDisabled          = "disabled"
	StatusCredentialMissing = "credential_missing"
	StatusCredentialInvalid = "credential_invalid"

	keyPrefix = "xkeysib-"
	maxKey    = 4096
)

type Resolver struct {
	cat *config.Catalog
	dir string
}

func New(cat *config.Catalog, credDir string) *Resolver { return &Resolver{cat: cat, dir: credDir} }

// Account valida el alias y exige que exista y esté habilitada.
func (r *Resolver) Account(alias string) (config.Account, error) {
	if err := config.ValidateAlias(alias); err != nil {
		return config.Account{}, fmt.Errorf("%w", ErrInvalidAlias)
	}
	a, ok := r.cat.ByAlias(alias)
	if !ok {
		return config.Account{}, fmt.Errorf("%w", ErrUnknownAccount)
	}
	if !a.Enabled {
		return a, fmt.Errorf("%w", ErrDisabled)
	}
	return a, nil
}

// ByID resuelve por ID estable (para operaciones ya preparadas) y exige cuenta habilitada.
func (r *Resolver) ByID(id string) (config.Account, error) {
	a, ok := r.cat.ByID(id)
	if !ok {
		return config.Account{}, fmt.Errorf("%w", ErrUnknownAccount)
	}
	if !a.Enabled {
		return a, fmt.Errorf("%w", ErrDisabled)
	}
	return a, nil
}

// Key lee la credencial de la cuenta (nunca registrar ni devolver el resultado).
func (r *Resolver) Key(a config.Account) (string, error) {
	if !a.Enabled {
		return "", fmt.Errorf("%w", ErrDisabled)
	}
	b, err := config.ReadCredentialFile(r.dir, a.Credential, maxKey)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w", ErrCredentialMissing)
		}
		return "", fmt.Errorf("%w", ErrCredentialInvalid)
	}
	k := strings.TrimSpace(string(b))
	if !strings.HasPrefix(k, keyPrefix) || len(k) == len(keyPrefix) || strings.ContainsAny(k, " \t\r\n\x00") {
		return "", fmt.Errorf("%w", ErrCredentialInvalid)
	}
	return k, nil
}

// Status informa el estado sin exponer la credencial.
func (r *Resolver) Status(a config.Account) string {
	if !a.Enabled {
		return StatusDisabled
	}
	_, err := r.Key(a)
	switch {
	case err == nil:
		return StatusAvailable
	case errors.Is(err, ErrCredentialMissing):
		return StatusCredentialMissing
	default:
		return StatusCredentialInvalid
	}
}

// List devuelve las cuentas ordenadas por alias.
func (r *Resolver) List() []config.Account {
	out := append([]config.Account(nil), r.cat.Accounts...)
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out
}
