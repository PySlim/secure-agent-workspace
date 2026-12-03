package accounts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/config"
)

const (
	keyA = "xkeysib-FAKE-AAAA-0000000000000001"
	keyB = "xkeysib-FAKE-BBBB-0000000000000002"
)

func setup(t *testing.T) (*Resolver, string) {
	t.Helper()
	d := t.TempDir()
	put := func(n, c string) {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("cred_a", keyA+"\n")
	put("cred_b", keyB)
	put("cred_bad", "no-es-una-clave")
	put("cred_multi", "xkeysib-aaa\nxkeysib-bbb")
	put("cred_empty", "  \n")
	put("cred_prefix_only", "xkeysib-")
	put("cred_space", "xkeysib-aa bb")
	put("cred_off", keyA) // cuenta deshabilitada con credencial presente
	// enlace simbólico hacia la credencial de OTRA cuenta
	if err := os.Symlink(filepath.Join(d, "cred_b"), filepath.Join(d, "cred_link")); err != nil {
		t.Fatal(err)
	}
	_ = os.Mkdir(filepath.Join(d, "cred_dir"), 0700)
	mk := func(id, alias, cred string, en bool) config.Account {
		return config.Account{ID: id, Alias: alias, Credential: cred, Enabled: en}
	}
	cat := &config.Catalog{Version: 1, Accounts: []config.Account{
		mk("acct-a", "cuenta-a", "cred_a", true),
		mk("acct-b", "cuenta-b", "cred_b", true),
		mk("acct-off", "apagada", "cred_off", false),
		mk("acct-miss", "ausente", "cred_missing", true),
		mk("acct-bad", "malformada", "cred_bad", true),
		mk("acct-multi", "multilinea", "cred_multi", true),
		mk("acct-empty", "vacia", "cred_empty", true),
		mk("acct-pre", "soloprefijo", "cred_prefix_only", true),
		mk("acct-sp", "espacio", "cred_space", true),
		mk("acct-link", "enlazada", "cred_link", true),
		mk("acct-dir", "directorio", "cred_dir", true),
	}}
	return New(cat, d), d
}

func TestAccountYKey(t *testing.T) {
	r, _ := setup(t)
	a, err := r.Account("cuenta-a")
	if err != nil {
		t.Fatal(err)
	}
	k, err := r.Key(a)
	if err != nil || k != keyA {
		t.Fatalf("clave A: %v", err)
	}
	b, _ := r.Account("cuenta-b")
	if k, err = r.Key(b); err != nil || k != keyB {
		t.Fatalf("clave B: %v", err)
	}
}

func TestErroresDeCuenta(t *testing.T) {
	r, _ := setup(t)
	for alias, want := range map[string]error{
		"":             ErrInvalidAlias,
		"A":            ErrInvalidAlias,
		"../x":         ErrInvalidAlias,
		"cuenta_a":     ErrInvalidAlias,
		"no-existe":    ErrUnknownAccount,
		"cuenta-a-mas": ErrUnknownAccount,
		"apagada":      ErrDisabled,
	} {
		if _, err := r.Account(alias); !errors.Is(err, want) {
			t.Errorf("%q: %v, quería %v", alias, err, want)
		}
	}
}

func TestErroresDeCredencial(t *testing.T) {
	r, _ := setup(t)
	for alias, want := range map[string]error{
		"ausente":     ErrCredentialMissing,
		"malformada":  ErrCredentialInvalid,
		"multilinea":  ErrCredentialInvalid,
		"vacia":       ErrCredentialInvalid,
		"soloprefijo": ErrCredentialInvalid,
		"espacio":     ErrCredentialInvalid,
		"enlazada":    ErrCredentialInvalid, // no se sigue el enlace hacia la clave de otra cuenta
		"directorio":  ErrCredentialInvalid,
	} {
		a, err := r.Account(alias)
		if err != nil {
			t.Fatalf("%s: %v", alias, err)
		}
		k, err := r.Key(a)
		if !errors.Is(err, want) || k != "" {
			t.Errorf("%s: err=%v key=%q, quería %v", alias, err, k, want)
		}
		if err != nil && (strings.Contains(err.Error(), "xkeysib") || strings.Contains(err.Error(), "FAKE")) {
			t.Errorf("%s: el error filtra contenido de la credencial: %v", alias, err)
		}
	}
	off, _ := r.cat.ByAlias("apagada")
	if _, err := r.Key(off); !errors.Is(err, ErrDisabled) {
		t.Errorf("Key de cuenta deshabilitada debe fallar sin leer: %v", err)
	}
}

func TestStatus(t *testing.T) {
	r, _ := setup(t)
	want := map[string]string{
		"cuenta-a": StatusAvailable, "cuenta-b": StatusAvailable, "apagada": StatusDisabled,
		"ausente": StatusCredentialMissing, "malformada": StatusCredentialInvalid, "enlazada": StatusCredentialInvalid,
	}
	for alias, st := range want {
		a, _ := r.cat.ByAlias(alias)
		if got := r.Status(a); got != st {
			t.Errorf("%s: %s, quería %s", alias, got, st)
		}
	}
}

func TestListOrdenada(t *testing.T) {
	r, _ := setup(t)
	l := r.List()
	for i := 1; i < len(l); i++ {
		if l[i-1].Alias >= l[i].Alias {
			t.Fatalf("no ordenada: %v", l)
		}
	}
	l[0].Alias = "mutado"
	if r.List()[0].Alias == "mutado" {
		t.Fatal("List debe devolver una copia")
	}
}
