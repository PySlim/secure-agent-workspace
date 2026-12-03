package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

const (
	pathConns   = "/etc/secure-executor/connections.json"
	walletsDir  = "/etc/secure-executor/wallets"
	maxPEMBytes = 64 << 10
)

// walletAllowed son los únicos archivos que un wallet puede contener (los mismos que admite el servidor).
var walletAllowed = map[string]bool{"cwallet.sso": true, "ewallet.p12": true, "sqlnet.ora": true, "tnsnames.ora": true}

// loadConns lee y VALIDA connections.json con el analizador del servidor. fs.ErrNotExist → no hay catálogo.
func (e *Env) loadConns() (*connections.Catalog, error) {
	b, err := e.read(pathConns)
	if err != nil {
		return nil, err
	}
	c, err := connections.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s is invalid: %w", pathConns, err)
	}
	return c, nil
}

// connRefs devuelve las credenciales de usuario, los PEM, el wallet y su contraseña que referencia una conexión.
func connRefs(c connections.Connection) (users, pems []string, wallet, walletPass string) {
	users = []string{c.Read.Secret}
	if c.Write != nil {
		users = append(users, c.Write.Secret)
	}
	for _, r := range []string{c.TLS.CARef, c.TLS.ClientCertRef, c.TLS.ClientKeyRef} {
		if r != "" {
			pems = append(pems, r)
		}
	}
	return users, pems, c.TLS.WalletRef, c.TLS.WalletPassRef
}

// checkPEMFile: archivo regular, no enlace, modo 0600 (o más estricto), 1 B – 64 KiB, root, y con cabecera PEM.
func (e *Env) checkPEMFile(sysPath string) error {
	fi, err := os.Lstat(e.P(sysPath))
	if err != nil {
		return fmt.Errorf("%s is missing", sysPath)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", sysPath)
	}
	if fi.Mode().Perm()&0177 != 0 {
		return fmt.Errorf("%s has mode %o (0600 is required)", sysPath, fi.Mode().Perm())
	}
	if fi.Size() == 0 || fi.Size() > maxPEMBytes {
		return fmt.Errorf("%s has an invalid size (%d)", sysPath, fi.Size())
	}
	if !e.NoChown {
		if uid, ok := fileUID(fi); ok && uid != 0 {
			return fmt.Errorf("%s is not owned by root", sysPath)
		}
	}
	b, err := os.ReadFile(e.P(sysPath))
	if err != nil || !bytes.Contains(b, []byte("-----BEGIN ")) {
		return fmt.Errorf("%s is not in PEM format", sysPath)
	}
	return nil
}

// checkWalletSys valida wallets/<ref>/: directorio 0700 (sin acceso de grupo/otros), solo archivos regulares 0600 con los
// nombres admitidos y al menos cwallet.sso o ewallet.p12. No lee el contenido.
func (e *Env) checkWalletSys(ref string) error {
	dir := walletsDir + "/" + ref
	fi, err := os.Lstat(e.P(dir))
	if err != nil {
		return fmt.Errorf("the wallet %s is missing", dir)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || fi.Mode().Perm()&077 != 0 {
		return fmt.Errorf("%s is not a private directory (0700)", dir)
	}
	ents, err := os.ReadDir(e.P(dir))
	if err != nil {
		return err
	}
	found := 0
	for _, x := range ents {
		info, err := os.Lstat(filepath.Join(e.P(dir), x.Name()))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0177 != 0 {
			return fmt.Errorf("%s/%s is not a regular 0600 file", dir, x.Name())
		}
		if !e.NoChown {
			if uid, ok := fileUID(info); ok && uid != 0 {
				return fmt.Errorf("%s/%s is not owned by root", dir, x.Name())
			}
		}
		if !walletAllowed[x.Name()] {
			return fmt.Errorf("%s contains a file that is not allowed (%q)", dir, x.Name())
		}
		if x.Name() == "cwallet.sso" || x.Name() == "ewallet.p12" {
			found++
		}
	}
	if found == 0 {
		return fmt.Errorf("%s contains neither cwallet.sso nor ewallet.p12", dir)
	}
	return nil
}

// connProblems comprueba el material de UNA conexión (existencia, tipo, modo y propietario; NUNCA el contenido).
func (e *Env) connProblems(c connections.Connection) []string {
	users, pems, wallet, wpass := connRefs(c)
	var out []string
	for _, r := range users {
		if err := e.checkSecretFile(credDir + "/" + r); err != nil {
			out = append(out, err.Error())
		}
	}
	for _, r := range pems {
		if err := e.checkPEMFile(credDir + "/" + r); err != nil {
			out = append(out, err.Error())
		}
	}
	if wallet != "" {
		if err := e.checkWalletSys(wallet); err != nil {
			out = append(out, err.Error())
		}
	}
	if wpass != "" {
		if err := e.checkSecretFile(credDir + "/" + wpass); err != nil {
			out = append(out, err.Error())
		}
	}
	return out
}

// validateConns valida connections.json (si existe), su coherencia con las cuentas Brevo y con la política, y el material de
// las conexiones HABILITADAS (error) y de las deshabilitadas (solo aviso). Devuelve el catálogo (nil si no existe).
func (e *Env) validateConns(cat *catalog, polBytes []byte) (*connections.Catalog, error) {
	conns, err := e.loadConns()
	if isNotExist(err) {
		conns = nil
	} else if err != nil {
		return nil, err
	}
	acc, err := config.Parse(mustCatalogBytes(cat))
	if err != nil {
		return nil, err
	}
	pol, err := auth.Parse(polBytes)
	if err != nil {
		return nil, fmt.Errorf("%s is invalid: %w", pathPolicy, err)
	}
	if err := pol.CheckConnections(conns, acc); err != nil {
		return nil, fmt.Errorf("policy and connections: %w", err)
	}
	if conns == nil {
		return nil, nil
	}
	var errs []string
	for _, c := range conns.Connections {
		probs := e.connProblems(c)
		switch {
		case len(probs) == 0:
		case c.Enabled:
			for _, p := range probs {
				errs = append(errs, fmt.Sprintf("connection %s: %s", c.Alias, p))
			}
		default:
			for _, p := range probs {
				e.logf("  warning: connection %s (disabled): %s", c.Alias, p)
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	if pol.Version == 1 {
		e.logf("  warning: the policy is v1: the connections exist but no identity has operations on them (denied by default)")
	}
	return conns, nil
}

func mustCatalogBytes(c *catalog) []byte {
	b, err := catalogBytes(c)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// connCredLines son las líneas LoadCredential que necesita el catálogo de conexiones.
func (e *Env) connCredLines(conns *connections.Catalog) []credLine {
	var out []credLine
	seen := map[string]bool{}
	add := func(name, path string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, credLine{name, path})
		}
	}
	if conns == nil {
		return nil
	}
	add("connections.json", pathConns)
	for _, c := range conns.Connections {
		users, pems, wallet, wpass := connRefs(c)
		for _, r := range append(users, pems...) {
			add(r, credDir+"/"+r)
		}
		if wallet != "" {
			add(wallet, walletsDir+"/"+wallet)
		}
		if wpass != "" {
			add(wpass, credDir+"/"+wpass)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
