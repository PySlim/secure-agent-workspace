// Secure Executor: custodia las API Keys de Brevo (entregadas por systemd) y expone
// una API local por socket Unix. Toda la lógica vive en internal/server.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/server"
)

const (
	socketPath      = "/run/secure-executor/executor.sock"
	adminSocketPath = "/run/secure-executor-admin/admin.sock"
	adminGroup      = "secure-exec-admin"
	stateDir        = "/var/lib/secure-executor"
)

func main() {
	if len(os.Args) >= 3 && len(os.Args) <= 5 && os.Args[1] == "check-config" {
		pol, conns := "", ""
		if len(os.Args) >= 4 {
			pol = os.Args[3]
		}
		if len(os.Args) == 5 {
			conns = os.Args[4]
		}
		if err := checkConfigConns(os.Args[2], pol, conns, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "Uso: secure-executor [check-config ACCOUNTS.json [POLICY.json [CONNECTIONS.json]]]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	err := server.Run(ctx, server.RunOptions{
		SocketPath:      socketPath,
		AdminSocketPath: adminSocketPath,
		AdminGroup:      adminGroup,
		StateDir:        stateDir,
		CredentialsDir:  os.Getenv("CREDENTIALS_DIRECTORY"),
	})
	if err != nil {
		log.Fatal("Secure Executor: ", err)
	}
}

// checkConfig valida catálogo (y opcionalmente política) SIN iniciar el servicio y sin
// leer credenciales: sirve para comprobar los archivos antes de reiniciar.
func checkConfig(path, policyPath string, w io.Writer) error {
	return checkConfigConns(path, policyPath, "", w)
}

// checkConfigConns valida además el catálogo de conexiones (opcional) y su coherencia con la política.
func checkConfigConns(path, policyPath, connsPath string, w io.Writer) error {
	b, err := config.ReadCredentialFile(dirOf(path), baseOf(path), config.MaxCatalogBytes)
	if err != nil {
		return err
	}
	cat, err := config.Parse(b)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "OK: catálogo válido, %d cuenta(s)\n", len(cat.Accounts))
	for _, a := range cat.Accounts {
		fmt.Fprintf(w, "  alias=%s id=%s habilitada=%v\n", a.Alias, a.ID, a.Enabled)
	}
	if cat.Legacy != nil {
		fmt.Fprintf(w, "  compatibilidad v0.1 (solo lectura): alias=%s\n", cat.Legacy.Alias)
	} else {
		fmt.Fprintln(w, "  compatibilidad v0.1: desactivada")
	}
	var conns *connections.Catalog
	if connsPath != "" {
		cb, err := config.ReadCredentialFile(dirOf(connsPath), baseOf(connsPath), connections.MaxCatalogBytes)
		if err != nil {
			return err
		}
		if conns, err = connections.Parse(cb); err != nil {
			return err
		}
		if err = conns.CheckAccounts(cat); err != nil {
			return err
		}
		fmt.Fprintf(w, "OK: catálogo de conexiones válido, %d conexión(es)\n", len(conns.Connections))
		for _, c := range conns.Connections {
			fmt.Fprintf(w, "  alias=%s id=%s motor=%s ambiente=%s habilitada=%v escritura=%v\n", c.Alias, c.ID, c.Engine, c.Environment, c.Enabled, c.CanWrite())
		}
	}
	if policyPath == "" {
		fmt.Fprintln(w, "ADVERTENCIA: sin política: el servicio denegará TODO acceso")
		return nil
	}
	pb, err := config.ReadCredentialFile(dirOf(policyPath), baseOf(policyPath), auth.MaxPolicyBytes)
	if err != nil {
		return err
	}
	pol, err := auth.Parse(pb)
	if err != nil {
		return err
	}
	if err := pol.CheckCatalog(cat); err != nil {
		return fmt.Errorf("política inválida: %w", err)
	}
	if err := pol.CheckConnections(conns, cat); err != nil {
		return fmt.Errorf("política inválida: %w", err)
	}
	fmt.Fprintf(w, "OK: política válida, %d identidades, %d permisos; aprobadores: %v\n", len(pol.Identities), len(pol.Grants), pol.HasApprovers())
	for _, i := range pol.Identities {
		fmt.Fprintf(w, "  %s uid=%d rol=%s\n", i.Name, i.UID, i.Role)
		for _, g := range pol.Grants {
			if g.Identity == i.Name {
				fmt.Fprintf(w, "    %s: %s\n", g.Account, strings.Join(g.Operations, ", "))
			}
		}
		for _, g := range pol.ConnGrants {
			if g.Identity == i.Name {
				fmt.Fprintf(w, "    conexión %s: %s\n", g.Connection, strings.Join(g.Operations, ", "))
			}
		}
	}
	return nil
}

func dirOf(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return filepath.Dir(a)
}

func baseOf(p string) string { return filepath.Base(p) }
