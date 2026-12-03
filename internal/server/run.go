package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevo"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/postgres"
	"example.com/secure-executor/internal/secrets"
)

// RunOptions agrupa todo lo inyectable del arranque. Producción fija las rutas
// (socket del agente, socket administrativo, directorio de estado) y el grupo del
// socket administrativo; las pruebas usan valores temporales.
type RunOptions struct {
	SocketPath      string
	AdminSocketPath string // "" → sin canal administrativo → escrituras deshabilitadas
	AdminGroup      string // grupo propietario del socket administrativo ("" → el del proceso)
	StateDir        string // "" → sin almacén → escrituras deshabilitadas
	CredentialsDir  string
	Brevo           *brevo.Client
	Logger          *log.Logger
	Ready           chan<- struct{}
	// Peer solo para pruebas; nil usa SO_PEERCRED.
	Peer auth.PeerFunc
	// TLSNow fija el reloj usado para validar certificados TLS de las conexiones (solo pruebas).
	TLSNow func() time.Time
	// AllowSharedAdminGroup SOLO para pruebas en equipos donde el usuario no tiene un grupo
	// suplementario distinto del primario. Producción nunca lo activa.
	AllowSharedAdminGroup bool
}

// Run carga catálogo, política y almacén, y sirve hasta que ctx se cancele.
//
// Política de errores:
//   - Críticos (no se inicia): CREDENTIALS_DIRECTORY ausente; catálogo o política
//     ilegibles/inválidos (incluye permisos que apuntan a cuentas inexistentes);
//     directorio de estado inutilizable (permisos laxos, no escribible); socket ocupado.
//   - Aislados por cuenta: credencial ausente/inválida, cuenta deshabilitada.
//   - Fail-closed para escrituras: sin StateDir, sin aprobadores o sin canal
//     administrativo (grupo inexistente, socket no creable) el servicio arranca en
//     lectura y toda preparación responde 503 writes_disabled.
//   - Sin policy.json: política vacía → se deniega todo (salvo /health).
func Run(ctx context.Context, o RunOptions) error {
	l := o.Logger
	if l == nil {
		l = log.Default()
	}
	if o.CredentialsDir == "" {
		return errors.New("CREDENTIALS_DIRECTORY ausente")
	}
	cat, err := config.Load(o.CredentialsDir)
	if err != nil {
		return err
	}
	res := accounts.New(cat, o.CredentialsDir)
	if cat.Synthesized {
		a, _ := cat.ByAlias(config.LegacyAlias)
		if _, err := res.Key(a); err != nil {
			return fmt.Errorf("credencial: %w", err)
		}
		l.Printf("Modo compatibilidad v0.1: sin catálogo; cuenta única «%s» (solo lectura)", config.LegacyAlias)
	}
	for _, a := range res.List() {
		l.Printf("Cuenta alias=%s id=%s estado=%s", a.Alias, a.ID, res.Status(a))
	}

	pol := auth.Empty()
	data, err := config.ReadCredentialFile(o.CredentialsDir, auth.CredentialName, auth.MaxPolicyBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		l.Printf("ADVERTENCIA: sin %s: política vacía, se deniega TODO acceso (salvo /health)", auth.CredentialName)
	case err != nil:
		return fmt.Errorf("no se pudo leer la política: %w", err)
	default:
		if pol, err = auth.Parse(data); err != nil {
			return err
		}
		if err = pol.CheckCatalog(cat); err != nil {
			return fmt.Errorf("política inválida: %w", err)
		}
		l.Printf("Política cargada: %d identidades, %d permisos", len(pol.Identities), len(pol.Grants))
	}

	// Catálogo de conexiones (F2, opcional): solo se interpreta y valida; en esta fase no hay drivers ni
	// conexiones reales. Sin connections.json el servicio se comporta exactamente como v0.2.x.
	conns, err := connections.Load(o.CredentialsDir)
	if err != nil {
		return err
	}
	// CheckConnections cruza la política con el catálogo de conexiones Y comprueba la coherencia del
	// catálogo con las cuentas Brevo (alias y credenciales disjuntos).
	if err = pol.CheckConnections(conns, cat); err != nil {
		return fmt.Errorf("política y conexiones: %w", err)
	}
	if conns.Present {
		for _, c := range conns.Connections {
			l.Printf("Conexión alias=%s id=%s motor=%s ambiente=%s habilitada=%v escritura=%v (catálogo validado; sin drivers en esta versión)",
				c.Alias, c.ID, c.Engine, c.Environment, c.Enabled, c.CanWrite())
		}
	}
	red := secrets.Default()
	if conns.Present {
		// un wallet Oracle reconstruido en un temporal vive solo lo que dura una consulta: al arrancar se retiran los residuos de
		// un proceso anterior y al terminar (señal incluida) se retiran los vigentes
		if n := connections.SweepStaleWallets(); n > 0 {
			l.Printf("ADVERTENCIA: se retiraron %d directorio(s) temporal(es) de wallet de una ejecución anterior", n)
		}
		defer connections.ReleaseAllWallets()
	}
	if conns.Present {
		if names := postgres.EnvVars(); len(names) > 0 {
			l.Printf("ADVERTENCIA: variables de entorno PG* presentes (%s): el conector PostgreSQL se negará a conectar mientras existan", strings.Join(names, ", "))
		}
	}

	var sinks audit.Multi = audit.Multi{audit.ToLogger(l)}
	var store *ops.Store
	var dbstore *dbops.Store
	if o.StateDir != "" {
		if store, err = ops.Open(filepath.Join(o.StateDir, "operations"), StoreLimits(pol), nil); err != nil {
			return fmt.Errorf("almacén de operaciones: %w", err)
		}
		for _, w := range store.Warnings {
			l.Printf("ADVERTENCIA almacén: %s", w)
		}
		if conns.Present { // el almacén de bases de datos solo existe si hay catálogo de conexiones
			if dbstore, err = dbops.Open(filepath.Join(o.StateDir, dbops.DirName), StoreLimits(pol), red, nil); err != nil {
				return fmt.Errorf("almacén de operaciones de bases de datos: %w", err)
			}
			for _, w := range dbstore.Warnings {
				l.Printf("ADVERTENCIA almacén-bd: %s", w)
			}
		}
		af, err := audit.OpenFile(filepath.Join(o.StateDir, "audit.jsonl"))
		if err != nil {
			return fmt.Errorf("auditoría: %w", err)
		}
		defer af.Close()
		sinks = append(sinks, af)
	} else {
		l.Printf("ADVERTENCIA: sin directorio de estado: escrituras deshabilitadas")
	}

	br := o.Brevo
	if br == nil {
		br = brevo.New()
	}
	peer := o.Peer
	if peer == nil {
		peer = auth.PeerCred
	}

	ln, err := listenUnix(o.SocketPath, 0660, -1)
	if err != nil {
		return err
	}
	var adminLn net.Listener
	if store != nil && o.AdminSocketPath != "" && (pol.HasApprovers() || pol.HasConnApprovers()) {
		gid := -1
		if o.AdminGroup != "" {
			g, gerr := user.LookupGroup(o.AdminGroup)
			if gerr == nil {
				gid, gerr = strconv.Atoi(g.Gid)
			}
			if gerr != nil {
				gid = -2
				l.Printf("ADVERTENCIA: grupo administrativo %q no disponible: sin canal de aprobación", o.AdminGroup)
			}
		}
		if gid != -2 {
			// Los permisos del directorio administrativo se ESTABLECEN y VERIFICAN de forma
			// explícita; cualquier discrepancia deniega (sin canal → escrituras deshabilitadas).
			if derr := secureAdminDir(o.SocketPath, o.AdminSocketPath, gid, o.AllowSharedAdminGroup); derr != nil {
				l.Printf("ADVERTENCIA: directorio administrativo inseguro (%v): sin canal de aprobación", derr)
			} else if adminLn, err = listenUnix(o.AdminSocketPath, 0660, gid); err != nil {
				l.Printf("ADVERTENCIA: no se pudo abrir el socket administrativo (%v): escrituras deshabilitadas", err)
				adminLn = nil
			}
		}
	}
	if adminLn == nil {
		l.Printf("ADVERTENCIA: canal administrativo no disponible: toda preparación de escritura será rechazada (writes_disabled)")
	}
	s := New(Options{Catalog: cat, Resolver: res, Brevo: br, Logger: l, Policy: pol, Store: store, AdminChannel: adminLn != nil, Audit: sinks, Connections: conns, DBOps: dbstore, Redactor: red, ConnStore: connections.NewStore(o.CredentialsDir, red), TLSNow: o.TLSNow})
	l.Println("Secure Executor iniciado")
	if o.Ready != nil {
		close(o.Ready)
	}

	errc := make(chan error, 2)
	servers := []*http.Server{}
	start := func(ln net.Listener, h http.Handler) {
		srv := newHTTPServer(h, peer)
		servers = append(servers, srv)
		go func() { errc <- srv.Serve(ln) }()
	}
	start(ln, s.AgentHandler())
	paths := []string{o.SocketPath}
	if adminLn != nil {
		start(adminLn, s.AdminHandler())
		paths = append(paths, o.AdminSocketPath)
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
		err = nil
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(sctx)
	}
	for _, p := range paths {
		_ = os.Remove(p)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newHTTPServer(h http.Handler, peer auth.PeerFunc) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			cred, err := peer(c)
			return auth.WithPeer(ctx, cred, err)
		},
	}
}

// listenUnix crea el socket con el modo indicado; gid >= 0 cambia el grupo propietario
// (un proceso sin privilegios solo puede asignar un grupo al que pertenece).
func listenUnix(path string, mode os.FileMode, gid int) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("ruta ocupada, no es socket")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// El socket nace ya con el modo final (sin ventana con permisos más amplios).
	old := syscall.Umask(int(^mode & 0777))
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		if err = os.Chown(path, -1, gid); err != nil {
			ln.Close()
			os.Remove(path)
			return nil, fmt.Errorf("chown del socket: %w", err)
		}
	}
	if err = os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// forbiddenAdminDirs no pueden ser el directorio del socket administrativo: son compartidos
// y cambiarles el modo o el grupo sería peligroso e ineficaz.
var forbiddenAdminDirs = map[string]bool{"/": true, "/run": true, "/var/run": true, "/tmp": true, "/var/tmp": true, "/dev/shm": true, "/var": true, "/var/lib": true, "/etc": true, "/usr": true, "/home": true}

// secureAdminDir establece y verifica el directorio del socket administrativo:
//   - es un directorio DEDICADO (no el del socket del agente, no un directorio compartido
//     del sistema, sin enlaces simbólicos, solo puede contener sockets antiguos);
//   - pertenece al usuario del servicio;
//   - su grupo es el grupo administrativo (gid ≥ 0) y su modo exactamente 0750 (0700 si no
//     hay grupo): ni «otros» ni el grupo del agente pueden atravesarlo;
//   - el grupo administrativo no es el del socket del agente (si lo fuera, el agente
//     alcanzaría el canal de aprobación).
//
// El propietario del directorio (el servicio, creado por RuntimeDirectory=) puede asignarle
// un grupo al que pertenece. Si algo no se puede establecer o verificar, devuelve error.
func secureAdminDir(agentSock, adminSock string, gid int, allowShared bool) error {
	dir := filepath.Clean(filepath.Dir(adminSock))
	if forbiddenAdminDirs[dir] {
		return fmt.Errorf("%s es un directorio compartido, no dedicado", dir)
	}
	if dir == filepath.Clean(filepath.Dir(agentSock)) {
		return errors.New("el directorio administrativo coincide con el del socket del agente")
	}
	var ast syscall.Stat_t
	if err := syscall.Stat(agentSock, &ast); err != nil {
		return fmt.Errorf("socket del agente: %w", err)
	}
	if gid >= 0 && int(ast.Gid) == gid && !allowShared {
		return fmt.Errorf("el grupo administrativo (%d) es el del socket del agente", gid)
	}
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		fi, err = os.Lstat(dir)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("no es un directorio (o es un enlace simbólico)")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("el directorio no pertenece al usuario del servicio")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Type()&os.ModeSocket == 0 {
			return fmt.Errorf("el directorio contiene %q: no es dedicado", e.Name())
		}
	}
	want := os.FileMode(0700)
	if gid >= 0 {
		want = 0750
		if err = os.Chown(dir, -1, gid); err != nil {
			return fmt.Errorf("no se pudo asignar el grupo administrativo: %w", err)
		}
	}
	if err = os.Chmod(dir, want); err != nil {
		return err
	}
	fi, err = os.Lstat(dir)
	if err != nil {
		return err
	}
	st = fi.Sys().(*syscall.Stat_t)
	if fi.Mode().Perm() != want || int(st.Uid) != os.Geteuid() || (gid >= 0 && int(st.Gid) != gid) {
		return fmt.Errorf("verificación fallida: modo %o, propietario %d:%d", fi.Mode().Perm(), st.Uid, st.Gid)
	}
	return nil
}
