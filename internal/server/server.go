// Package server contiene las rutas HTTP del ejecutor (las mismas en producción y en
// pruebas), la autorización por identidad y el arranque sobre sockets Unix.
//
// Canal del agente (executor.sock). La identidad SIEMPRE sale de SO_PEERCRED:
//
//	GET  /health
//	GET  /v1/accounts                                  cuentas autorizadas para la identidad
//	GET  /v1/accounts/{alias}/brevo/templates          templates.list
//	GET  /v1/accounts/{alias}/brevo/templates/{id}     templates.get
//	POST /v1/accounts/{alias}/operations               PREPARA create/update (no escribe)
//	GET  /v1/operations[/{id}]  POST /v1/operations/{id}/cancel   solo las propias
//	GET  /brevo/templates[/{id}]                       compat. v0.1, SOLO lectura
//	POST|PUT /brevo/templates…                         410: escritura directa retirada
//
// Canal administrativo (admin.sock, otro socket y otro grupo; solo aprobadores):
//
//	GET  /admin/v1/operations[?state=]   GET /admin/v1/operations/{id}[/content]
//	POST /admin/v1/operations/{id}/approve | reject
package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/brevo"
	"example.com/secure-executor/internal/brevoconn"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/mailconn"
	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/oracle"
	"example.com/secure-executor/internal/postgres"
	"example.com/secure-executor/internal/secrets"
)

// maxPrepareBody: tamaño máximo del cuerpo de una solicitud de preparación.
const maxPrepareBody = 2 << 20

type Options struct {
	Catalog  *config.Catalog
	Resolver *accounts.Resolver
	Brevo    *brevo.Client
	Logger   *log.Logger
	// Policy nil → política vacía: se deniega todo (denegación por defecto).
	Policy *auth.Policy
	// Store nil → las escrituras quedan deshabilitadas (503 writes_disabled).
	Store *ops.Store
	// AdminChannel indica que el canal administrativo está disponible.
	AdminChannel bool
	Audit        audit.Sink
	// F2 (v0.3): catálogo de conexiones y almacén de operaciones de bases de datos. Aún sin rutas ni
	// drivers: se cargan, validan y quedan disponibles para F3. nil = comportamiento de v0.2.x.
	Connections *connections.Catalog
	DBOps       *dbops.Store
	Redactor    *secrets.Redactor
	// F3: lector de credenciales de conexiones y reloj para validar certificados TLS (pruebas).
	ConnStore *connections.Store
	TLSNow    func() time.Time
	Now       func() time.Time
	// AWSRunner ejecuta la AWS CLI de las conexiones aws (nil = la del sistema). Las pruebas lo sustituyen.
	AWSRunner *awscli.Runner
}

type Server struct {
	cat     *config.Catalog
	res     *accounts.Resolver
	conn    connector.Connector // conector de Brevo (única integración en v0.2.x)
	conns   *connections.Catalog
	cstore  *connections.Store
	pg      connector.Connector // conector PostgreSQL (lectura y escritura aprobada); nil si no hay catálogo de conexiones
	ora     connector.Connector // conector Oracle (SOLO lectura, F5-D); nil si no hay catálogo de conexiones
	aws     connector.Connector // conector AWS (llamadas a la AWS CLI con rol asumido, M5); nil si no hay catálogo de conexiones
	mail    connector.Connector // conector de correo (IMAP, SOLO lectura); nil si no hay catálogo de conexiones
	reg     *connector.Registry
	dbstore *dbops.Store
	red     *secrets.Redactor
	log     *log.Logger
	pol     *auth.Policy
	store   *ops.Store
	admin   bool
	aud     audit.Sink
	now     func() time.Time
	writeM  sync.Mutex // serializa ejecuciones contra Brevo (no hay PUT condicional)
	dbLockM sync.Mutex
	dbLocks map[string]*sync.Mutex // una escritura de BD a la vez por conexión
}

func New(o Options) *Server {
	l := o.Logger
	if l == nil {
		l = log.Default()
	}
	p := o.Policy
	if p == nil {
		p = auth.Empty()
	}
	a := o.Audit
	if a == nil {
		a = audit.ToLogger(l)
	}
	n := o.Now
	if n == nil {
		n = time.Now
	}
	red := o.Redactor
	if red == nil {
		red = secrets.Default()
	}
	// el depurador vigila además los secretos realmente cargados (fail-closed en la auditoría)
	a = audit.Guarded{Sink: a, Red: red}
	srv := &Server{conns: o.Connections, cstore: o.ConnStore, dbstore: o.DBOps, cat: o.Catalog, res: o.Resolver, conn: brevoconn.New(o.Brevo, l.Printf), red: red, log: l, pol: p, store: o.Store, admin: o.AdminChannel, aud: a, now: n}
	srv.reg = connector.NewRegistry()
	if err := srv.reg.Register(srv.conn); err != nil {
		panic("conector Brevo: " + err.Error())
	}
	if o.Connections != nil && o.Connections.Present && o.ConnStore != nil {
		srv.pg = postgres.New(postgres.Options{Catalog: o.Connections, Store: o.ConnStore, Red: red, Logf: l.Printf, Now: o.TLSNow})
		if err := srv.reg.Register(srv.pg); err != nil {
			panic("conector PostgreSQL: " + err.Error())
		}
		srv.ora = oracle.New(oracle.Options{Catalog: o.Connections, Store: o.ConnStore, Red: red, Logf: l.Printf, Now: o.TLSNow})
		if err := srv.reg.Register(srv.ora); err != nil {
			panic("conector Oracle: " + err.Error())
		}
		run := o.AWSRunner
		if run == nil {
			run = awscli.NewRunner("", connections.Caps.MaxBytes, time.Duration(connections.AWSCallTimeoutCapMs)*time.Millisecond, red.Add)
		}
		srv.aws = awsconn.New(awsconn.Options{Catalog: o.Connections, Runner: run})
		if err := srv.reg.Register(srv.aws); err != nil {
			panic("conector AWS: " + err.Error())
		}
		srv.mail = mailconn.New(mailconn.Options{Catalog: o.Connections, Store: o.ConnStore, Red: red, Now: o.TLSNow})
		if err := srv.reg.Register(srv.mail); err != nil {
			panic("conector de correo: " + err.Error())
		}
	}
	return srv
}

// target traduce una cuenta del catálogo al destino que recibe el conector.
func target(a config.Account) connector.Target { return connector.Target{ID: a.ID, Alias: a.Alias} }

// secret entrega al conector la credencial de la cuenta bajo demanda y la registra en el
// depurador para que nunca pueda aparecer en auditoría ni en respuestas.
func (s *Server) secret(a config.Account) connector.Secret {
	return func() (string, error) {
		k, err := s.res.Key(a)
		if err == nil {
			s.red.Add(k)
		}
		return k, err
	}
}

// writeFailure responde con el rechazo del conector (texto público depurado de secretos).
func (s *Server) writeFailure(w http.ResponseWriter, f *connector.Failure) {
	fail(w, f.Status, s.red.Scrub(f.Text()))
}

func (s *Server) writesEnabled() bool { return s.store != nil && s.admin && s.pol.HasApprovers() }

// AgentHandler: rutas del canal del agente.
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /v1/accounts", s.listAccounts)
	mux.HandleFunc("GET /v1/accounts/{alias}/brevo/templates", s.v2(auth.OpList, s.readOp(auth.OpList)))
	mux.HandleFunc("GET /v1/accounts/{alias}/brevo/templates/{id}", s.v2(auth.OpGet, s.readOp(auth.OpGet)))
	mux.HandleFunc("POST /v1/accounts/{alias}/operations", s.prepare)
	s.registerConnectionRoutes(mux)
	s.registerConnectionChangeRoutes(mux)
	mux.HandleFunc("GET /v1/operations", s.myOperations)
	mux.HandleFunc("GET /v1/operations/{id}", s.myOperation)
	mux.HandleFunc("POST /v1/operations/{id}/cancel", s.cancelOperation)
	if s.cat.Legacy != nil {
		mux.HandleFunc("GET /brevo/templates", s.v1(auth.OpList, s.readOp(auth.OpList)))
		mux.HandleFunc("GET /brevo/templates/{id}", s.v1(auth.OpGet, s.readOp(auth.OpGet)))
		mux.HandleFunc("POST /brevo/templates", s.gone)
		mux.HandleFunc("PUT /brevo/templates/{id}", s.gone)
	}
	return mux
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	jsonReply(w, 200, map[string]string{"service": "secure-executor", "status": "ok"})
}

// ---------- identidad, autorización y auditoría ----------

type who struct {
	id   auth.Identity
	cred auth.Cred
}

type rq struct {
	acct   config.Account
	legacy bool
}

type handler func(w http.ResponseWriter, r *http.Request, q rq)

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(b)
}

func (s *Server) emit(e audit.Event) {
	if e.Time.IsZero() {
		e.Time = s.now().UTC()
	}
	if err := s.aud.Write(e); err != nil {
		s.log.Printf("AUDIT-ERROR no se pudo registrar el evento %s: %v", e.Event, err)
	}
}

func (s *Server) emitStrict(e audit.Event) error {
	if e.Time.IsZero() {
		e.Time = s.now().UTC()
	}
	return s.aud.Write(e)
}

func (w who) fill(e *audit.Event) {
	uid := w.cred.UID
	e.RequesterName, e.RequesterUID, e.RequesterPID = w.id.Name, &uid, w.cred.PID
}

func credOnly(c auth.Cred, e *audit.Event) {
	uid := c.UID
	e.RequesterUID, e.RequesterPID = &uid, c.PID
}

// agent identifica al solicitante a partir de SO_PEERCRED (nunca de la petición).
func (s *Server) agent(w http.ResponseWriter, r *http.Request, event string) (who, bool) {
	cred, ok := auth.FromContext(r.Context())
	if !ok {
		s.emit(audit.Event{Event: event, Outcome: "denied", ErrorCode: "peer_unverified", HTTPStatus: 401})
		fail(w, 401, "peer_unverified: no se pudieron verificar las credenciales del proceso")
		return who{}, false
	}
	id, ok := s.pol.Identity(cred.UID)
	if !ok {
		e := audit.Event{Event: event, Outcome: "denied", ErrorCode: "identity_unknown", HTTPStatus: 403}
		credOnly(cred, &e)
		s.emit(e)
		fail(w, 403, "identity_unknown: identidad no autorizada")
		return who{}, false
	}
	me := who{id, cred}
	if id.Role != auth.RoleAgent {
		e := audit.Event{Event: event, Outcome: "denied", ErrorCode: "wrong_channel", HTTPStatus: 403}
		me.fill(&e)
		s.emit(e)
		fail(w, 403, "wrong_channel: un aprobador no usa el canal del agente")
		return who{}, false
	}
	return me, true
}

func (s *Server) deny(w http.ResponseWriter, me who, event, alias, op string, code int, tag, msg string) {
	e := audit.Event{Event: event, Outcome: "denied", ErrorCode: tag, HTTPStatus: code, AccountAlias: alias, Operation: op}
	me.fill(&e)
	s.emit(e)
	fail(w, code, tag+": "+msg)
}

// v2: identidad (SO_PEERCRED) → permiso explícito (identidad, cuenta, operación) → cuenta.
func (s *Server) v2(op string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me, ok := s.agent(w, r, "read")
		if !ok {
			return
		}
		alias := r.PathValue("alias")
		if config.ValidateAlias(alias) != nil {
			s.deny(w, me, "read", "", op, 400, "invalid_alias", "alias no válido (a-z, 0-9 y guion; 2-32 caracteres)")
			return
		}
		// Un alias sin permiso devuelve lo mismo exista o no: no permite enumerar cuentas.
		if !s.pol.Allowed(me.cred.UID, alias, op) {
			s.deny(w, me, "read", alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta cuenta y operación")
			return
		}
		a, ok := s.cat.ByAlias(alias)
		if !ok {
			s.deny(w, me, "read", alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta cuenta y operación")
			return
		}
		s.serveRead(w, r, me, a, op, false, h)
	}
}

// v1: rutas antiguas de LECTURA, ligadas a la cuenta legacy del catálogo.
func (s *Server) v1(op string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me, ok := s.agent(w, r, "read")
		if !ok {
			return
		}
		alias := s.cat.Legacy.Alias
		if !s.pol.Allowed(me.cred.UID, alias, op) {
			s.deny(w, me, "read", alias, op, 403, "not_authorized", "la identidad no tiene permiso para la cuenta de compatibilidad")
			return
		}
		a, ok := s.cat.ByAlias(alias)
		if !ok {
			fail(w, 500, "configuración inconsistente")
			return
		}
		s.serveRead(w, r, me, a, op, true, h)
	}
}

func (s *Server) serveRead(w http.ResponseWriter, r *http.Request, me who, a config.Account, op string, legacy bool, h handler) {
	if !a.Enabled {
		s.deny(w, me, "read", a.Alias, op, 403, "account_disabled", "cuenta deshabilitada")
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	h(sw, r, rq{acct: a, legacy: legacy})
	if sw.status == 0 {
		sw.status = 200
	}
	e := audit.Event{Event: "read", Outcome: "ok", HTTPStatus: sw.status, AccountAlias: a.Alias, AccountID: a.ID, Operation: op}
	if sw.status >= 400 {
		e.Outcome, e.ErrorCode = "error", "http_"+strconv.Itoa(sw.status)
	}
	if id, err := strconv.Atoi(r.PathValue("id")); err == nil {
		e.TemplateID = id
	}
	me.fill(&e)
	s.emit(e)
}

// ---------- tipos y utilidades ----------

func jsonReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) { http.Error(w, msg, code) }

// ---------- cuentas ----------

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "accounts.list")
	if !ok {
		return
	}
	type item struct {
		ID      string `json:"id"`
		Alias   string `json:"alias"`
		Name    string `json:"name,omitempty"`
		Enabled bool   `json:"enabled"`
		Status  string `json:"status"`
	}
	out := []item{}
	for _, alias := range s.pol.AccountsFor(me.cred.UID) {
		if a, ok := s.cat.ByAlias(alias); ok {
			out = append(out, item{a.ID, a.Alias, a.Name, a.Enabled, s.res.Status(a)})
		}
	}
	e := audit.Event{Event: "accounts.list", Outcome: "ok", HTTPStatus: 200, Operation: "accounts.list"}
	me.fill(&e)
	s.emit(e)
	jsonReply(w, 200, map[string]any{"count": len(out), "accounts": out})
}

// ---------- lectura (comunes a v1 y v2) ----------

// readOp delega la lectura en el conector. Identidad, permiso y cuenta ya los comprobó el núcleo.
func (s *Server) readOp(op connector.Op) handler {
	return func(w http.ResponseWriter, r *http.Request, q rq) {
		res, f := s.conn.Read(r.Context(), target(q.acct), s.secret(q.acct),
			connector.ReadRequest{Op: op, Params: map[string]string{"id": r.PathValue("id")}, Legacy: q.legacy})
		if f != nil {
			s.writeFailure(w, f)
			return
		}
		jsonReply(w, 200, res.Body)
	}
}

// gone: la escritura directa por rutas v0.1 ya no existe (F3).
func (s *Server) gone(w http.ResponseWriter, r *http.Request) {
	e := audit.Event{Event: "legacy_write", Outcome: "denied", ErrorCode: "direct_write_removed", HTTPStatus: 410, Operation: r.Method}
	if c, ok := auth.FromContext(r.Context()); ok {
		credOnly(c, &e)
	}
	s.emit(e)
	fail(w, 410, "direct_write_removed: la escritura directa fue retirada; prepare la operación en /v1/accounts/{alias}/operations y pida la aprobación de un operador")
}
