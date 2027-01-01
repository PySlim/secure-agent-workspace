package server

// Rutas de LECTURA de conexiones de bases de datos (F3). Solo existen cuando hay catálogo de conexiones
// (connections.json); sin él, el servidor es idéntico a v0.2.x y estas rutas responden 404.
//
// Flujo de cada petición: identidad (SO_PEERCRED) → alias explícito → permiso (identidad × conexión ×
// operación; denegación uniforme) → conexión habilitada → conector (que recibe la credencial de LECTURA
// solo dentro del proceso) → auditoría ESTRICTA (si no se puede registrar, no se devuelve nada) → respuesta.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/mailconn"
	"example.com/secure-executor/internal/oracle"
)

const maxQueryBody = 128 << 10

func (s *Server) registerConnectionRoutes(mux *http.ServeMux) {
	if s.pg == nil {
		return
	}
	mux.HandleFunc("GET /v1/connections", s.listConnections)
	mux.HandleFunc("POST /v1/connections/{alias}/test", s.connRead(fixedOp(auth.OpDBTest), nil))
	mux.HandleFunc("GET /v1/connections/{alias}/schemas", s.connRead(fixedOp(auth.OpDBSchemaList), nil))
	mux.HandleFunc("GET /v1/connections/{alias}/tables", s.connRead(fixedOp(auth.OpDBTableList), func(r *http.Request) (map[string]string, *connector.Failure) {
		return map[string]string{"schema": r.URL.Query().Get("schema")}, nil
	}))
	mux.HandleFunc("GET /v1/connections/{alias}/columns", s.connRead(fixedOp(auth.OpDBColumnList), func(r *http.Request) (map[string]string, *connector.Failure) {
		return map[string]string{"table": r.URL.Query().Get("table")}, nil
	}))
	mux.HandleFunc("POST /v1/connections/{alias}/query", s.connRead(s.queryOp, queryParams))
	mux.HandleFunc("POST /v1/connections/{alias}/aws/call", s.connRead(fixedOp(auth.OpAWSCall), awsCallParams))
	for path, op := range map[string]string{"folders": auth.OpMailFolders, "search": auth.OpMailSearch, "get": auth.OpMailGet} {
		mux.HandleFunc("POST /v1/connections/{alias}/mail/"+path, s.connRead(fixedOp(op), mailParams(connector.Op(op))))
	}
}

// mailParams lleva la solicitud de correo tal cual al conector, que la valida.
func mailParams(op connector.Op) func(*http.Request) (map[string]string, *connector.Failure) {
	return func(r *http.Request) (map[string]string, *connector.Failure) {
		b, err := io.ReadAll(io.LimitReader(r.Body, mailconn.MaxRequestBytes+1))
		if err == nil {
			_, err = mailconn.ParseRequest(op, b)
		}
		if err != nil {
			return nil, &connector.Failure{Status: 400, Msg: "invalid_request: " + err.Error()}
		}
		return map[string]string{"request": string(b)}, nil
	}
}

// awsCallParams lleva la solicitud (servicio, operación, parámetros) tal cual al conector, que la valida.
func awsCallParams(r *http.Request) (map[string]string, *connector.Failure) {
	b, err := io.ReadAll(io.LimitReader(r.Body, awsconn.MaxRequestBytes+1))
	if err != nil || len(b) > awsconn.MaxRequestBytes {
		return nil, &connector.Failure{Status: 400, Msg: "invalid_request: solicitud ilegible o demasiado grande"}
	}
	if _, err := awsconn.ParseRequest(b); err != nil {
		return nil, &connector.Failure{Status: 400, Msg: "invalid_request: " + err.Error()}
	}
	return map[string]string{"request": string(b)}, nil
}

type queryReq struct {
	SQL     string    `json:"sql"`
	Args    []*string `json:"args"`
	MaxRows int       `json:"maxRows"`
}

func queryParams(r *http.Request) (map[string]string, *connector.Failure) {
	var q queryReq
	dec := json.NewDecoder(io.LimitReader(r.Body, maxQueryBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		return nil, &connector.Failure{Status: 400, Msg: "invalid_request: JSON inválido (sql, args, maxRows)"}
	}
	p := map[string]string{"sql": q.SQL}
	if q.Args != nil {
		b, _ := json.Marshal(q.Args)
		p["args"] = string(b)
	} else {
		p["args"] = "[]"
	}
	if q.MaxRows != 0 {
		p["max_rows"] = strconv.Itoa(q.MaxRows)
	}
	return p, nil
}

// fixedOp: operación de política independiente del motor (db.test, db.schema.list…).
func fixedOp(op string) func(string) string { return func(string) string { return op } }

// queryOp elige la operación de consulta según el MOTOR de la conexión (pg.query | ora.query). Un alias desconocido usa pg.query:
// la política lo denegará igual (denegación uniforme).
func (s *Server) queryOp(alias string) string {
	if c, ok := s.conns.ByAlias(alias); ok && c.Engine == connections.Oracle {
		return auth.OpOraQuery
	}
	return auth.OpPGQuery
}

// connectorFor devuelve el conector del motor de la conexión y la operación del conector que corresponde a la de política.
func (s *Server) connectorFor(c connections.Connection, policyOp string) (connector.Connector, connector.Op, bool) {
	switch c.Engine {
	case connections.Postgres:
		return s.pg, connector.Op(policyOp), s.pg != nil
	case connections.Oracle:
		op, ok := oracle.PolicyOp(policyOp)
		return s.ora, op, ok && s.ora != nil
	case connections.AWS:
		return s.aws, connector.Op(policyOp), policyOp == auth.OpAWSCall && s.aws != nil
	case connections.Mail:
		return s.mail, connector.Op(policyOp), readOpsOf(c.Engine)[policyOp] && s.mail != nil
	}
	return nil, "", false
}

// readOpsOf: operaciones de LECTURA de la política que aplican a un motor (las de escritura no se anuncian).
func readOpsOf(engine string) map[string]bool {
	switch engine {
	case connections.Postgres:
		return map[string]bool{auth.OpDBTest: true, auth.OpDBSchemaList: true, auth.OpDBTableList: true, auth.OpDBColumnList: true, auth.OpPGQuery: true}
	case connections.Oracle:
		return map[string]bool{auth.OpDBTest: true, auth.OpDBSchemaList: true, auth.OpDBTableList: true, auth.OpDBColumnList: true, auth.OpOraQuery: true}
	case connections.AWS:
		return map[string]bool{auth.OpAWSCall: true}
	case connections.Mail:
		return map[string]bool{auth.OpMailFolders: true, auth.OpMailSearch: true, auth.OpMailGet: true}
	}
	return nil
}

func (s *Server) connAudit(me who, event string, c *connections.Connection, alias, op string) audit.Event {
	e := audit.Event{Event: event, Outcome: "ok", AccountAlias: "", Operation: op, Connector: "postgresql", Connection: alias}
	if c != nil {
		e.AccountID, e.Connector, e.Environment = c.ID, c.Engine, c.Environment
	} else if x, ok := s.conns.ByAlias(alias); ok {
		e.Connector = x.Engine
	}
	me.fill(&e)
	return e
}

// secretFor entrega al conector la contraseña de LECTURA (único rol que se usa en F3).
func (s *Server) connSecret(c connections.Connection) connector.Secret {
	return func() (string, error) {
		sec, err := s.cstore.Load(c, connections.RoleRead)
		if err != nil {
			return "", err
		}
		defer sec.Zero()
		return string(sec.Bytes()), nil
	}
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "connections.list")
	if !ok {
		return
	}
	type item struct {
		ID          string   `json:"id"`
		Alias       string   `json:"alias"`
		Engine      string   `json:"engine"`
		Project     string   `json:"project"`
		Environment string   `json:"environment"`
		Enabled     bool     `json:"enabled"`
		Status      string   `json:"status"`
		Mode        string   `json:"mode"`
		Operations  []string `json:"operations"`
		Schemas     []string `json:"schemas"`
		// Writes: «approval» (prepara escrituras que un operador aprueba) o «auto» (se ejecutan al prepararlas);
		// se omite si la identidad no puede preparar escrituras sobre la conexión.
		Writes string `json:"writes,omitempty"`
		// Migrations: igual que Writes, para migraciones (scripts con DDL).
		Migrations string `json:"migrations,omitempty"`
		// AWS: región, cuenta y escrituras permitidas de una conexión aws.
		AWS *awsInfo `json:"aws,omitempty"`
		// Mail: las carpetas visibles de una conexión mail.
		Mail *mailInfo `json:"mail,omitempty"`
	}
	out := []item{}
	for _, alias := range s.pol.ConnectionsFor(me.cred.UID) {
		c, ok := s.conns.ByAlias(alias)
		if !ok {
			continue
		}
		st, _ := s.cstore.Status(c)
		var ops []string // solo lecturas del motor de la conexión: las escrituras no se anuncian como operaciones de lectura
		reads := readOpsOf(c.Engine)
		for _, o := range s.pol.ConnOps(me.cred.UID, alias) {
			if reads[o] {
				ops = append(ops, o)
			}
		}
		mode := func(op string) string {
			if !s.pol.AllowedConn(me.cred.UID, alias, op) || !auth.OpEngineMatches(op, c.Engine) || !c.CanWrite() || c.Environment == connections.EnvProd {
				return ""
			}
			if s.pol.AutoApproved(me.cred.UID, alias, op) {
				return "auto"
			}
			return "approval"
		}
		it := item{c.ID, c.Alias, c.Engine, c.Project, c.Environment, c.Enabled, st, "read", ops, c.Schemas, mode(auth.OpPGChange), mode(auth.OpPGMigrate), nil, nil}
		if c.Mail != nil {
			it.Schemas, it.Mail = []string{}, &mailInfo{Folders: c.Mail.Folders}
		}
		if c.Engine == connections.AWS && c.AWS != nil {
			it.Writes, it.Schemas = mode(auth.OpAWSChange), []string{}
			ai := &awsInfo{Region: c.AWS.Region, Account: c.AWS.AccountID}
			if it.Writes != "" {
				ai.AllowedWrites = c.AWS.AllowedWrites
			}
			it.AWS = ai
		}
		out = append(out, it)
	}
	e := s.connAudit(me, "connections.list", nil, "", "connections.list")
	e.HTTPStatus = 200
	if err := s.emitStrict(e); err != nil {
		s.log.Printf("AUDIT-ERROR connections.list: %v", err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; no se devuelve nada")
		return
	}
	noStore(w)
	jsonReply(w, 200, map[string]any{"count": len(out), "connections": out})
}

type mailInfo struct {
	Folders []string `json:"folders"`
}

type awsInfo struct {
	Region        string   `json:"region"`
	Account       string   `json:"account"`
	AllowedWrites []string `json:"allowedWrites,omitempty"`
}

func noStore(w http.ResponseWriter) { w.Header().Set("Cache-Control", "no-store") }

// connRead construye el manejador de una operación de lectura sobre una conexión.
func (s *Server) connRead(opFn func(alias string) string, params func(*http.Request) (map[string]string, *connector.Failure)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me, ok := s.agent(w, r, "db.read")
		if !ok {
			return
		}
		alias := r.PathValue("alias")
		op := opFn(alias)
		deny := func(code int, tag, msg string) {
			e := s.connAudit(me, "db.read", nil, alias, op)
			e.Outcome, e.ErrorCode, e.HTTPStatus = "denied", tag, code
			if config.ValidateAlias(alias) != nil {
				e.Connection = ""
			}
			if err := s.emitStrict(e); err != nil {
				s.log.Printf("AUDIT-ERROR db.read: %v", err)
				fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
				return
			}
			fail(w, code, tag+": "+msg)
		}
		if config.ValidateAlias(alias) != nil {
			deny(400, "invalid_alias", "alias no válido (a-z, 0-9 y guion; 2-32 caracteres)")
			return
		}
		// denegación uniforme: no se distingue una conexión inexistente de una sin permiso
		if !s.pol.AllowedConn(me.cred.UID, alias, op) {
			deny(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
			return
		}
		c, err := s.conns.Resolve(alias)
		switch err {
		case nil:
		case connections.ErrDisabled:
			deny(403, "connection_disabled", "conexión deshabilitada")
			return
		default:
			deny(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
			return
		}
		p := map[string]string{}
		if params != nil {
			var f *connector.Failure
			if p, f = params(r); f != nil {
				deny(f.Status, "invalid_request", strings.TrimPrefix(f.Msg, "invalid_request: "))
				return
			}
		}
		cn, cop, ok := s.connectorFor(c, op)
		if !ok {
			deny(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
			return
		}
		res, f := cn.Read(r.Context(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connSecret(c), connector.ReadRequest{Op: cop, Params: p})
		e := s.connAudit(me, "db.read", &c, alias, op)
		if op == auth.OpPGQuery || op == auth.OpOraQuery {
			h := sha256.Sum256([]byte(p["sql"]))
			e.PayloadSHA256 = hex.EncodeToString(h[:])
		}
		if op == auth.OpAWSCall || c.Engine == connections.Mail {
			h := sha256.Sum256([]byte(p["request"]))
			e.PayloadSHA256 = hex.EncodeToString(h[:])
		}
		if f != nil {
			e.Outcome, e.ErrorCode, e.HTTPStatus = "error", f.Tag, f.Status
			if f.Tag == "" {
				e.ErrorCode = "http_" + strconv.Itoa(f.Status)
			}
			if err := s.emitStrict(e); err != nil {
				s.log.Printf("AUDIT-ERROR db.read: %v", err)
				fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
				return
			}
			s.writeFailure(w, f)
			return
		}
		e.HTTPStatus = 200
		if tv, ok := res.Body.(connector.TargetVerified); ok {
			e.TargetCheck = tv.VerifiedTarget()
		}
		if ar, ok := res.Body.(connector.AuditResource); ok {
			e.Resource = ar.AuditResource()
		}
		if m, ok := res.Body.(connector.Measured); ok {
			e.Rows, e.ResultBytes, e.DurationMs, e.Truncated = m.Metrics()
		}
		// AUDITORÍA FAIL-CLOSED: si no se puede registrar, el resultado se descarta y no sale del proceso
		if err := s.emitStrict(e); err != nil {
			s.log.Printf("AUDIT-ERROR db.read: %v", err)
			fail(w, 500, "audit_failure: no se pudo registrar la auditoría; resultado descartado")
			return
		}
		noStore(w)
		jsonReply(w, 200, res.Body)
	}
}
