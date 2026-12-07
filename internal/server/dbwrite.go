package server

// Escrituras de PostgreSQL con aprobación humana (F4): rutas del AGENTE (preparar, estado, cancelar) y del canal ADMINISTRATIVO
// (revisar, aprobar, rechazar, conciliar). Mismo modelo que Brevo: el agente solo PREPARA (queda una operación pendiente e
// inmutable en operations-db/); un aprobador distinto (root) la revisa y la aprueba por otro canal; el núcleo la ejecuta UNA vez.
//
// Este archivo es la ÚNICA parte del servidor que entrega la credencial de ESCRITURA a un conector, y solo en preparar (lectura),
// ejecutar y verificar de operaciones del almacén operations-db/.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/awstf"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/postgres"
)

const maxChangeBody = postgres.MaxSpecBytes + 1<<10

func (s *Server) dbWritesEnabled() bool {
	return s.pg != nil && s.dbstore != nil && s.admin && s.pol.HasConnApprovers()
}

// connWriteSecret entrega la contraseña de ESCRITURA (solo se llama desde las rutas de escritura aprobada).
func (s *Server) connWriteSecret(c connections.Connection) connector.Secret {
	return func() (string, error) {
		sec, err := s.cstore.Load(c, connections.RoleWrite)
		if err != nil {
			return "", err
		}
		defer sec.Zero()
		return string(sec.Bytes()), nil
	}
}

func (s *Server) dbLock(id string) *sync.Mutex {
	s.dbLockM.Lock()
	defer s.dbLockM.Unlock()
	if s.dbLocks == nil {
		s.dbLocks = map[string]*sync.Mutex{}
	}
	m := s.dbLocks[id]
	if m == nil {
		m = &sync.Mutex{}
		s.dbLocks[id] = m
	}
	return m
}

func (s *Server) registerConnectionChangeRoutes(mux *http.ServeMux) {
	if s.pg == nil || s.dbstore == nil {
		return
	}
	mux.HandleFunc("POST /v1/connections/{alias}/changes", s.changePrepare)
	mux.HandleFunc("POST /v1/connections/{alias}/migrations", s.migrationPrepare)
	mux.HandleFunc("POST /v1/connections/{alias}/aws/changes", s.awsChangePrepare)
	mux.HandleFunc("POST /v1/connections/{alias}/aws/tf", s.awsTFPrepare)
	mux.HandleFunc("GET /v1/connection-operations", s.dbMyOps)
	mux.HandleFunc("GET /v1/connection-operations/{id}", s.dbMyOp)
	mux.HandleFunc("POST /v1/connection-operations/{id}/cancel", s.dbCancel)
}

func (s *Server) registerDBAdminRoutes(mux *http.ServeMux) {
	if s.pg == nil || s.dbstore == nil {
		return
	}
	mux.HandleFunc("GET /admin/v1/db-operations", s.dbAdmList)
	mux.HandleFunc("GET /admin/v1/db-operations/{id}", s.dbAdmShow)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/approve", s.dbAdmApprove)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/reject", s.dbAdmReject)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/reconcile", s.dbAdmReconcile)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/verify", s.dbAdmVerify)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/tf-session", s.tfPlanSession)
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/tf-finish", s.tfFinish)
}

// ---------- auditoría ----------

func dbEvent(event, outcome string, r dbops.Record) audit.Event {
	uid := r.Requester.UID
	return audit.Event{Event: event, Outcome: outcome, Connector: r.Connector, Connection: r.Alias, AccountID: r.ConnectionID, Operation: r.Operation,
		OpID: r.ID, State: string(r.State), PayloadSHA256: r.PayloadSHA256, Resource: r.EquivKey,
		RequesterName: r.Requester.Name, RequesterUID: &uid, RequesterPID: r.Requester.PID}
}

// vistas ------------------------------------------------------------

func dbView(r dbops.Record) map[string]any {
	m := map[string]any{"opId": r.ID, "state": r.State, "connection": r.Alias, "operation": r.Operation, "kind": r.Kind, "resource": r.EquivKey,
		"payloadSHA256": r.PayloadSHA256, "createdAt": r.CreatedAt, "expiresAt": r.ExpiresAt}
	if r.ErrorCode != "" {
		m["errorCode"] = r.ErrorCode
	}
	if r.Evidence != nil {
		e := map[string]any{"rowsAffected": r.Evidence.RowsAffected, "durationMs": r.Evidence.DurationMs}
		if r.Evidence.Output != "" {
			e["output"] = r.Evidence.Output
		}
		if r.Evidence.OutputNote != "" {
			e["outputNote"] = r.Evidence.OutputNote
		}
		m["evidence"] = e
	}
	if r.FinishedAt != nil {
		m["finishedAt"] = r.FinishedAt
	}
	if r.Approver != nil {
		m["approvedBy"] = r.Approver.Name
	}
	if r.AutoApproved {
		m["autoApproved"] = true
	}
	if r.State == ops.Indeterminate {
		m["reconcileRequired"] = r.Reconciled == nil
	}
	if r.Reconciled != nil {
		m["reconciliation"] = map[string]any{"resolution": r.Reconciled.Resolution, "by": r.Reconciled.By.Name, "at": r.Reconciled.At, "verification": r.Reconciled.Verification}
	}
	return m
}

func summaryOf(p postgres.Payload) map[string]any {
	h := sha256.Sum256(p.Canonical())
	trg := p.Target.Triggers
	if trg == nil {
		trg = []string{}
	}
	cols := []string{}
	switch p.Spec.Op {
	case postgres.OpInsert:
		for c := range p.Spec.Rows[0] {
			cols = append(cols, c)
		}
	case postgres.OpUpdate:
		for c := range p.Spec.Set {
			cols = append(cols, c)
		}
		cols = append(cols, p.Spec.Increment...)
	}
	sortStrings(cols)
	m := map[string]any{"op": p.Spec.Op, "table": p.Spec.Schema + "." + p.Spec.Table, "columns": cols, "expectedRows": p.Spec.ExpectedRows,
		"triggers": trg, "bodySHA256": hex.EncodeToString(h[:])[:12]}
	if p.Snapshot != nil {
		m["previewRows"] = p.Snapshot.Count // vista previa por consulta de LECTURA: informativa, no garantiza el resultado futuro
	}
	return m
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// ---------- agente: preparar ----------

func prepareEvent(op string) string {
	if op == auth.OpPGMigrate {
		return "db.migration.prepare"
	}
	if op == auth.OpAWSChange {
		return "aws.change.prepare"
	}
	if op == auth.OpAWSTF {
		return "aws.tf.prepare"
	}
	return "db.change.prepare"
}

func (s *Server) changeDeny(w http.ResponseWriter, me who, alias, op string, code int, tag, msg string) {
	e := s.connAudit(me, prepareEvent(op), nil, alias, op)
	e.Outcome, e.ErrorCode, e.HTTPStatus = "denied", tag, code
	if config.ValidateAlias(alias) != nil {
		e.Connection = ""
	}
	if err := s.emitStrict(e); err != nil {
		s.log.Printf("AUDIT-ERROR %s: %v", e.Event, err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
		return
	}
	fail(w, code, tag+": "+msg)
}

// writableConn aplica las comprobaciones comunes a toda preparación de escritura (cambio o migración) sobre la conexión.
func (s *Server) writableConn(w http.ResponseWriter, me who, alias, op string) (connections.Connection, bool) {
	if config.ValidateAlias(alias) != nil {
		s.changeDeny(w, me, alias, op, 400, "invalid_alias", "alias no válido (a-z, 0-9 y guion; 2-32 caracteres)")
		return connections.Connection{}, false
	}
	if !s.pol.AllowedConn(me.cred.UID, alias, op) { // denegación uniforme
		s.changeDeny(w, me, alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
		return connections.Connection{}, false
	}
	c, err := s.conns.Resolve(alias)
	switch {
	case err == connections.ErrDisabled:
		s.changeDeny(w, me, alias, op, 403, "connection_disabled", "conexión deshabilitada")
	case err != nil:
		s.changeDeny(w, me, alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
	case c.Engine == connections.Oracle:
		s.changeDeny(w, me, alias, op, 403, "oracle_writes_not_supported", "esta conexión es de solo lectura: no existen escrituras para este motor")
	case !auth.OpEngineMatches(op, c.Engine):
		s.changeDeny(w, me, alias, op, 400, "wrong_engine", "esta operación no corresponde al motor de la conexión ("+c.Engine+")")
	case c.Environment == connections.EnvProd:
		s.changeDeny(w, me, alias, op, 403, "production_writes_forbidden", "v0.3.0 no admite escrituras en conexiones de producción")
	case !c.CanWrite():
		s.changeDeny(w, me, alias, op, 403, "write_not_configured", "la conexión no tiene credencial de escritura: no existe capacidad de escritura")
	case !s.dbWritesEnabled():
		s.changeDeny(w, me, alias, op, 503, "writes_disabled", "las escrituras de bases de datos están deshabilitadas: no hay canal de aprobación disponible")
	default:
		return c, true
	}
	return connections.Connection{}, false
}

func (s *Server) changePrepare(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "db.change.prepare")
	if !ok {
		return
	}
	alias := r.PathValue("alias")
	op := auth.OpPGChange
	c, ok := s.writableConn(w, me, alias, op)
	if !ok {
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, maxChangeBody))
	if rerr != nil || len(body) > postgres.MaxSpecBytes {
		s.changeDeny(w, me, alias, op, 400, "invalid_request", "especificación ilegible o demasiado grande")
		return
	}
	if _, f := s.pg.Classify(body); f != nil {
		s.changeDeny(w, me, alias, op, f.Status, "invalid_request", strings.TrimPrefix(f.Msg, "invalid_request: "))
		return
	}
	spec, _ := postgres.ParseSpec(body, c.Limits.MaxRowsChanged)
	prep, f := s.pg.Prepare(r.Context(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connWriteSecret(c), body)
	if f != nil {
		e := s.connAudit(me, "db.change.prepare", &c, alias, op)
		e.Outcome, e.ErrorCode, e.HTTPStatus = "error", f.Tag, f.Status
		if err := s.emitStrict(e); err != nil {
			s.log.Printf("AUDIT-ERROR db.change.prepare: %v", err)
			fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
			return
		}
		s.writeFailure(w, f)
		return
	}
	var ttl time.Duration
	if spec.ExpiresInSeconds > 0 {
		ttl = time.Duration(spec.ExpiresInSeconds) * time.Second
		if max := time.Duration(s.pol.Limits.PendingTTLSeconds) * time.Second; ttl > max {
			ttl = max
		}
	}
	pl, _ := postgres.ParsePayload(prep.Body)
	s.finishPrepare(w, me, c, op, prep, ttl, summaryOf(pl))
}

// finishPrepare registra la operación preparada (cambio o migración), la audita y, si la política concede la aprobación
// automática al solicitante sobre esa conexión y esa clase de operación, la ejecuta en el acto.
func (s *Server) finishPrepare(w http.ResponseWriter, me who, c connections.Connection, op string, prep connector.Prepared, ttl time.Duration, summary map[string]any) {
	alias, event := c.Alias, prepareEvent(op)
	if _, blocked := s.dbstore.Blocking(c.ID, op, prep.EquivName); blocked {
		s.changeDeny(w, me, alias, op, 409, "reconciliation_required", "hay una operación equivalente con resultado INDETERMINADO sin conciliar: un operador debe comprobarla en la base de datos y conciliarla antes de preparar otra sobre ese recurso")
		return
	}
	rec, err := s.dbstore.New(ops.Requester{Name: me.id.Name, UID: me.cred.UID, PID: me.cred.PID},
		dbops.NewOp{Connector: c.Engine, ConnectionID: c.ID, Alias: c.Alias, Operation: op, Kind: prep.Kind, Payload: prep.Body, EquivKey: prep.EquivName}, ttl)
	if err != nil {
		if errors.Is(err, dbops.ErrLimit) {
			s.changeDeny(w, me, alias, op, 429, "limit_exceeded", err.Error())
			return
		}
		s.log.Printf("%s: no se pudo guardar la operación: %v", event, err)
		fail(w, 500, "internal_error: no se pudo guardar la operación")
		return
	}
	e := dbEvent(event, "ok", rec)
	e.HTTPStatus = 202
	me.fill(&e)
	if err := s.emitStrict(e); err != nil { // sin auditoría no hay operación
		_, _ = s.dbstore.Cancel(rec.ID, me.cred.UID)
		s.log.Printf("AUDIT-ERROR %s: %v", event, err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; operación descartada")
		return
	}
	if s.pol.AutoApproved(me.cred.UID, alias, op) {
		s.autoExecute(w, me, rec, summary)
		return
	}
	out := dbView(rec)
	out["requiresApproval"] = true
	out["summary"] = summary
	out["message"] = "operación PENDIENTE: no se ha escrito nada; un operador debe revisarla y aprobarla por el canal administrativo (secure-exec-admin db-operations)"
	if op == auth.OpAWSTF {
		out["message"] = "cambio de Terraform PENDIENTE: no se ha ejecutado nada; un operador lo planificará, revisará el plan y, si lo aprueba, lo aplicará («ws tf apply ID» en su equipo)"
	}
	jsonReply(w, 202, out)
}

// awsChangePrepare prepara una ESCRITURA de AWS (una operación de la lista de la conexión) que se ejecuta con el rol de
// escritura tras la aprobación de un operador, o en el acto si la conexión tiene aprobación automática (aws.change.auto).
func (s *Server) awsChangePrepare(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "aws.change.prepare")
	if !ok {
		return
	}
	op := auth.OpAWSChange
	c, ok := s.writableConn(w, me, r.PathValue("alias"), op)
	if !ok {
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, awsconn.MaxRequestBytes+1))
	if rerr != nil || len(body) > awsconn.MaxRequestBytes {
		s.changeDeny(w, me, c.Alias, op, 400, "invalid_request", "solicitud ilegible o demasiado grande")
		return
	}
	req, err := awsconn.ParseRequest(body)
	if err != nil {
		s.changeDeny(w, me, c.Alias, op, 400, "invalid_request", err.Error())
		return
	}
	prep, f := s.aws.Prepare(r.Context(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connWriteSecret(c), body)
	if f != nil {
		e := s.connAudit(me, "aws.change.prepare", &c, c.Alias, op)
		e.Outcome, e.ErrorCode, e.HTTPStatus = "denied", f.Tag, f.Status
		if err := s.emitStrict(e); err != nil {
			s.log.Printf("AUDIT-ERROR aws.change.prepare: %v", err)
			fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
			return
		}
		s.writeFailure(w, f)
		return
	}
	var ttl time.Duration
	if req.ExpiresInSeconds > 0 {
		ttl = time.Duration(req.ExpiresInSeconds) * time.Second
		if max := time.Duration(s.pol.Limits.PendingTTLSeconds) * time.Second; ttl > max {
			ttl = max
		}
	}
	p, _ := awsconn.ParsePayload(prep.Body)
	s.finishPrepare(w, me, c, op, prep, ttl, p.Summary())
}

// migrator: conector que admite migraciones (PostgreSQL).
type migrator interface {
	PrepareMigration(ctx context.Context, t connector.Target, key connector.Secret, raw []byte) (connector.Prepared, *connector.Failure)
}

// migrationPrepare prepara una MIGRACIÓN (script SQL con DDL) sobre una conexión PostgreSQL de no producción.
func (s *Server) migrationPrepare(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "db.migration.prepare")
	if !ok {
		return
	}
	op := auth.OpPGMigrate
	c, ok := s.writableConn(w, me, r.PathValue("alias"), op)
	if !ok {
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, postgres.MaxMigrationBytes*2+4<<10))
	if rerr != nil || len(body) > postgres.MaxMigrationBytes*2 {
		s.changeDeny(w, me, c.Alias, op, 400, "invalid_request", "migración ilegible o demasiado grande")
		return
	}
	if _, _, _, err := postgres.ParseMigrationRequest(body); err != nil {
		s.changeDeny(w, me, c.Alias, op, 400, postgres.CodeMigrationRejected, err.Error())
		return
	}
	m, ok := s.pg.(migrator)
	if !ok {
		s.changeDeny(w, me, c.Alias, op, 501, "migrations_not_supported", "el conector de esta conexión no admite migraciones")
		return
	}
	prep, f := m.PrepareMigration(r.Context(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connWriteSecret(c), body)
	if f != nil {
		e := s.connAudit(me, "db.migration.prepare", &c, c.Alias, op)
		e.Outcome, e.ErrorCode, e.HTTPStatus = "error", f.Tag, f.Status
		if err := s.emitStrict(e); err != nil {
			s.log.Printf("AUDIT-ERROR db.migration.prepare: %v", err)
			fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
			return
		}
		s.writeFailure(w, f)
		return
	}
	mp, _ := postgres.ParseMigrationPayload(prep.Body)
	s.finishPrepare(w, me, c, op, prep, 0, mp.Summary())
}

// autoExecute ejecuta en el acto una operación recién preparada cuya conexión tiene APROBACIÓN AUTOMÁTICA para el
// solicitante (pg.change.auto). Mismas garantías que una aprobación humana salvo la revisión: uso único (BeginAuto),
// auditoría estricta ANTES de tocar la base de datos, ejecución con la credencial de escritura, verificación del destino,
// `expected_rows` exacto y estado persistido. Producción nunca llega aquí (changePrepare la rechaza y executeDB también).
// Responde 200 con el estado final (executed, stale, failed o indeterminate) en el cuerpo.
func (s *Server) autoExecute(w http.ResponseWriter, me who, rec dbops.Record, summary map[string]any) {
	started, err := s.dbstore.BeginAuto(rec.ID)
	if err != nil { // no se ejecutó nada: la operación queda como esté (pendiente de aprobación humana si sigue vigente)
		s.log.Printf("db.auto_approve %s: %v", rec.ID, err)
		cur, gerr := s.dbstore.Get(rec.ID)
		if gerr != nil {
			cur = rec
		}
		out := dbView(cur)
		out["requiresApproval"] = cur.State == ops.Pending
		out["summary"] = summary
		out["message"] = "la aprobación automática no pudo iniciarse; no se ha escrito nada"
		jsonReply(w, 202, out)
		return
	}
	e := dbEvent("db.auto_approve", "ok", started)
	e.HTTPStatus = 200
	me.fill(&e)
	if err := s.emitStrict(e); err != nil { // sin auditoría no se toca la base de datos
		_ = s.dbstore.Finish(started.ID, dbops.Failed, "audit_failure", nil)
		s.log.Printf("AUDIT-ERROR db.auto_approve: %v", err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; operación abortada sin ejecutar")
		return
	}
	state, code, rows := s.executeDB(started)
	final, _ := s.dbstore.Get(started.ID)
	ev := dbEvent("db.execute", "ok", final)
	me.fill(&ev)
	ev.Rows = rows
	if state != dbops.Executed {
		ev.Outcome, ev.ErrorCode = "error", code
	}
	s.emit(ev) // el estado ya está persistido (mismo límite documentado que la aprobación humana)
	out := dbView(final)
	out["requiresApproval"] = false
	out["summary"] = summary
	switch state {
	case dbops.Executed:
		out["executed"] = true
		out["message"] = "EJECUTADA por aprobación automática de la conexión"
	case dbops.Indeterminate:
		out["message"] = "RESULTADO INDETERMINADO: la base de datos pudo haber confirmado el cambio. NO reintentar; un operador debe comprobarlo y conciliarlo"
	case dbops.Stale:
		out["message"] = "NO ejecutada: los datos ya no coinciden con lo preparado (filas afectadas distintas de expected_rows); nada se escribió"
	default:
		out["message"] = "NO ejecutada: la ejecución falló y nada se escribió"
	}
	jsonReply(w, 200, out)
}

// ---------- agente: estado ----------

func (s *Server) dbMyOps(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "db.operations")
	if !ok {
		return
	}
	uid := me.cred.UID
	out := []map[string]any{}
	for _, rc := range s.dbstore.List(&uid, "") {
		out = append(out, dbView(rc))
	}
	jsonReply(w, 200, map[string]any{"count": len(out), "operations": out})
}

func (s *Server) dbMyOp(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "db.operation")
	if !ok {
		return
	}
	rec, err := s.dbstore.Get(r.PathValue("id"))
	if err != nil || rec.Requester.UID != me.cred.UID {
		fail(w, 404, "not_found: operación inexistente")
		return
	}
	jsonReply(w, 200, dbView(rec))
}

func (s *Server) dbCancel(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "db.cancel")
	if !ok {
		return
	}
	rec, err := s.dbstore.Cancel(r.PathValue("id"), me.cred.UID)
	switch {
	case errors.Is(err, dbops.ErrNotFound), errors.Is(err, dbops.ErrBadID):
		fail(w, 404, "not_found: operación inexistente")
		return
	case errors.Is(err, dbops.ErrNotPending):
		fail(w, 409, "not_pending: "+err.Error())
		return
	case err != nil:
		fail(w, 500, "internal_error")
		return
	}
	e := dbEvent("db.cancel", "ok", rec)
	e.HTTPStatus = 200
	me.fill(&e)
	s.emit(e)
	jsonReply(w, 200, dbView(rec))
}

// ---------- administrador ----------

func (s *Server) dbAdmRecord(w http.ResponseWriter, r *http.Request, ap approverCtx, event string) (dbops.Record, bool) {
	rec, err := s.dbstore.Get(r.PathValue("id"))
	if err != nil || !s.pol.AllowedConn(ap.cred.UID, rec.Alias, auth.OpApprove) {
		e := audit.Event{Event: event, Outcome: "denied", ErrorCode: "not_found", HTTPStatus: 404, OpID: r.PathValue("id")}
		ap.fill(&e)
		s.emit(e)
		fail(w, 404, "not_found: operación inexistente")
		return dbops.Record{}, false
	}
	return rec, true
}

func (s *Server) dbAdmList(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.admin.list")
	if !ok {
		return
	}
	out := []map[string]any{}
	for _, rc := range s.dbstore.List(nil, ops.State(r.URL.Query().Get("state"))) {
		if s.pol.AllowedConn(ap.cred.UID, rc.Alias, auth.OpApprove) {
			v := dbView(rc)
			v["requester"] = rc.Requester
			out = append(out, v)
		}
	}
	jsonReply(w, 200, map[string]any{"count": len(out), "operations": out})
}

// dbAdminView es lo que revisa el operador: sobre, identidades, vista de revisión (SQL parametrizado y valores acotados/ocultos) y
// el payload crudo para que la herramienta recalcule el hash localmente.
func (s *Server) dbAdminView(rec dbops.Record) map[string]any {
	v := dbView(rec)
	v["requester"] = rec.Requester
	v["connector"], v["connectionId"] = rec.Connector, rec.ConnectionID
	if c, ok := s.conns.ByID(rec.ConnectionID); ok {
		v["project"], v["environment"], v["engine"] = c.Project, c.Environment, c.Engine
	}
	if rec.Payload != nil && rec.Kind == awstf.Kind {
		v["payload"] = json.RawMessage(rec.Payload)
		if p, err := awsconn.ParseTFPayload(rec.Payload); err == nil {
			v["review"] = p.Review()
		}
	} else if rec.Payload != nil && rec.Kind == awsconn.Kind {
		v["payload"] = json.RawMessage(rec.Payload)
		if p, err := awsconn.ParsePayload(rec.Payload); err == nil {
			v["review"] = p.Review()
		}
	} else if rec.Payload != nil && rec.Kind == postgres.KindMigration {
		v["payload"] = json.RawMessage(rec.Payload)
		if mp, err := postgres.ParseMigrationPayload(rec.Payload); err == nil {
			v["review"] = mp.Review()
		}
	} else if rec.Payload != nil {
		v["payload"] = json.RawMessage(rec.Payload)
		if pl, err := postgres.ParsePayload(rec.Payload); err == nil {
			if rv, err := pl.Review(); err == nil {
				v["review"] = rv
			}
		}
	}
	return v
}

func (s *Server) dbAdmShow(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.admin.show")
	if !ok {
		return
	}
	rec, ok := s.dbAdmRecord(w, r, ap, "db.admin.show")
	if !ok {
		return
	}
	jsonReply(w, 200, s.dbAdminView(rec))
}

func (s *Server) dbAdmReject(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.reject")
	if !ok {
		return
	}
	rec, ok := s.dbAdmRecord(w, r, ap, "db.reject")
	if !ok {
		return
	}
	code := "rejected_by_approver"
	var rq struct {
		Code string `json:"code"`
	}
	if b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10)); len(strings.TrimSpace(string(b))) > 0 {
		if json.Unmarshal(b, &rq) != nil || (rq.Code != "" && rq.Code != "tf_plan_failed" && rq.Code != "tf_plan_declined" && rq.Code != "rejected_by_approver") {
			fail(w, 400, "invalid_request: code (rejected_by_approver|tf_plan_failed|tf_plan_declined)")
			return
		}
		if rq.Code != "" {
			code = rq.Code
		}
	}
	out, err := s.dbstore.Reject(rec.ID, ap.asApprover(), code)
	if err != nil {
		e := dbEvent("db.reject", "denied", rec)
		e.ErrorCode, e.HTTPStatus = "not_pending", 409
		ap.fill(&e)
		s.emit(e)
		fail(w, 409, "not_pending: "+err.Error())
		return
	}
	e := dbEvent("db.reject", "ok", out)
	e.HTTPStatus = 200
	ap.fill(&e)
	s.emit(e)
	jsonReply(w, 200, dbView(out))
}

func (s *Server) dbAdmApprove(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.approve")
	if !ok {
		return
	}
	rec, ok := s.dbAdmRecord(w, r, ap, "db.approve")
	if !ok {
		return
	}
	var req approveReq
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !hexRe.MatchString(req.PayloadSHA256) {
		fail(w, 400, "invalid_request: se requiere payloadSHA256 (hex de 64) del contenido revisado")
		return
	}
	deny := func(code int, tag string, err error) {
		e := dbEvent("db.approve", "denied", rec)
		e.ErrorCode, e.HTTPStatus = tag, code
		ap.fill(&e)
		s.emit(e)
		fail(w, code, tag+": "+err.Error())
	}
	if rec.State == ops.Pending {
		// el solicitante debe conservar su permiso y la conexión debe seguir siendo apta (la política pudo cambiar con un reinicio)
		if !s.pol.AllowedConn(rec.Requester.UID, rec.Alias, rec.Operation) {
			if _, err := s.dbstore.Reject(rec.ID, ap.asApprover(), "grant_revoked"); err == nil {
				deny(403, "grant_revoked", errors.New("el solicitante ya no tiene permiso para esta operación; operación rechazada"))
				return
			}
		}
		c, ok := s.conns.ByID(rec.ConnectionID)
		if !ok || !c.Enabled || c.Environment == connections.EnvProd || !c.CanWrite() || c.Alias != rec.Alias {
			if _, err := s.dbstore.Reject(rec.ID, ap.asApprover(), "connection_unavailable"); err == nil {
				deny(409, "connection_unavailable", errors.New("la conexión ya no admite escrituras (deshabilitada, producción, sin credencial de escritura o con otro alias); operación rechazada"))
				return
			}
		}
	}
	started, err := s.dbstore.Begin(rec.ID, ap.asApprover(), req.PayloadSHA256)
	switch {
	case errors.Is(err, dbops.ErrSelfApproval):
		deny(403, "self_approval", err)
		return
	case errors.Is(err, dbops.ErrExpired):
		deny(410, "expired", err)
		return
	case errors.Is(err, dbops.ErrHashMismatch):
		deny(409, "hash_mismatch", err)
		return
	case errors.Is(err, dbops.ErrTampered):
		deny(409, "tampered", err)
		return
	case errors.Is(err, dbops.ErrNotPending):
		deny(409, "not_pending", err)
		return
	case err != nil:
		s.log.Printf("db.approve: %v", err)
		fail(w, 500, "internal_error")
		return
	}
	e := dbEvent("db.approve", "ok", started)
	e.HTTPStatus = 200
	ap.fill(&e)
	if err := s.emitStrict(e); err != nil { // sin auditoría no se toca la base de datos
		_ = s.dbstore.Finish(started.ID, dbops.Failed, "audit_failure", nil)
		s.log.Printf("AUDIT-ERROR db.approve: %v", err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; operación abortada sin ejecutar")
		return
	}
	if started.Kind == awstf.Kind { // Terraform: lo aplica el operador fuera del demonio con la sesión de despliegue
		s.tfApprove(w, ap, started)
		return
	}
	state, code, rows := s.executeDB(started)
	final, _ := s.dbstore.Get(started.ID)
	ev := dbEvent("db.execute", "ok", final)
	ap.fill(&ev)
	ev.Rows = rows
	if state != dbops.Executed {
		ev.Outcome, ev.ErrorCode = "error", code
	}
	// el estado YA está persistido en operations-db/; si esta auditoría final fallase, la operación conserva su registro
	// (límite documentado: el COMMIT ya ocurrió y no puede deshacerse por un fallo de auditoría posterior)
	s.emit(ev)
	out := dbView(final)
	switch state {
	case dbops.Executed:
		out["executed"] = true
		jsonReply(w, 200, out)
	case dbops.Indeterminate:
		out["message"] = "RESULTADO INDETERMINADO: la base de datos pudo haber confirmado el cambio. NO reintentar. Compruebe el estado y concilie con «secure-exec-admin db-operations reconcile»; mientras tanto se bloquea otra operación sobre la misma tabla"
		jsonReply(w, 502, out)
	case dbops.Stale:
		jsonReply(w, 409, out)
	default:
		jsonReply(w, 502, out)
	}
}

// executeDB ejecuta la operación YA aprobada (una sola vez: Begin la consumió). Devuelve el estado, el código y las filas afectadas.
func (s *Server) executeDB(rec dbops.Record) (dbops.State, string, int) {
	finish := func(st dbops.State, code string, ev *dbops.Evidence) (dbops.State, string, int) {
		if err := s.dbstore.Finish(rec.ID, st, code, ev); err != nil {
			s.log.Printf("db.execute: no se pudo cerrar la operación %s: %v", rec.ID, err)
		}
		rows := 0
		if ev != nil {
			rows = int(ev.RowsAffected)
		}
		return st, code, rows
	}
	c, ok := s.conns.ByID(rec.ConnectionID)
	if !ok || !c.Enabled || c.Environment == connections.EnvProd || !c.CanWrite() || c.Engine != rec.Connector {
		return finish(dbops.Failed, "connection_unavailable", nil) // Oracle no tiene escrituras: jamás llega a un conector
	}
	cn := s.pg
	switch c.Engine {
	case connections.Postgres:
	case connections.AWS:
		cn = s.aws
	default:
		return finish(dbops.Failed, "connection_unavailable", nil)
	}
	if len(rec.Payload) == 0 {
		return finish(dbops.Failed, "invalid_payload", nil)
	}
	mu := s.dbLock(c.ID)
	mu.Lock()
	defer mu.Unlock()
	start := time.Now()
	out := cn.Execute(contextBackground(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connWriteSecret(c),
		connector.Approved{OpID: rec.ID, Kind: rec.Kind, Body: json.RawMessage(rec.Payload)})
	ev := &dbops.Evidence{RowsAffected: int64(out.ResultID), DurationMs: time.Since(start).Milliseconds(), Output: out.Output, OutputNote: out.OutputNote}
	switch out.Result {
	case connector.Executed:
		ev.TargetCheck = "verified"
		return finish(dbops.Executed, "", ev)
	case connector.Stale:
		return finish(dbops.Stale, out.Code, ev)
	case connector.Indeterminate:
		if err := s.dbstore.FinishUncertain(rec.ID, out.Code, ev); err != nil {
			s.log.Printf("db.execute: no se pudo cerrar la operación %s: %v", rec.ID, err)
		}
		s.log.Printf("INDETERMINADA op=%s conexión=%s código=%s: comprobar en la base de datos y conciliar", rec.ID, rec.Alias, out.Code)
		return dbops.Indeterminate, out.Code, int(ev.RowsAffected)
	}
	return finish(dbops.Failed, out.Code, ev)
}

type dbReconcileReq struct {
	Resolution string `json:"resolution"`
	Evidence   string `json:"evidence"`
	Attest     bool   `json:"attest"`
}

func (s *Server) dbAdmReconcile(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.reconcile")
	if !ok {
		return
	}
	rec, ok := s.dbAdmRecord(w, r, ap, "db.reconcile")
	if !ok {
		return
	}
	var req dbReconcileReq
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || (req.Resolution != ops.ResApplied && req.Resolution != ops.ResNotApplied) {
		fail(w, 400, "invalid_request: resolution (applied|not_applied), evidence (10-500 caracteres) y opcionalmente attest")
		return
	}
	if s.dbstore.ValidEvidence(req.Evidence) != nil {
		fail(w, 400, "evidence_required: la conciliación exige una nota de evidencia de 10 a 500 caracteres, sin credenciales")
		return
	}
	if rec.State != dbops.Indeterminate {
		fail(w, 409, "not_indeterminate: solo se concilian operaciones indeterminadas")
		return
	}
	if rec.Reconciled != nil {
		fail(w, 409, "already_reconciled: la operación ya fue conciliada")
		return
	}
	deny := func(code int, tag, msg string) {
		e := dbEvent("db.reconcile", "denied", rec)
		e.ErrorCode, e.HTTPStatus = tag, code
		ap.fill(&e)
		s.emit(e)
		fail(w, code, tag+": "+msg)
	}
	verification := ops.VerifRemote
	pr, verr := s.dbVerify(rec)
	switch {
	case verr == nil && pr.State != connector.ProofInconclusive:
		if (pr.State == connector.ProofApplied) != (req.Resolution == ops.ResApplied) {
			deny(409, "evidence_conflict", "what you state contradicts what the check found ("+pr.Note+"); review it and state what really happened")
			return
		}
	case !req.Attest:
		why := "the outcome could not be checked"
		if verr == nil {
			why = "the check is not conclusive: " + pr.Note
		}
		deny(503, "verification_unavailable", why+". Try again later, or state it on your own responsibility (--attest)")
		return
	default:
		verification = ops.VerifAttested
	}
	out, err := s.dbstore.Reconcile(rec.ID, ap.asApprover(), req.Resolution, verification, req.Evidence)
	switch {
	case errors.Is(err, dbops.ErrNotIndeterminate):
		fail(w, 409, "not_indeterminate: solo se concilian operaciones indeterminadas")
		return
	case errors.Is(err, dbops.ErrAlreadyReconciled):
		fail(w, 409, "already_reconciled: la operación ya fue conciliada")
		return
	case err != nil:
		s.log.Printf("db.reconcile: %v", err)
		fail(w, 500, "internal_error")
		return
	}
	e := dbEvent("db.reconcile", "ok", out)
	e.HTTPStatus, e.Resolution, e.Verification, e.EvidenceSHA256 = 200, req.Resolution, verification, out.Reconciled.EvidenceSHA256
	ap.fill(&e)
	if err := s.emitStrict(e); err != nil {
		s.log.Printf("AUDIT-ERROR db.reconcile: %v", err) // ya quedó en el registro de la operación
	}
	jsonReply(w, 200, s.dbAdminView(out))
}

func contextBackground() context.Context { return context.Background() }

// dbVerify checks, read-only, what an indeterminate operation did: in the database (PostgreSQL) or in CloudTrail
// (AWS, with the connection's read role). Other engines, or a connection that is gone or disabled, cannot be checked.
func (s *Server) dbVerify(rec dbops.Record) (connector.Proof, error) {
	c, ok := s.conns.ByID(rec.ConnectionID)
	if !ok || !c.Enabled || len(rec.Payload) == 0 || c.Engine != rec.Connector || (c.Engine != connections.Postgres && c.Engine != connections.AWS) {
		return connector.Proof{}, errors.New("no connection or content to check")
	}
	ev := connector.Evidence{Kind: rec.Kind, Body: json.RawMessage(rec.Payload), OpID: rec.ID, From: rec.CreatedAt, To: rec.ExpiresAt}
	if rec.ApprovedAt != nil {
		ev.From = *rec.ApprovedAt
	}
	if rec.FinishedAt != nil {
		ev.To = *rec.FinishedAt
	}
	tg := connector.Target{ID: c.ID, Alias: c.Alias}
	if c.Engine == connections.AWS {
		return s.aws.Verify(contextBackground(), tg, s.connSecret(c), ev)
	}
	return s.pg.Verify(contextBackground(), tg, s.connWriteSecret(c), ev)
}

// dbAdmVerify tells the operator what the check finds before they reconcile (it changes nothing): «applied»,
// «not_applied» or «inconclusive», with a note that can serve as the evidence.
func (s *Server) dbAdmVerify(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "db.verify")
	if !ok {
		return
	}
	rec, ok := s.dbAdmRecord(w, r, ap, "db.verify")
	if !ok {
		return
	}
	if rec.State != dbops.Indeterminate || rec.Reconciled != nil {
		fail(w, 409, "not_indeterminate: only an indeterminate operation that is not reconciled yet can be checked")
		return
	}
	pr, err := s.dbVerify(rec)
	if err != nil {
		pr = connector.Proof{State: connector.ProofInconclusive, Note: err.Error()}
	}
	e := dbEvent("db.verify", "ok", rec)
	e.HTTPStatus, e.Resolution = 200, pr.State
	ap.fill(&e)
	s.emit(e)
	jsonReply(w, 200, map[string]any{"opId": rec.ID, "state": pr.State, "note": pr.Note})
}
