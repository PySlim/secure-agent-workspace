package server

import (
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/ops"
)

const maxPendingBytes = 32 << 20

// StoreLimits traduce los límites de la política a los del almacén.
func StoreLimits(p *auth.Policy) ops.Limits {
	l := p.Limits
	return ops.Limits{
		TTL:              time.Duration(l.PendingTTLSeconds) * time.Second,
		MaxPendingPerUID: l.MaxPendingPerIdentity,
		MaxPendingTotal:  l.MaxPendingTotal,
		PreparePerMinute: l.PreparePerMinute,
		Retention:        time.Duration(l.RetentionHours) * time.Hour,
		MaxPendingBytes:  maxPendingBytes,
	}
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// view es lo que ve el solicitante: nunca el contenido almacenado.
func view(r ops.Record) map[string]any {
	m := map[string]any{
		"opId": r.ID, "state": r.State, "kind": r.Kind, "account": r.Alias, "templateId": r.TemplateID,
		"payloadSHA256": r.PayloadSHA256, "htmlSHA256": r.HTMLSHA256, "htmlBytes": r.HTMLBytes,
		"createdAt": r.CreatedAt, "expiresAt": r.ExpiresAt,
	}
	if r.ErrorCode != "" {
		m["errorCode"] = r.ErrorCode
	}
	if r.RemoteHTTP != 0 {
		m["remoteHttp"] = r.RemoteHTTP
	}
	if r.State == ops.Indeterminate {
		m["reconcileRequired"] = r.Reconciled == nil
	}
	if r.Reconciled != nil {
		m["reconciliation"] = map[string]any{"resolution": r.Reconciled.Resolution, "by": r.Reconciled.By.Name, "at": r.Reconciled.At, "verification": r.Reconciled.Verification}
	}
	if r.ResultID != 0 {
		m["resultTemplateId"] = r.ResultID
	}
	if r.FinishedAt != nil {
		m["finishedAt"] = r.FinishedAt
	}
	if r.Approver != nil {
		m["approvedBy"] = r.Approver.Name
	}
	return m
}

// opEvent describe una operación; el solicitante es el de la operación.
func opEvent(event, outcome string, r ops.Record) audit.Event {
	uid := r.Requester.UID
	tid := r.TemplateID
	if r.ResultID != 0 {
		tid = r.ResultID
	}
	return audit.Event{Event: event, Outcome: outcome, AccountAlias: r.Alias, AccountID: r.AccountID, Operation: "templates." + string(r.Kind),
		TemplateID: tid, OpID: r.ID, State: string(r.State), PayloadSHA256: r.PayloadSHA256, HTMLBytes: r.HTMLBytes,
		RequesterName: r.Requester.Name, RequesterUID: &uid, RequesterPID: r.Requester.PID}
}

// prepare registra una operación PENDIENTE. No toca Brevo para escribir.
func (s *Server) prepare(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "prepare")
	if !ok {
		return
	}
	alias := r.PathValue("alias")
	if config.ValidateAlias(alias) != nil {
		s.deny(w, me, "prepare", "", "", 400, "invalid_alias", "alias no válido")
		return
	}
	if !s.pol.HasAnyOnAccount(me.cred.UID, alias) {
		s.deny(w, me, "prepare", alias, "", 403, "not_authorized", "la identidad no tiene permiso para esta cuenta y operación")
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, maxPrepareBody))
	if rerr != nil {
		fail(w, 400, "invalid_request: JSON inválido")
		return
	}
	cop, f := s.conn.Classify(body)
	if f != nil {
		s.writeFailure(w, f)
		return
	}
	op := string(cop)
	if !s.pol.Allowed(me.cred.UID, alias, op) {
		s.deny(w, me, "prepare", alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta cuenta y operación")
		return
	}
	a, ok := s.cat.ByAlias(alias)
	if !ok {
		s.deny(w, me, "prepare", alias, op, 403, "not_authorized", "la identidad no tiene permiso para esta cuenta y operación")
		return
	}
	if !a.Enabled {
		s.deny(w, me, "prepare", alias, op, 403, "account_disabled", "cuenta deshabilitada")
		return
	}
	if !s.writesEnabled() {
		s.deny(w, me, "prepare", alias, op, 503, "writes_disabled", "las escrituras están deshabilitadas: no hay canal de aprobación disponible")
		return
	}
	prep, f := s.conn.Prepare(r.Context(), target(a), s.secret(a), body)
	if f != nil {
		if f.Audit {
			s.deny(w, me, "prepare", alias, op, f.Status, f.Tag, s.red.Scrub(f.Msg))
		} else {
			s.writeFailure(w, f)
		}
		return
	}
	p, perr := ops.PayloadFromBody(prep.Body)
	if perr != nil {
		s.log.Printf("prepare: payload del conector ilegible: %v", perr)
		fail(w, 500, "internal_error: no se pudo guardar la operación")
		return
	}
	if _, blocked := s.store.Blocking(a.ID, ops.Kind(prep.Kind), prep.EquivName, prep.EquivID); blocked {
		s.deny(w, me, "prepare", alias, op, 409, "reconciliation_required", "hay una operación equivalente con resultado INDETERMINADO sin conciliar: un operador debe comprobarla en Brevo y conciliarla antes de preparar otra igual")
		return
	}
	rec, err := s.store.New(ops.Requester{Name: me.id.Name, UID: me.cred.UID, PID: me.cred.PID}, p, 0)
	if err != nil {
		if errors.Is(err, ops.ErrLimit) {
			s.deny(w, me, "prepare", alias, op, 429, "limit_exceeded", err.Error())
			return
		}
		s.log.Printf("prepare: no se pudo guardar la operación: %v", err)
		fail(w, 500, "internal_error: no se pudo guardar la operación")
		return
	}
	e := opEvent("prepare", "ok", rec)
	e.HTTPStatus = 202
	me.fill(&e)
	if err := s.emitStrict(e); err != nil { // sin auditoría no hay operación
		_, _ = s.store.Cancel(rec.ID, me.cred.UID)
		s.log.Printf("AUDIT-ERROR prepare: %v", err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; operación descartada")
		return
	}
	out := view(rec)
	out["requiresApproval"] = true
	out["message"] = "operación PENDIENTE: no se ha escrito nada en Brevo; un operador debe aprobarla por el canal administrativo"
	jsonReply(w, 202, out)
}

// ---------- operaciones del propio solicitante ----------

func (s *Server) myOperations(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "operations.list")
	if !ok {
		return
	}
	if s.store == nil {
		jsonReply(w, 200, map[string]any{"count": 0, "operations": []any{}})
		return
	}
	uid := me.cred.UID
	recs := s.store.List(&uid, ops.State(r.URL.Query().Get("state")))
	out := make([]map[string]any, 0, len(recs))
	for _, rc := range recs {
		out = append(out, view(rc))
	}
	jsonReply(w, 200, map[string]any{"count": len(out), "operations": out})
}

func (s *Server) myOperation(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "operations.get")
	if !ok || s.store == nil {
		if ok {
			fail(w, 404, "not_found: operación inexistente")
		}
		return
	}
	rec, err := s.store.Get(r.PathValue("id"))
	if err != nil || rec.Requester.UID != me.cred.UID { // las ajenas no se revelan
		fail(w, 404, "not_found: operación inexistente")
		return
	}
	jsonReply(w, 200, view(rec))
}

func (s *Server) cancelOperation(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "cancel")
	if !ok {
		return
	}
	if s.store == nil {
		fail(w, 404, "not_found: operación inexistente")
		return
	}
	rec, err := s.store.Cancel(r.PathValue("id"), me.cred.UID)
	switch {
	case errors.Is(err, ops.ErrNotFound), errors.Is(err, ops.ErrBadID):
		fail(w, 404, "not_found: operación inexistente")
		return
	case errors.Is(err, ops.ErrNotPending):
		jsonReply(w, 409, view(rec))
		return
	case err != nil:
		fail(w, 500, "internal_error")
		return
	}
	e := opEvent("cancel", "ok", rec)
	e.HTTPStatus = 200
	me.fill(&e)
	s.emit(e)
	jsonReply(w, 200, view(rec))
}
