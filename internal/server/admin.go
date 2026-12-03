package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/ops"
)

// AdminHandler: rutas del canal administrativo. Se sirve SOLO en el socket
// administrativo; el canal del agente no contiene ninguna de estas rutas.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /admin/v1/operations", s.admList)
	mux.HandleFunc("GET /admin/v1/operations/{id}", s.admShow)
	mux.HandleFunc("GET /admin/v1/operations/{id}/content", s.admContent)
	mux.HandleFunc("POST /admin/v1/operations/{id}/approve", s.admApprove)
	mux.HandleFunc("POST /admin/v1/operations/{id}/reject", s.admReject)
	mux.HandleFunc("POST /admin/v1/operations/{id}/reconcile", s.admReconcile)
	s.registerDBAdminRoutes(mux)
	return mux
}

type approverCtx struct {
	id   auth.Identity
	cred auth.Cred
}

func (a approverCtx) fill(e *audit.Event) {
	uid := a.cred.UID
	e.ApproverName, e.ApproverUID, e.ApproverPID = a.id.Name, &uid, a.cred.PID
	if l, ok := auth.LoginUID(a.cred.PID); ok {
		e.ApproverLoginUID = &l
	}
}

func (a approverCtx) asApprover() ops.Approver {
	ap := ops.Approver{Name: a.id.Name, UID: a.cred.UID, PID: a.cred.PID}
	if l, ok := auth.LoginUID(a.cred.PID); ok {
		ap.LoginUID = &l
	}
	return ap
}

// approver exige un peer con rol approver (verificado por SO_PEERCRED).
func (s *Server) approver(w http.ResponseWriter, r *http.Request, event string) (approverCtx, bool) {
	cred, ok := auth.FromContext(r.Context())
	if !ok {
		s.emit(audit.Event{Event: event, Outcome: "denied", ErrorCode: "peer_unverified", HTTPStatus: 401})
		fail(w, 401, "peer_unverified: no se pudieron verificar las credenciales del proceso")
		return approverCtx{}, false
	}
	id, known := s.pol.Identity(cred.UID)
	if !known || id.Role != auth.RoleApprover {
		e := audit.Event{Event: event, Outcome: "denied", ErrorCode: "not_an_approver", HTTPStatus: 403}
		credOnly(cred, &e) // quien intentó, sea quien sea, queda como solicitante del intento
		s.emit(e)
		fail(w, 403, "not_an_approver: esta identidad no puede usar el canal administrativo")
		return approverCtx{}, false
	}
	return approverCtx{id, cred}, true
}

func (s *Server) admRecord(w http.ResponseWriter, r *http.Request, ap approverCtx, event string) (ops.Record, bool) {
	rec, err := s.store.Get(r.PathValue("id"))
	if err != nil || !s.pol.Allowed(ap.cred.UID, rec.Alias, auth.OpApprove) {
		// el aprobador sin permiso sobre la cuenta no ve ni confirma la existencia
		e := audit.Event{Event: event, Outcome: "denied", ErrorCode: "not_found", HTTPStatus: 404, OpID: r.PathValue("id")}
		ap.fill(&e)
		s.emit(e)
		fail(w, 404, "not_found: operación inexistente")
		return ops.Record{}, false
	}
	return rec, true
}

func (s *Server) admList(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "admin.list")
	if !ok || s.store == nil {
		if ok {
			jsonReply(w, 200, map[string]any{"count": 0, "operations": []any{}})
		}
		return
	}
	out := []map[string]any{}
	for _, rc := range s.store.List(nil, ops.State(r.URL.Query().Get("state"))) {
		if s.pol.Allowed(ap.cred.UID, rc.Alias, auth.OpApprove) {
			out = append(out, s.adminView(rc))
		}
	}
	jsonReply(w, 200, map[string]any{"count": len(out), "operations": out})
}

// adminView añade la identidad del solicitante y el destino para que el operador decida.
func (s *Server) adminView(r ops.Record) map[string]any {
	m := view(r)
	m["accountId"] = r.AccountID
	m["requester"] = r.Requester
	m["baseSHA256"] = r.BaseSHA256
	if r.Reconciled != nil {
		m["reconciliation"] = map[string]any{"resolution": r.Reconciled.Resolution, "by": r.Reconciled.By.Name, "at": r.Reconciled.At,
			"verification": r.Reconciled.Verification, "evidence": r.Reconciled.Evidence, "evidenceSHA256": r.Reconciled.EvidenceSHA256, "remoteIds": r.Reconciled.RemoteIDs}
	}
	if r.Payload != nil {
		m["target"] = map[string]any{"name": r.Payload.Name, "subject": r.Payload.Subject, "senderEmail": r.Payload.SenderEmail, "senderName": r.Payload.SenderName}
	} else if r.Target != nil { // conservado tras purgar el contenido: sirve para conciliar
		m["target"] = map[string]any{"name": r.Target.Name, "subject": r.Target.Subject, "senderEmail": r.Target.SenderEmail}
	}
	return m
}

func (s *Server) admShow(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "admin.show")
	if !ok || s.store == nil {
		return
	}
	rec, ok := s.admRecord(w, r, ap, "admin.show")
	if !ok {
		return
	}
	jsonReply(w, 200, s.adminView(rec))
}

func (s *Server) admContent(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "admin.content")
	if !ok || s.store == nil {
		return
	}
	rec, ok := s.admRecord(w, r, ap, "admin.content")
	if !ok {
		return
	}
	if rec.Payload == nil {
		fail(w, 410, "content_purged: el contenido ya no se conserva (operación finalizada)")
		return
	}
	e := opEvent("admin.content", "ok", rec)
	ap.fill(&e)
	s.emit(e)
	jsonReply(w, 200, map[string]any{"opId": rec.ID, "htmlSHA256": rec.HTMLSHA256, "payloadSHA256": rec.PayloadSHA256, "htmlContent": rec.Payload.HTML})
}

func (s *Server) admReject(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "reject")
	if !ok || s.store == nil {
		return
	}
	rec, ok := s.admRecord(w, r, ap, "reject")
	if !ok {
		return
	}
	rec, err := s.store.Reject(rec.ID, ap.asApprover(), "rejected_by_approver")
	if errors.Is(err, ops.ErrNotPending) {
		jsonReply(w, 409, view(rec))
		return
	} else if err != nil {
		fail(w, 500, "internal_error")
		return
	}
	e := opEvent("reject", "ok", rec)
	e.HTTPStatus = 200
	ap.fill(&e)
	s.emit(e)
	jsonReply(w, 200, view(rec))
}

type reconcileReq struct {
	Resolution string `json:"resolution"`
	TemplateID int    `json:"templateId"`
	Evidence   string `json:"evidence"`
	Attest     bool   `json:"attest"`
}

// verifyRemote consulta (solo lectura, vía el conector) el estado remoto de una operación
// indeterminada y lo contrasta con lo aprobado.
func (s *Server) verifyRemote(rec ops.Record) (connector.Proof, error) {
	acct, err := s.res.ByID(rec.AccountID)
	if err != nil {
		return connector.Proof{}, err
	}
	ev := connector.Evidence{Kind: string(rec.Kind), ResourceID: rec.TemplateID, ContentSHA256: rec.HTMLSHA256, BaseSHA256: rec.BaseSHA256}
	if rec.Target != nil {
		ev.TargetName = rec.Target.Name
	}
	return s.conn.Verify(context.Background(), target(acct), s.secret(acct), ev)
}

// admReconcile registra que un operador comprobó el resultado de una operación
// indeterminada. NUNCA borra la incertidumbre en silencio:
//   - exige evidencia escrita (10–500 caracteres) que queda en el registro y su hash en la auditoría;
//   - el servicio verifica en Brevo (solo lectura); una declaración que CONTRADICE una
//     comprobación concluyente se rechaza (409 evidence_conflict) y no hay forma de forzarla;
//   - si no se puede verificar (Brevo inaccesible, resultado no concluyente) solo se admite con
//     --attest explícito, y queda marcada «operator-attested».
//
// No ejecuta nada; solo libera el bloqueo de operaciones equivalentes.
func (s *Server) admReconcile(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "reconcile")
	if !ok || s.store == nil {
		return
	}
	rec, ok := s.admRecord(w, r, ap, "reconcile")
	if !ok {
		return
	}
	var req reconcileReq
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || (req.Resolution != ops.ResApplied && req.Resolution != ops.ResNotApplied) || req.TemplateID < 0 {
		fail(w, 400, "invalid_request: resolution (applied|not_applied), evidence (10-500 caracteres) y opcionalmente templateId/attest")
		return
	}
	if ops.ValidEvidence(req.Evidence) != nil {
		fail(w, 400, "evidence_required: la conciliación exige una nota de evidencia de 10 a 500 caracteres, sin credenciales")
		return
	}
	if rec.State != ops.Indeterminate {
		fail(w, 409, "not_indeterminate: solo se concilian operaciones indeterminadas")
		return
	}
	if rec.Reconciled != nil {
		fail(w, 409, "already_reconciled: la operación ya fue conciliada")
		return
	}
	deny := func(code int, tag, msg string) {
		e := opEvent("reconcile", "denied", rec)
		e.ErrorCode, e.HTTPStatus, e.Resolution = tag, code, req.Resolution
		ap.fill(&e)
		s.emit(e)
		fail(w, code, tag+": "+msg)
	}
	info := ops.ReconcileInfo{Resolution: req.Resolution, ResultID: req.TemplateID, Evidence: req.Evidence}
	pr, verr := s.verifyRemote(rec)
	switch {
	case verr == nil && pr.State != connector.ProofInconclusive:
		if (pr.State == connector.ProofApplied) != (req.Resolution == ops.ResApplied) {
			deny(409, "evidence_conflict", "lo declarado contradice lo comprobado en Brevo ("+pr.Note+"); revise y declare lo que realmente ocurrió")
			return
		}
		if req.TemplateID > 0 && pr.State == connector.ProofApplied {
			found := false
			for _, id := range pr.IDs {
				found = found || id == req.TemplateID
			}
			if !found {
				deny(409, "evidence_conflict", "el templateId indicado no es ninguno de los comprobados en Brevo")
				return
			}
		}
		info.Verification, info.RemoteIDs = ops.VerifRemote, pr.IDs
		if info.ResultID == 0 && len(pr.IDs) == 1 && pr.State == connector.ProofApplied {
			info.ResultID = pr.IDs[0]
		}
	case !req.Attest:
		why := "no se pudo verificar en Brevo"
		if verr == nil {
			why = "la comprobación no es concluyente: " + pr.Note
		}
		deny(503, "verification_unavailable", why+". Reintente, o declare bajo su responsabilidad con --attest")
		return
	default:
		info.Verification = ops.VerifAttested
		if verr == nil {
			info.RemoteIDs = pr.IDs
		}
	}
	out, err := s.store.Reconcile(rec.ID, ap.asApprover(), info)
	switch {
	case errors.Is(err, ops.ErrNotIndeterminate):
		fail(w, 409, "not_indeterminate: solo se concilian operaciones indeterminadas")
		return
	case errors.Is(err, ops.ErrAlreadyReconciled):
		fail(w, 409, "already_reconciled: la operación ya fue conciliada")
		return
	case err != nil:
		s.log.Printf("reconcile: %v", err)
		fail(w, 500, "internal_error")
		return
	}
	e := opEvent("reconcile", "ok", out)
	e.HTTPStatus, e.Resolution, e.Verification, e.EvidenceSHA256 = 200, info.Resolution, info.Verification, out.Reconciled.EvidenceSHA256
	ap.fill(&e)
	if err := s.emitStrict(e); err != nil {
		s.log.Printf("AUDIT-ERROR reconcile: %v", err) // ya quedó en el registro de la operación
	}
	jsonReply(w, 200, s.adminView(out))
}

type approveReq struct {
	PayloadSHA256 string `json:"payloadSHA256"`
}

// admApprove consume la autorización (un solo uso) y ejecuta contra Brevo.
func (s *Server) admApprove(w http.ResponseWriter, r *http.Request) {
	ap, ok := s.approver(w, r, "approve")
	if !ok || s.store == nil {
		return
	}
	rec, ok := s.admRecord(w, r, ap, "approve")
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
		e := opEvent("approve", "denied", rec)
		e.ErrorCode, e.HTTPStatus = tag, code
		ap.fill(&e)
		s.emit(e)
		fail(w, code, tag+": "+err.Error())
	}
	// el solicitante debe conservar su permiso (la política pudo cambiar con un reinicio)
	op := auth.OpCreate
	if rec.Kind == ops.Update {
		op = auth.OpUpdate
	}
	if rec.State == ops.Pending && !s.pol.Allowed(rec.Requester.UID, rec.Alias, op) {
		if _, err := s.store.Reject(rec.ID, ap.asApprover(), "grant_revoked"); err == nil {
			deny(403, "grant_revoked", errors.New("el solicitante ya no tiene permiso para esta operación; operación rechazada"))
			return
		}
	}
	started, err := s.store.Begin(rec.ID, ap.asApprover(), req.PayloadSHA256)
	switch {
	case errors.Is(err, ops.ErrSelfApproval):
		deny(403, "self_approval", err)
		return
	case errors.Is(err, ops.ErrExpired):
		deny(410, "expired", err)
		return
	case errors.Is(err, ops.ErrHashMismatch):
		deny(409, "hash_mismatch", err)
		return
	case errors.Is(err, ops.ErrTampered):
		deny(409, "tampered", err)
		return
	case errors.Is(err, ops.ErrNotPending):
		deny(409, "not_pending", err)
		return
	case err != nil:
		s.log.Printf("approve: %v", err)
		fail(w, 500, "internal_error")
		return
	}
	e := opEvent("approve", "ok", started)
	e.HTTPStatus = 200
	ap.fill(&e)
	if err := s.emitStrict(e); err != nil { // sin auditoría no se toca Brevo
		_ = s.store.Finish(started.ID, ops.Failed, "audit_failure", 0)
		s.log.Printf("AUDIT-ERROR approve: %v", err)
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría; operación abortada sin ejecutar")
		return
	}
	state, code, _ := s.execute(started)
	final, _ := s.store.Get(started.ID)
	ev := opEvent("execute", "ok", final)
	ap.fill(&ev)
	if state != ops.Executed {
		ev.Outcome, ev.ErrorCode = "error", code
	}
	ev.State = string(state)
	s.emit(ev)
	out := view(final)
	switch state {
	case ops.Executed:
		out["executed"] = true
		jsonReply(w, 200, out)
	case ops.Indeterminate:
		out["message"] = "RESULTADO INDETERMINADO: Brevo pudo haber aplicado el cambio. NO reintentar. Compruebe la plantilla en Brevo y concilie con «secure-exec-admin operations reconcile»; mientras tanto se bloquea una operación equivalente"
		jsonReply(w, 502, out)
	case ops.Stale:
		jsonReply(w, 409, out)
	default:
		jsonReply(w, 502, out)
	}
}

// execute realiza la escritura ya autorizada. Serializada: Brevo no ofrece PUT condicional,
// así que entre la verificación remota y el PUT queda una ventana irreductible (documentada)
// que solo se reduce serializando las escrituras locales y comprobando justo antes.
func (s *Server) execute(rec ops.Record) (ops.State, string, int) {
	finish := func(st ops.State, code string, id int) (ops.State, string, int) {
		if err := s.store.Finish(rec.ID, st, code, id); err != nil {
			s.log.Printf("execute: no se pudo cerrar la operación %s: %v", rec.ID, err)
		}
		return st, code, id
	}
	// uncertain: no se puede afirmar si el destino aplicó la escritura. Se conserva evidencia
	// (código, estado HTTP) y NUNCA se reintenta ni se trata como fallo confirmado.
	uncertain := func(code string, http, id int) (ops.State, string, int) {
		if err := s.store.FinishUncertain(rec.ID, code, http, id); err != nil {
			s.log.Printf("execute: no se pudo cerrar la operación %s: %v", rec.ID, err)
		}
		s.log.Printf("INDETERMINADA op=%s cuenta=%s código=%s http=%d: comprobar en %s y conciliar", rec.ID, rec.Alias, code, http, s.conn.Descriptor().Label)
		return ops.Indeterminate, code, id
	}

	a, err := s.res.ByID(rec.AccountID) // por ID estable, no por alias
	if err != nil {
		return finish(ops.Failed, "account_unavailable", 0)
	}
	if rec.Payload == nil {
		return finish(ops.Failed, "invalid_payload", 0)
	}
	s.writeM.Lock()
	defer s.writeM.Unlock()
	out := s.conn.Execute(context.Background(), target(a), s.secret(a), connector.Approved{
		OpID: rec.ID, Kind: string(rec.Kind), Body: rec.Payload.Canonical(), ResourceID: rec.TemplateID})
	switch out.Result {
	case connector.Executed:
		return finish(ops.Executed, "", out.ResultID)
	case connector.Stale:
		return finish(ops.Stale, out.Code, 0)
	case connector.Indeterminate:
		return uncertain(out.Code, out.RemoteHTTP, out.ResultID)
	}
	return finish(ops.Failed, out.Code, 0)
}
