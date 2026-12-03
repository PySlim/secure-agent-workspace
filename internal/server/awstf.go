package server

// Cambios de infraestructura con Terraform sobre conexiones aws (M5, nivel 2). El agente PREPARA (el código queda en una
// operación pendiente e inmutable); el operador la planifica y la aplica desde el host con «ws tf apply ID», en
// contenedores desechables. El ejecutor nunca corre Terraform: entrega a un APROBADOR, por el canal administrativo, la
// sesión temporal de cada fase (rol de lectura para el plan; rol de despliegue para el apply, solo tras aprobar el hash)
// y registra el resultado que el operador informa.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/awstf"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
)

const maxTFBody = awstf.MaxBytes*2 + 8<<10

type tfConnector interface {
	PrepareTF(t connector.Target, raw []byte) (connector.Prepared, *connector.Failure)
	Session(ctx context.Context, t connector.Target, key connector.Secret, opID, phase string, payload []byte) (awscli.Creds, *connector.Failure)
}

// awsTFPrepare: el agente prepara un cambio de Terraform. Nunca se ejecuta solo.
func (s *Server) awsTFPrepare(w http.ResponseWriter, r *http.Request) {
	me, ok := s.agent(w, r, "aws.tf.prepare")
	if !ok {
		return
	}
	op := auth.OpAWSTF
	c, ok := s.writableConn(w, me, r.PathValue("alias"), op)
	if !ok {
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, maxTFBody+1))
	if rerr != nil || len(body) > maxTFBody {
		s.changeDeny(w, me, c.Alias, op, 400, "invalid_request", "solicitud ilegible o demasiado grande")
		return
	}
	prep, f := s.aws.(tfConnector).PrepareTF(connector.Target{ID: c.ID, Alias: c.Alias}, body)
	if f != nil {
		e := s.connAudit(me, "aws.tf.prepare", &c, c.Alias, op)
		e.Outcome, e.ErrorCode, e.HTTPStatus = "denied", f.Tag, f.Status
		if err := s.emitStrict(e); err != nil {
			s.log.Printf("AUDIT-ERROR aws.tf.prepare: %v", err)
			fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
			return
		}
		s.writeFailure(w, f)
		return
	}
	p, _ := awsconn.ParseTFPayload(prep.Body)
	s.finishPrepare(w, me, c, op, prep, awstf.PendingTTL, p.Summary())
}

func (s *Server) tfRecord(w http.ResponseWriter, r *http.Request, event string) (approverCtx, dbops.Record, connections.Connection, bool) {
	ap, ok := s.approver(w, r, event)
	if !ok {
		return ap, dbops.Record{}, connections.Connection{}, false
	}
	rec, ok := s.dbAdmRecord(w, r, ap, event)
	if !ok {
		return ap, rec, connections.Connection{}, false
	}
	if rec.Kind != awstf.Kind {
		fail(w, 409, "not_terraform: la operación no es un cambio de Terraform")
		return ap, rec, connections.Connection{}, false
	}
	c, cok := s.conns.ByID(rec.ConnectionID)
	if !cok || !c.Enabled || c.Engine != connections.AWS || c.Alias != rec.Alias {
		fail(w, 409, "connection_unavailable: la conexión ya no está disponible")
		return ap, rec, connections.Connection{}, false
	}
	return ap, rec, c, true
}

func sessionView(cr awscli.Creds, region string) map[string]any {
	return map[string]any{"accessKeyId": cr.AccessKeyID, "secretAccessKey": cr.SecretAccessKey, "sessionToken": cr.SessionToken,
		"expiration": cr.Expiration, "region": region}
}

// tfPlanSession: sesión del rol de LECTURA para planificar una operación pendiente (no cambia su estado).
func (s *Server) tfPlanSession(w http.ResponseWriter, r *http.Request) {
	ap, rec, c, ok := s.tfRecord(w, r, "aws.tf.plan_session")
	if !ok {
		return
	}
	if rec.State != ops.Pending {
		fail(w, 409, "not_pending: solo se planifica una operación pendiente")
		return
	}
	cr, f := s.aws.(tfConnector).Session(r.Context(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connSecret(c), rec.ID, awsconn.PhasePlan, rec.Payload)
	e := dbEvent("aws.tf.plan_session", "ok", rec)
	ap.fill(&e)
	if f != nil {
		e.Outcome, e.ErrorCode, e.HTTPStatus = "error", f.Tag, f.Status
		s.emit(e)
		s.writeFailure(w, f)
		return
	}
	e.HTTPStatus = 200
	if err := s.emitStrict(e); err != nil { // sin auditoría no salen credenciales
		fail(w, 500, "audit_failure: no se pudo registrar la auditoría")
		return
	}
	noStore(w)
	p, _ := awsconn.ParseTFPayload(rec.Payload)
	jsonReply(w, 200, map[string]any{"opId": rec.ID, "phase": awsconn.PhasePlan, "session": sessionView(cr, p.Region)})
}

// tfApprove: tras Begin (hash aprobado, uso único) entrega la sesión del rol de DESPLIEGUE; la operación queda en
// ejecución hasta que el operador informe el resultado (tf-finish). Si no llega, un reinicio la deja indeterminada.
func (s *Server) tfApprove(w http.ResponseWriter, ap approverCtx, started dbops.Record) {
	c, _ := s.conns.ByID(started.ConnectionID)
	cr, f := s.aws.(tfConnector).Session(contextBackground(), connector.Target{ID: c.ID, Alias: c.Alias}, s.connWriteSecret(c), started.ID, awsconn.PhaseApply, started.Payload)
	if f != nil {
		_ = s.dbstore.Finish(started.ID, dbops.Failed, f.Tag, nil) // no se entregó nada: nada pudo aplicarse
		e := dbEvent("aws.tf.apply_session", "error", started)
		e.ErrorCode, e.HTTPStatus = f.Tag, f.Status
		ap.fill(&e)
		s.emit(e)
		s.writeFailure(w, f)
		return
	}
	e := dbEvent("aws.tf.apply_session", "ok", started)
	e.HTTPStatus = 200
	ap.fill(&e)
	s.emit(e)
	noStore(w)
	p, _ := awsconn.ParseTFPayload(started.Payload)
	out := dbView(started)
	out["phase"], out["session"] = awsconn.PhaseApply, sessionView(cr, p.Region)
	out["message"] = "aprobada: aplique el plan revisado y registre el resultado (ws tf apply lo hace solo)"
	jsonReply(w, 200, out)
}

type tfFinishReq struct {
	Result     string `json:"result"` // executed | failed | indeterminate
	Code       string `json:"code"`
	Detail     string `json:"detail"`
	PlanSHA256 string `json:"planSHA256"`
	DurationMs int64  `json:"durationMs"`
}

var tfCodeOK = func(s string) bool {
	if s == "" || len(s) > 40 {
		return s == ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// tfFinish: el operador informa el resultado del apply de una operación en ejecución.
func (s *Server) tfFinish(w http.ResponseWriter, r *http.Request) {
	ap, rec, _, ok := s.tfRecord(w, r, "aws.tf.finish")
	if !ok {
		return
	}
	var req tfFinishReq
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !tfCodeOK(req.Code) || (req.PlanSHA256 != "" && !hexRe.MatchString(req.PlanSHA256)) {
		fail(w, 400, "invalid_request: result (executed|failed|indeterminate), code, detail (≤200), planSHA256")
		return
	}
	if rec.State != ops.Executing {
		fail(w, 409, "not_executing: la operación no está en ejecución")
		return
	}
	detail := req.Detail
	if req.PlanSHA256 != "" {
		detail = "plan " + req.PlanSHA256[:16] + " " + detail
	}
	ev := &dbops.Evidence{DurationMs: req.DurationMs, Detail: strings.TrimSpace(detail)}
	var err error
	switch req.Result {
	case "executed":
		err = s.dbstore.Finish(rec.ID, dbops.Executed, "", ev)
	case "failed":
		err = s.dbstore.Finish(rec.ID, dbops.Failed, def(req.Code, "tf_apply_failed"), ev)
	case "indeterminate":
		err = s.dbstore.FinishUncertain(rec.ID, def(req.Code, "tf_apply_uncertain"), ev)
	default:
		fail(w, 400, "invalid_request: result debe ser executed, failed o indeterminate")
		return
	}
	if err != nil {
		fail(w, 409, "not_executing: "+err.Error())
		return
	}
	final, _ := s.dbstore.Get(rec.ID)
	e := dbEvent("aws.tf.finish", "ok", final)
	if req.Result != "executed" {
		e.Outcome, e.ErrorCode = "error", final.ErrorCode
	}
	e.HTTPStatus = 200
	ap.fill(&e)
	s.emit(e)
	jsonReply(w, 200, dbView(final))
}

func def(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
