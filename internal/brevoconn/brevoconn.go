// Package brevoconn es el ADAPTADOR de Brevo detrás de la interfaz connector.Connector.
//
// Contiene, sin cambios de comportamiento, la lógica que en v0.2.0 vivía dentro del servidor:
// lectura de plantillas, validación y preparación de create/update, ejecución de la escritura
// aprobada, clasificación de resultados inciertos y comprobación remota para conciliar.
// Los textos públicos, códigos de error, mensajes de registro y el formato del payload son los
// de v0.2.0 (lo verifican las pruebas de oro y las de compatibilidad de operaciones).
package brevoconn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevo"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/ops"
)

const (
	// MaxHTML es el tamaño máximo de HTML de una plantilla (1 MiB).
	MaxHTML = 1 << 20
	// MaxRequestBytes es el tamaño máximo del cuerpo de una solicitud de preparación.
	MaxRequestBytes = 2 << 20
)

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Logf es la función de registro del servicio (misma que usaba el servidor).
type Logf func(format string, a ...any)

// Connector implementa connector.Connector para Brevo.
type Connector struct {
	cl   *brevo.Client
	logf Logf
}

var _ connector.Connector = (*Connector)(nil)

func New(cl *brevo.Client, logf Logf) *Connector {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Connector{cl: cl, logf: logf}
}

func (c *Connector) Descriptor() connector.Descriptor {
	return connector.Descriptor{
		Engine: "brevo", Label: "Brevo",
		Reads:  []connector.Op{auth.OpList, auth.OpGet},
		Writes: []connector.Op{auth.OpCreate, auth.OpUpdate},
	}
}

// HashHTML es el SHA-256 (hex) de un HTML, el que usan «sha256» y «expectedSHA256».
func HashHTML(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }

// ---------- tipos de la API de Brevo ----------

type template struct {
	ID          int             `json:"id"`
	Name        string          `json:"name"`
	Subject     string          `json:"subject"`
	IsActive    bool            `json:"isActive"`
	HTMLContent string          `json:"htmlContent,omitempty"`
	ModifiedAt  string          `json:"modifiedAt,omitempty"`
	Sender      json.RawMessage `json:"sender,omitempty"`
}

type templateList struct {
	Count     int        `json:"count"`
	Templates []template `json:"templates"`
}

// prepareReq es el cuerpo de una solicitud de preparación (contrato público v0.2.0).
type prepareReq struct {
	Kind           string `json:"kind"`
	TemplateID     int    `json:"templateId"`
	Name           string `json:"name"`
	Subject        string `json:"subject"`
	SenderEmail    string `json:"senderEmail"`
	SenderName     string `json:"senderName"`
	HTMLContent    string `json:"htmlContent"`
	ExpectedSHA256 string `json:"expectedSHA256"`
}

// ---------- acceso a Brevo ----------

func (c *Connector) call(t connector.Target, key connector.Secret, method, path string, payload any) ([]byte, int, error) {
	k, err := key()
	if err != nil {
		return nil, 0, err
	}
	b, status, err := c.cl.Do(method, path, k, payload)
	var he *brevo.HTTPError
	if errors.As(err, &he) {
		c.logf("Brevo request %s %s: HTTP %d cuenta=%s", method, path, he.Status, t.Alias)
	}
	return b, status, err
}

func (c *Connector) fetch(t connector.Target, key connector.Secret, id int) (template, error) {
	b, _, err := c.call(t, key, "GET", fmt.Sprintf("/%d", id), nil)
	if err != nil {
		return template{}, err
	}
	var tp template
	if err = json.Unmarshal(b, &tp); err != nil {
		return tp, err
	}
	return tp, nil
}

// upstream traduce un fallo de la llamada a Brevo. En rutas v0.1 se conserva el 502 genérico de
// v0.1; en v0.2 la credencial ausente/inválida se distingue (503).
func upstream(legacy bool, err error, msg string) *connector.Failure {
	if !legacy {
		switch {
		case errors.Is(err, accounts.ErrCredentialMissing):
			return &connector.Failure{Status: 503, Msg: "credential_missing: la cuenta no tiene credencial disponible", Cause: err}
		case errors.Is(err, accounts.ErrCredentialInvalid):
			return &connector.Failure{Status: 503, Msg: "credential_invalid: la credencial de la cuenta no es válida", Cause: err}
		}
	}
	return &connector.Failure{Status: 502, Msg: msg, Cause: err}
}

// ---------- lectura ----------

func (c *Connector) Read(_ context.Context, t connector.Target, key connector.Secret, req connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	switch req.Op {
	case auth.OpGet:
		id, e := strconv.Atoi(req.Params["id"])
		if e != nil || id <= 0 {
			return connector.ReadResult{}, &connector.Failure{Status: 400, Msg: "ID inválido"}
		}
		tp, e := c.fetch(t, key, id)
		if e != nil {
			return connector.ReadResult{}, upstream(req.Legacy, e, "No se pudo consultar la plantilla")
		}
		return connector.ReadResult{Body: map[string]any{"id": tp.ID, "name": tp.Name, "subject": tp.Subject, "isActive": tp.IsActive, "modifiedAt": tp.ModifiedAt, "sender": tp.Sender, "htmlContent": tp.HTMLContent, "sha256": HashHTML(tp.HTMLContent)}}, nil
	case auth.OpList:
		offset := 0
		all := []template{}
		count := 0
		for page := 0; page < 20; page++ {
			b, _, e := c.call(t, key, "GET", fmt.Sprintf("?limit=50&offset=%d", offset), nil)
			if e != nil {
				return connector.ReadResult{}, upstream(req.Legacy, e, "No se pudieron consultar plantillas")
			}
			var response templateList
			if e = json.Unmarshal(b, &response); e != nil {
				return connector.ReadResult{}, &connector.Failure{Status: 502, Msg: "Respuesta Brevo inválida"}
			}
			count = response.Count
			for _, tp := range response.Templates {
				tp.HTMLContent = ""
				tp.Sender = nil
				all = append(all, tp)
			}
			offset += len(response.Templates)
			if len(response.Templates) == 0 || offset >= count || len(response.Templates) < 50 {
				break
			}
		}
		return connector.ReadResult{Body: map[string]any{"count": count, "returned": len(all), "templates": all}}, nil
	}
	return connector.ReadResult{}, &connector.Failure{Status: 500, Msg: "operación de lectura no soportada"}
}

// ---------- preparación ----------

func decodeRequest(raw []byte) (prepareReq, *connector.Failure) {
	var req prepareReq
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, &connector.Failure{Status: 400, Msg: "invalid_request: JSON inválido"}
	}
	return req, nil
}

func (c *Connector) Classify(raw []byte) (connector.Op, *connector.Failure) {
	req, f := decodeRequest(raw)
	if f != nil {
		return "", f
	}
	switch req.Kind {
	case "create":
		return auth.OpCreate, nil
	case "update":
		return auth.OpUpdate, nil
	}
	return "", &connector.Failure{Status: 400, Msg: "invalid_request: kind debe ser create o update"}
}

func (c *Connector) Prepare(_ context.Context, t connector.Target, key connector.Secret, raw []byte) (connector.Prepared, *connector.Failure) {
	req, f := decodeRequest(raw)
	if f != nil {
		return connector.Prepared{}, f
	}
	if len(req.HTMLContent) < 11 || len(req.HTMLContent) > MaxHTML {
		return connector.Prepared{}, &connector.Failure{Status: 400, Msg: "invalid_request: HTML de 11 bytes a 1 MiB requerido"}
	}
	p := ops.Payload{V: 1, Kind: ops.Kind(req.Kind), AccountID: t.ID, Alias: t.Alias, HTML: req.HTMLContent}
	switch req.Kind {
	case "create":
		if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Subject) == "" || strings.TrimSpace(req.SenderEmail) == "" || req.TemplateID != 0 || req.ExpectedSHA256 != "" {
			return connector.Prepared{}, &connector.Failure{Status: 400, Msg: "invalid_request: create requiere nombre, asunto y remitente, y no admite templateId ni expectedSHA256"}
		}
		p.Name, p.Subject, p.SenderEmail, p.SenderName = req.Name, req.Subject, req.SenderEmail, req.SenderName
	case "update":
		if req.TemplateID <= 0 || !hexRe.MatchString(req.ExpectedSHA256) || req.Name != "" || req.Subject != "" || req.SenderEmail != "" || req.SenderName != "" {
			return connector.Prepared{}, &connector.Failure{Status: 400, Msg: "invalid_request: update requiere templateId y expectedSHA256 (hex de 64) y solo cambia el HTML"}
		}
		old, err := c.fetch(t, key, req.TemplateID)
		if err != nil {
			return connector.Prepared{}, upstream(false, err, "No se pudo verificar la plantilla existente")
		}
		if old.IsActive {
			return connector.Prepared{}, &connector.Failure{Status: 403, Tag: "template_active", Msg: "no se permite modificar plantillas activas", Audit: true}
		}
		if HashHTML(old.HTMLContent) != req.ExpectedSHA256 {
			return connector.Prepared{}, &connector.Failure{Status: 409, Tag: "stale_base", Msg: "la plantilla cambió desde la exportación; vuelve a exportarla", Audit: true}
		}
		p.TemplateID, p.BaseSHA256 = req.TemplateID, req.ExpectedSHA256
		p.Name, p.Subject = old.Name, old.Subject // informativos: identifican el destino
	}
	return connector.Prepared{Kind: req.Kind, Body: p.Canonical(), EquivName: p.Name, EquivID: p.TemplateID}, nil
}

// ---------- ejecución ----------

func (c *Connector) Execute(_ context.Context, t connector.Target, key connector.Secret, a connector.Approved) connector.Outcome {
	p, err := ops.PayloadFromBody(a.Body)
	if err != nil {
		return connector.Outcome{Result: connector.Failed, Code: "invalid_payload"}
	}
	switch ops.Kind(a.Kind) {
	case ops.Update:
		old, err := c.fetch(t, key, a.ResourceID)
		if err != nil {
			return connector.Outcome{Result: connector.Failed, Code: errCode(err)}
		}
		if old.IsActive {
			return connector.Outcome{Result: connector.Failed, Code: "template_active"}
		}
		if HashHTML(old.HTMLContent) != p.BaseSHA256 {
			return connector.Outcome{Result: connector.Stale, Code: "remote_changed"}
		}
		if _, status, err := c.call(t, key, "PUT", fmt.Sprintf("/%d", a.ResourceID), map[string]any{"htmlContent": p.HTML}); err != nil {
			st, code := classifyWrite(err)
			if st == ops.Indeterminate {
				return connector.Outcome{Result: connector.Indeterminate, Code: code, ResultID: a.ResourceID, RemoteHTTP: remoteStatus(err, status)}
			}
			return connector.Outcome{Result: connector.Failed, Code: code}
		}
		c.logf("Brevo UPDATE plantilla id=%d cuenta=%s op=%s", a.ResourceID, t.Alias, a.OpID)
		return connector.Outcome{Result: connector.Executed, ResultID: a.ResourceID}
	default:
		data := map[string]any{"templateName": p.Name, "subject": p.Subject, "sender": map[string]string{"email": p.SenderEmail, "name": p.SenderName}, "htmlContent": p.HTML, "isActive": false}
		b, status, err := c.call(t, key, "POST", "", data)
		if err != nil {
			st, code := classifyWrite(err)
			if st == ops.Indeterminate {
				return connector.Outcome{Result: connector.Indeterminate, Code: code, RemoteHTTP: remoteStatus(err, status)}
			}
			return connector.Outcome{Result: connector.Failed, Code: code}
		}
		var res struct {
			ID int `json:"id"`
		}
		if jerr := json.Unmarshal(b, &res); jerr != nil || res.ID <= 0 {
			// 2xx pero sin identificador utilizable: la plantilla probablemente existe, sin id
			return connector.Outcome{Result: connector.Indeterminate, Code: "brevo_uncertain_no_id", RemoteHTTP: status}
		}
		c.logf("Brevo CREATE plantilla id=%d cuenta=%s op=%s", res.ID, t.Alias, a.OpID)
		return connector.Outcome{Result: connector.Executed, ResultID: res.ID}
	}
}

// classifyWrite decide el estado de una escritura que devolvió error:
//   - Failed (fallo CONFIRMADO, nada se ejecutó): no se llegó a enviar (credencial ausente/
//     inválida, cuenta deshabilitada) o Brevo rechazó explícitamente con 4xx (salvo 408).
//   - Indeterminate: transporte, tiempo agotado, cuerpo ilegible, 408, 5xx u otro estado
//     no definitivo. Un 5xx NO prueba que Brevo no ejecutara la operación.
func classifyWrite(err error) (ops.State, string) {
	var he *brevo.HTTPError
	var ue *brevo.UncertainError
	switch {
	case errors.As(err, &ue):
		return ops.Indeterminate, "brevo_uncertain_" + ue.Reason
	case errors.As(err, &he):
		if he.Status >= 400 && he.Status < 500 && he.Status != 408 {
			return ops.Failed, fmt.Sprintf("brevo_http_%d", he.Status)
		}
		return ops.Indeterminate, fmt.Sprintf("brevo_uncertain_http_%d", he.Status)
	}
	return ops.Failed, errCode(err) // credencial/cuenta: no se envió nada
}

func remoteStatus(err error, status int) int {
	var he *brevo.HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return status
}

// ErrCode traduce un error de acceso a Brevo/credencial a un código público estable.
func ErrCode(err error) string { return errCode(err) }

func errCode(err error) string {
	var he *brevo.HTTPError
	switch {
	case errors.As(err, &he):
		return fmt.Sprintf("brevo_http_%d", he.Status)
	case errors.Is(err, accounts.ErrCredentialMissing):
		return "credential_missing"
	case errors.Is(err, accounts.ErrCredentialInvalid):
		return "credential_invalid"
	case errors.Is(err, accounts.ErrDisabled):
		return "account_disabled"
	}
	return "brevo_unreachable"
}

// ---------- comprobación remota (conciliación) ----------

// Verify consulta (solo lectura) el estado remoto y lo contrasta con la operación:
//   - update: el HTML remoto coincide con el aprobado (applied) o con la base (not_applied);
//     cualquier otro contenido (alguien más lo editó) es no concluyente.
//   - create: busca plantillas con el mismo nombre; si alguna tiene el HTML aprobado → applied;
//     si no hay ninguna del mismo nombre → not_applied; si las hay con otro HTML → no concluyente.
func (c *Connector) Verify(_ context.Context, t connector.Target, key connector.Secret, e connector.Evidence) (connector.Proof, error) {
	if ops.Kind(e.Kind) == ops.Update {
		tp, err := c.fetch(t, key, e.ResourceID)
		if err != nil {
			return connector.Proof{}, err
		}
		switch h := HashHTML(tp.HTMLContent); {
		case h == e.ContentSHA256:
			return connector.Proof{State: connector.ProofApplied, IDs: []int{e.ResourceID}, Note: "el HTML remoto coincide con el aprobado"}, nil
		case h == e.BaseSHA256:
			return connector.Proof{State: connector.ProofNotApplied, Note: "el HTML remoto coincide con la base (sin cambios)"}, nil
		}
		return connector.Proof{State: connector.ProofInconclusive, Note: "el HTML remoto no coincide ni con lo aprobado ni con la base (editado por otra parte)"}, nil
	}
	if strings.TrimSpace(e.TargetName) == "" {
		return connector.Proof{}, errors.New("sin destino registrado")
	}
	var same, matches []int
	offset := 0
	for page := 0; page < 20; page++ {
		b, _, er := c.call(t, key, "GET", fmt.Sprintf("?limit=50&offset=%d", offset), nil)
		if er != nil {
			return connector.Proof{}, er
		}
		var resp templateList
		if er = json.Unmarshal(b, &resp); er != nil {
			return connector.Proof{}, er
		}
		for _, tp := range resp.Templates {
			if strings.EqualFold(strings.TrimSpace(tp.Name), strings.TrimSpace(e.TargetName)) {
				same = append(same, tp.ID)
			}
		}
		offset += len(resp.Templates)
		if len(resp.Templates) == 0 || offset >= resp.Count || len(resp.Templates) < 50 {
			break
		}
	}
	for _, id := range same {
		tp, er := c.fetch(t, key, id)
		if er != nil {
			return connector.Proof{}, er
		}
		if HashHTML(tp.HTMLContent) == e.ContentSHA256 {
			matches = append(matches, id)
		}
	}
	switch {
	case len(matches) > 0:
		return connector.Proof{State: connector.ProofApplied, IDs: matches, Note: "existe una plantilla con el nombre y el HTML aprobados"}, nil
	case len(same) == 0:
		return connector.Proof{State: connector.ProofNotApplied, Note: "no existe ninguna plantilla con ese nombre"}, nil
	}
	return connector.Proof{State: connector.ProofInconclusive, IDs: same, Note: "hay plantillas con ese nombre pero con otro contenido"}, nil
}
