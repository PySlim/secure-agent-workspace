// Package awsconn es el conector de las conexiones «aws» (hito M5, nivel 1): lecturas permitidas de la AWS CLI con el
// rol de lectura (aws.call) y escrituras de la lista de la conexión, PREPARADAS y ejecutadas tras la aprobación con el
// rol de escritura (aws.change.prepare). La validación y la ejecución de la CLI están en internal/awscli.
//
// La credencial que entrega el núcleo (connector.Secret) es la clave secreta del usuario IAM del ejecutor; el id de la
// clave, la región y los roles salen del catálogo por el ID estable de la conexión.
package awsconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

const (
	OpCall   connector.Op = "aws.call"
	OpChange connector.Op = "aws.change.prepare"
	// Kind es la clase de las operaciones preparadas (formato de dbops: minúsculas y guion bajo).
	Kind = "aws_call"
	// MaxRequestBytes: tamaño máximo de una solicitud (llamada o escritura).
	MaxRequestBytes = awscli.MaxAllBytes + 4<<10
	// CodeRejected: llamada rechazada por la validación (forma, opción global, valor con archivo o URL…).
	CodeRejected = "aws_call_rejected"
	// CodeForbidden: operación vetada (devuelve secretos o credenciales) o escritura fuera de la lista.
	CodeForbidden = "aws_operation_forbidden"
)

// Options configura el conector.
type Options struct {
	Catalog *connections.Catalog
	Runner  *awscli.Runner
}

type Connector struct {
	cat *connections.Catalog
	run *awscli.Runner
}

func New(o Options) *Connector { return &Connector{cat: o.Catalog, run: o.Runner} }

func (c *Connector) Descriptor() connector.Descriptor {
	return connector.Descriptor{Engine: connections.AWS, Label: "AWS", Reads: []connector.Op{OpCall}, Writes: []connector.Op{OpChange, OpTF}}
}

func fail(status int, tag, msg string) *connector.Failure {
	return &connector.Failure{Status: status, Tag: tag, Msg: msg}
}

var notAuthorized = fail(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")

// Request es lo que envía el agente (lectura o escritura).
type Request struct {
	Service          string   `json:"service"`
	Operation        string   `json:"operation"`
	Args             []string `json:"args"`
	ExpiresInSeconds int      `json:"expires_in_seconds,omitempty"`
}

// ParseRequest decodifica una solicitud estricta.
func ParseRequest(raw []byte) (Request, error) {
	var r Request
	if len(raw) > MaxRequestBytes {
		return r, errors.New("solicitud demasiado grande")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, errors.New("JSON inválido (service, operation, args[, expires_in_seconds])")
	}
	if r.ExpiresInSeconds < 0 || r.ExpiresInSeconds > 86400 {
		return r, errors.New("expires_in_seconds fuera de rango (1-86400)")
	}
	return r, nil
}

func (c *Connector) conn(t connector.Target) (connections.Connection, bool) {
	conn, ok := c.cat.ByID(t.ID)
	if !ok || conn.Engine != connections.AWS || !conn.Enabled || conn.AWS == nil {
		return connections.Connection{}, false
	}
	return conn, true
}

func (c *Connector) runner(conn connections.Connection) *awscli.Runner {
	r := c.run
	if r == nil {
		r = awscli.NewRunner("", 0, 0, nil)
	}
	return r
}

// Body es el cuerpo de una lectura.
type Body struct {
	Service    string          `json:"service"`
	Operation  string          `json:"operation"`
	Region     string          `json:"region"`
	Output     json.RawMessage `json:"output,omitempty"`
	Text       string          `json:"text,omitempty"` // salida que no es JSON (o JSON truncado)
	Truncated  bool            `json:"truncated"`
	DurationMs int64           `json:"durationMs"`
}

func (b Body) Metrics() (rows, bytes int, durationMs int64, truncated bool) {
	return 0, len(b.Output) + len(b.Text), b.DurationMs, b.Truncated
}

// Read ejecuta una llamada de LECTURA con el rol de lectura de la conexión.
func (c *Connector) Read(ctx context.Context, t connector.Target, key connector.Secret, req connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	conn, ok := c.conn(t)
	if !ok || req.Op != OpCall {
		return connector.ReadResult{}, notAuthorized
	}
	r, err := ParseRequest([]byte(req.Params["request"]))
	if err != nil {
		return connector.ReadResult{}, fail(400, "invalid_request", err.Error())
	}
	cmd, err := awscli.Parse(r.Service, r.Operation, r.Args)
	if err != nil {
		return connector.ReadResult{}, fail(400, CodeRejected, err.Error())
	}
	switch {
	case awscli.ForbiddenRead(cmd):
		return connector.ReadResult{}, fail(403, CodeForbidden, "«"+cmd.Name()+"» devuelve secretos o credenciales y no está disponible para el agente")
	case !awscli.IsRead(cmd):
		hint := "no es una lectura: las escrituras se preparan con «secure-exec aws change prepare» y solo si la conexión las permite"
		return connector.ReadResult{}, fail(403, CodeForbidden, "«"+cmd.Name()+"» "+hint)
	}
	secret, err := key()
	if err != nil {
		return connector.ReadResult{}, fail(503, "credential_unavailable", "la credencial de la conexión no está disponible")
	}
	run := c.runner(conn)
	res, err := run.CallWithLimits(ctx, awscli.Creds{AccessKeyID: conn.Read.User, SecretAccessKey: secret},
		awscli.Target{Region: conn.AWS.Region, RoleARN: conn.AWS.ReadRoleARN, Session: "secex-read-" + conn.Alias},
		cmd, conn.Limits.MaxBytes, time.Duration(conn.Limits.StatementTimeoutMs)*time.Millisecond)
	if f := callFailure(res, err); f != nil {
		return connector.ReadResult{}, f
	}
	b := Body{Service: cmd.Service, Operation: cmd.Operation, Region: conn.AWS.Region, Truncated: res.Truncated, DurationMs: res.DurationMs}
	out := bytes.TrimSpace(res.Stdout)
	if !res.Truncated && json.Valid(out) {
		b.Output = json.RawMessage(out)
	} else {
		b.Text = string(out)
	}
	return connector.ReadResult{Body: b}, nil
}

func callFailure(res awscli.Result, err error) *connector.Failure {
	switch {
	case errors.Is(err, awscli.ErrAssume):
		return fail(502, "assume_role_failed", "no se pudo asumir el rol de la conexión: "+strings.TrimPrefix(err.Error(), awscli.ErrAssume.Error()+": "))
	case err != nil:
		return fail(502, "aws_unavailable", "no se pudo ejecutar la AWS CLI")
	case res.TimedOut:
		return fail(504, "aws_timeout", "la llamada superó el tiempo máximo de la conexión")
	case res.ExitCode != 0:
		msg := res.Stderr
		if msg == "" {
			msg = fmt.Sprintf("la AWS CLI terminó con el código %d", res.ExitCode)
		}
		return fail(422, fmt.Sprintf("aws_exit_%d", res.ExitCode), msg)
	}
	return nil
}

// Payload es lo que se almacena, se hashea y se aprueba: la llamada EXACTA y el destino (cuenta, región, rol).
type Payload struct {
	ConnectionID string         `json:"connection_id"`
	AccountID    string         `json:"account_id"`
	Region       string         `json:"region"`
	RoleARN      string         `json:"role_arn"`
	Command      awscli.Command `json:"command"`
}

// ParsePayload decodifica un payload almacenado.
func ParsePayload(b []byte) (Payload, error) {
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	return p, nil
}

// CommandLine es la llamada como la escribiría una persona (para revisarla).
func (p Payload) CommandLine() string {
	parts := []string{"aws", p.Command.Service, p.Command.Operation}
	for _, a := range p.Command.Args {
		if a == "" || strings.ContainsAny(a, " \t\n'\"$`\\|&;<>()*?[]{}") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// Review es la vista que revisa el operador.
func (p Payload) Review() map[string]any {
	return map[string]any{"command": p.CommandLine(), "account": p.AccountID, "region": p.Region, "role": p.RoleARN,
		"operation": p.Command.Name()}
}

// Summary es el resumen que recibe el agente al preparar.
func (p Payload) Summary() map[string]any {
	return map[string]any{"command": p.CommandLine(), "region": p.Region, "account": p.AccountID}
}

// Classify: toda solicitud de escritura es aws.change.prepare.
func (c *Connector) Classify(raw []byte) (connector.Op, *connector.Failure) {
	if _, err := ParseRequest(raw); err != nil {
		return "", fail(400, "invalid_request", err.Error())
	}
	return OpChange, nil
}

// Prepare valida la escritura contra la lista de la conexión y produce el payload canónico. No toca AWS.
func (c *Connector) Prepare(ctx context.Context, t connector.Target, key connector.Secret, raw []byte) (connector.Prepared, *connector.Failure) {
	conn, ok := c.conn(t)
	if !ok {
		return connector.Prepared{}, notAuthorized
	}
	r, err := ParseRequest(raw)
	if err != nil {
		return connector.Prepared{}, fail(400, "invalid_request", err.Error())
	}
	cmd, err := awscli.Parse(r.Service, r.Operation, r.Args)
	if err != nil {
		return connector.Prepared{}, fail(400, CodeRejected, err.Error())
	}
	if !conn.AWS.AllowsWrite(cmd) {
		return connector.Prepared{}, fail(403, CodeForbidden, "«"+cmd.Name()+"» no está entre las escrituras permitidas de esta conexión ("+strings.Join(conn.AWS.AllowedWrites, ", ")+")")
	}
	if cmd.Args == nil {
		cmd.Args = []string{}
	}
	p := Payload{ConnectionID: conn.ID, AccountID: conn.AWS.AccountID, Region: conn.AWS.Region, RoleARN: conn.AWS.WriteRoleARN, Command: cmd}
	body, _ := json.Marshal(p)
	return connector.Prepared{Kind: Kind, Body: body, EquivName: cmd.Name()}, nil
}

// Execute ejecuta EXACTAMENTE la llamada aprobada con el rol de escritura, si el destino sigue siendo el mismo.
func (c *Connector) Execute(ctx context.Context, t connector.Target, key connector.Secret, a connector.Approved) connector.Outcome {
	conn, ok := c.conn(t)
	if !ok || a.Kind != Kind { // un cambio de Terraform (awstf.Kind) jamás se ejecuta aquí: lo aplica el operador desde el host
		return connector.Outcome{Result: connector.Failed, Code: "connection_unavailable"}
	}
	p, err := ParsePayload(a.Body)
	if err != nil {
		return connector.Outcome{Result: connector.Failed, Code: "invalid_payload"}
	}
	// la conexión pudo cambiar entre preparar y aprobar: se ejecuta solo contra el destino aprobado
	if p.ConnectionID != conn.ID || p.AccountID != conn.AWS.AccountID || p.Region != conn.AWS.Region || p.RoleARN != conn.AWS.WriteRoleARN || !conn.AWS.AllowsWrite(p.Command) {
		return connector.Outcome{Result: connector.Failed, Code: "connection_changed"}
	}
	cmd, err := awscli.Parse(p.Command.Service, p.Command.Operation, p.Command.Args)
	if err != nil {
		return connector.Outcome{Result: connector.Failed, Code: "invalid_payload"}
	}
	secret, err := key()
	if err != nil {
		return connector.Outcome{Result: connector.Failed, Code: "credential_unavailable"}
	}
	res, err := c.runner(conn).CallWithLimits(ctx, awscli.Creds{AccessKeyID: conn.Read.User, SecretAccessKey: secret},
		awscli.Target{Region: p.Region, RoleARN: p.RoleARN, Session: "secex-" + a.OpID}, cmd, conn.Limits.MaxBytes,
		time.Duration(conn.Limits.StatementTimeoutMs)*time.Millisecond)
	if errors.Is(err, awscli.ErrAssume) { // no llegó a llamarse a la operación
		return connector.Outcome{Result: connector.Failed, Code: "assume_role_failed"}
	}
	switch awscli.Classify(res, err) {
	case awscli.Applied:
		o := connector.Outcome{Result: connector.Executed}
		o.Output, o.OutputNote = writeOutput(cmd, res)
		return o
	case awscli.NotApplied:
		return connector.Outcome{Result: connector.Failed, Code: fmt.Sprintf("aws_exit_%d", res.ExitCode), Output: errorOutput(res)}
	}
	code := "aws_uncertain"
	if res.TimedOut {
		code = "aws_timeout"
	} else if res.ExitCode > 0 {
		code = fmt.Sprintf("aws_exit_%d", res.ExitCode)
	}
	return connector.Outcome{Result: connector.Indeterminate, Code: code}
}

// MaxOutput es lo máximo que se guarda de la respuesta de una escritura (el registro de la operación vive en disco).
const MaxOutput = 32 << 10

// Notas de OutputNote.
const (
	NoteWithheld  = "withheld"  // la respuesta es un secreto (awscli.SecretOutput): no se devuelve
	NoteTruncated = "truncated" // la respuesta superó el límite
	NoteRedacted  = "redacted"  // se tacharon campos con nombre de secreto
)

// writeOutput es la respuesta de una escritura aplicada que puede ver el agente.
func writeOutput(cmd awscli.Command, res awscli.Result) (string, string) {
	if awscli.SecretOutput(cmd) {
		return "", NoteWithheld
	}
	out := bytes.TrimSpace(res.Stdout)
	// una respuesta cortada no se puede tachar por campos: no se devuelve un trozo que podría llevar un secreto
	if res.Truncated || len(out) > MaxOutput {
		return "", NoteTruncated
	}
	note := ""
	if s, n := awscli.ScrubOutput(out); n > 0 {
		out, note = s, NoteRedacted
	}
	return string(out), note
}

// errorOutput es el mensaje de error de la CLI (sin la respuesta), recortado.
func errorOutput(res awscli.Result) string {
	msg := strings.TrimSpace(res.Stderr)
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	return msg
}

// Verify: no hay una comprobación genérica de si una llamada de AWS se aplicó; el operador lo comprueba en la consola o
// en CloudTrail (sesión «secex-<id>») y concilia con --attest.
func (c *Connector) Verify(ctx context.Context, t connector.Target, key connector.Secret, e connector.Evidence) (connector.Proof, error) {
	return connector.Proof{State: connector.ProofInconclusive, Note: "AWS no permite comprobarlo de forma genérica: busque la sesión secex-<id de operación> en CloudTrail"}, nil
}
