// Package audit registra eventos en JSON de una línea. Nunca recibe API Keys,
// contraseñas, tokens ni HTML: Event no tiene campos para ellos y se rechaza cualquier
// valor de texto que contenga el prefijo de una clave.
package audit

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"example.com/secure-executor/internal/secrets"
)

type Event struct {
	Time             time.Time `json:"ts"`
	Event            string    `json:"event"`
	Outcome          string    `json:"outcome"` // ok | denied | error
	ErrorCode        string    `json:"error_code,omitempty"`
	HTTPStatus       int       `json:"http_status,omitempty"`
	RequesterName    string    `json:"requester,omitempty"`
	RequesterUID     *uint32   `json:"requester_uid,omitempty"`
	RequesterPID     int32     `json:"requester_pid,omitempty"`
	ApproverName     string    `json:"approver,omitempty"`
	ApproverUID      *uint32   `json:"approver_uid,omitempty"`
	ApproverPID      int32     `json:"approver_pid,omitempty"`
	ApproverLoginUID *uint32   `json:"approver_loginuid,omitempty"`
	AccountAlias     string    `json:"account,omitempty"`
	AccountID        string    `json:"account_id,omitempty"`
	Operation        string    `json:"operation,omitempty"`
	TemplateID       int       `json:"template_id,omitempty"`
	OpID             string    `json:"op_id,omitempty"`
	State            string    `json:"state,omitempty"`
	PayloadSHA256    string    `json:"payload_sha256,omitempty"`
	HTMLBytes        int       `json:"html_bytes,omitempty"`
	Verification     string    `json:"verification,omitempty"`    // conciliación: remote-verified | operator-attested
	EvidenceSHA256   string    `json:"evidence_sha256,omitempty"` // hash de la nota del operador (nunca el texto)
	Resolution       string    `json:"resolution,omitempty"`
	// Campos opcionales para conectores futuros (v0.3). Los eventos de Brevo NO los usan, así que
	// su serialización es idéntica a la de v0.2.0.
	Connector  string `json:"connector,omitempty"`  // motor del destino («postgres»)
	Connection string `json:"connection,omitempty"` // alias de la conexión
	// Lecturas de bases de datos (F3): solo METADATOS; nunca filas, valores ni el texto de la consulta
	// (el texto se identifica por su SHA-256 en payload_sha256).
	Rows        int   `json:"rows,omitempty"`
	ResultBytes int   `json:"result_bytes,omitempty"`
	DurationMs  int64 `json:"duration_ms,omitempty"`
	Truncated   bool  `json:"truncated,omitempty"`
	// Escrituras de bases de datos (F4): recurso afectado («esquema.tabla»); nunca valores.
	Resource string `json:"resource,omitempty"`
	// Lecturas de bases de datos (F5-D): ambiente de la conexión y resultado de la verificación del destino
	// («strong (service, pdb)», «weak (service, user)»…). Solo metadatos operativos.
	Environment string `json:"environment,omitempty"`
	TargetCheck string `json:"target_check,omitempty"`
}

// Sink recibe eventos. Un error significa «no quedó registrado».
type Sink interface{ Write(Event) error }

var ErrSecretInEvent = errors.New("evento rechazado: contiene algo con forma de credencial")

// texts devuelve los campos de texto de un evento que se vigilan contra secretos.
func (e Event) texts() []string {
	return []string{e.Event, e.ErrorCode, e.RequesterName, e.ApproverName, e.AccountAlias, e.AccountID, e.Operation, e.OpID, e.State, e.Verification, e.EvidenceSHA256, e.Resolution, e.Connector, e.Connection, e.Resource}
}

// base vigila siempre las credenciales con forma conocida (Brevo: «xkeysib-»).
var base = secrets.Default()

func check(e Event) error {
	if base.Contains(e.texts()...) {
		return ErrSecretInEvent
	}
	return nil
}

// Guarded envuelve un sumidero y rechaza (fail-closed) los eventos que contengan cualquiera de
// los secretos registrados en el depurador, además de lo que ya vigila cada sumidero.
type Guarded struct {
	Sink
	Red *secrets.Redactor
}

func (g Guarded) Write(e Event) error {
	if g.Red.Contains(e.texts()...) {
		return ErrSecretInEvent
	}
	return g.Sink.Write(e)
}

// Lines escribe JSON-lines en un io.Writer.
type Lines struct {
	mu     sync.Mutex
	w      io.Writer
	Prefix string
}

func NewLines(w io.Writer, prefix string) *Lines { return &Lines{w: w, Prefix: prefix} }

func (l *Lines) Write(e Event) error {
	if err := check(e); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = io.WriteString(l.w, l.Prefix+string(b)+"\n")
	return err
}

// File añade al final de un archivo 0600 (O_APPEND), sincronizando cada línea.
type File struct {
	mu sync.Mutex
	f  *os.File
}

func OpenFile(path string) (*File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		f.Close()
		return nil, err
	}
	return &File{f: f}, nil
}

func (a *File) Write(e Event) error {
	if err := check(e); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err = a.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return a.f.Sync()
}

func (a *File) Close() error { return a.f.Close() }

// Multi escribe en todos; falla si CUALQUIERA falla (la verdad es el archivo).
type Multi []Sink

func (m Multi) Write(e Event) error {
	var errs []error
	for _, s := range m {
		if err := s.Write(e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ToLogger envía cada evento al log estándar (journald) con prefijo AUDIT.
func ToLogger(l *log.Logger) Sink { return NewLines(loggerWriter{l}, "AUDIT ") }

type loggerWriter struct{ l *log.Logger }

func (w loggerWriter) Write(p []byte) (int, error) {
	w.l.Print(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}
