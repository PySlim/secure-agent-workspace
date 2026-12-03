// Package dbops es el ALMACÉN DE OPERACIONES DE BASES DE DATOS (F2 v0.3.0): un sobre genérico y
// persistente para las escrituras que se PREPARAN y esperan aprobación humana, separado del almacén
// de Brevo (internal/ops), que no cambia.
//
// Mismas garantías que el almacén de Brevo (máquina de estados, escritura atómica, expiración, uso
// único, hash del contenido, detección de alteración, executing→indeterminate sin reintento,
// conciliación con evidencia, límites), con un sobre propio: conector, conexión (ID estable y alias),
// operación, payload inmutable y hash que VINCULA la operación a su conexión.
//
// AISLAMIENTO respecto de v0.2.x (un binario v0.2 no debe interpretar ni borrar estos registros):
//   - directorio distinto («operations-db») y NUNCA el de Brevo (Open lo rechaza si contiene
//     registros de Brevo o se llama «operations»);
//   - nombres de archivo distintos: «<id>.dbop.json» (v0.2 los descarta por nombre: no coincide con
//     «<32hex>.json») y temporales «<id>.dbop.wip» (v0.2 solo borra «*.tmp»);
//   - v0.2 nunca abre este directorio: lee únicamente <StateDirectory>/operations.
//
// F2 NO ejecuta SQL ni usa drivers: solo almacena, hashea y gobierna el ciclo de vida.
package dbops

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"example.com/secure-executor/internal/ops"
	"example.com/secure-executor/internal/secrets"
)

// Se reutilizan los estados y errores del almacén de Brevo: la máquina de estados es la misma.
type State = ops.State

const (
	Pending       = ops.Pending
	Executing     = ops.Executing
	Executed      = ops.Executed
	Failed        = ops.Failed
	Rejected      = ops.Rejected
	Canceled      = ops.Canceled
	Expired       = ops.Expired
	Stale         = ops.Stale
	Indeterminate = ops.Indeterminate
	Tampered      = ops.Tampered
)

var (
	ErrNotFound          = ops.ErrNotFound
	ErrNotPending        = ops.ErrNotPending
	ErrExpired           = ops.ErrExpired
	ErrHashMismatch      = ops.ErrHashMismatch
	ErrTampered          = ops.ErrTampered
	ErrSelfApproval      = ops.ErrSelfApproval
	ErrLimit             = ops.ErrLimit
	ErrBadID             = ops.ErrBadID
	ErrNotIndeterminate  = ops.ErrNotIndeterminate
	ErrAlreadyReconciled = ops.ErrAlreadyReconciled
	ErrBadResolution     = ops.ErrBadResolution
	ErrBadEvidence       = ops.ErrBadEvidence

	ErrBadPayload = errors.New("payload no válido: JSON de objeto, de hasta 1 MiB")
	ErrBadTarget  = errors.New("sobre no válido: conector, conexión, alias u operación con formato incorrecto")
	ErrWrongStore = errors.New("directorio no válido para el almacén de bases de datos")
)

const (
	// Schema identifica el formato del registro.
	Schema = "secex.dbop/1"
	// DirName es el nombre del directorio dentro de StateDirectory.
	DirName = "operations-db"

	MaxPayload = 1 << 20

	recSuffix = ".dbop.json"
	tmpSuffix = ".dbop.wip"
)

var (
	idRe      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	braceRe   = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
	connIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)
	aliasRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	opNameRe  = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$`)
	kindRe    = regexp.MustCompile(`^[a-z][a-z_]{1,31}$`)
	brevoFile = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)
)

func ValidID(id string) bool { return idRe.MatchString(id) }

// Envelope es lo que se hashea: vincula el contenido a su conector, conexión y operación.
// No incluye identidades ni fechas (las fija el almacén y no forman parte de lo que se aprueba).
type Envelope struct {
	V            int             `json:"v"`
	Connector    string          `json:"connector"`
	ConnectionID string          `json:"connection_id"`
	Alias        string          `json:"alias"`
	Operation    string          `json:"operation"`
	Kind         string          `json:"kind"`
	Body         json.RawMessage `json:"body"`
}

func (e Envelope) canonical() []byte { b, _ := json.Marshal(e); return b }

// Hash es el SHA-256 (hex) del sobre canónico: es lo que aprueba el operador.
func (e Envelope) Hash() string { x := sha256.Sum256(e.canonical()); return hex.EncodeToString(x[:]) }

// Evidence es la evidencia de una ejecución (sin datos de negocio ni secretos).
type Evidence struct {
	RowsAffected int64  `json:"rows_affected,omitempty"`
	DurationMs   int64  `json:"duration_ms,omitempty"`
	TargetCheck  string `json:"target_check,omitempty"` // huella del destino verificada al ejecutar
	Detail       string `json:"detail,omitempty"`       // texto corto sin secretos (≤200)
	// Output es la respuesta del destino que ve el solicitante (AWS), ya sin secretos conocidos (≤MaxOutput).
	Output     string `json:"output,omitempty"`
	OutputNote string `json:"output_note,omitempty"` // withheld | truncated | redacted
}

// MaxOutput es el tamaño máximo de Evidence.Output.
const MaxOutput = 32 << 10

// Reconciliation: un operador comprobó el resultado de una operación indeterminada.
type Reconciliation struct {
	Resolution     string       `json:"resolution"`   // applied | not_applied
	Verification   string       `json:"verification"` // remote-verified | operator-attested
	By             ops.Approver `json:"by"`
	At             time.Time    `json:"at"`
	Evidence       string       `json:"evidence"`
	EvidenceSHA256 string       `json:"evidence_sha256"`
}

// Record es el sobre persistente de una operación.
type Record struct {
	Schema        string          `json:"schema"`
	ID            string          `json:"id"`
	State         State           `json:"state"`
	Connector     string          `json:"connector"`
	ConnectionID  string          `json:"connection_id"`
	Alias         string          `json:"alias"`
	Operation     string          `json:"operation"`
	Kind          string          `json:"kind"`
	Requester     ops.Requester   `json:"requester"`
	Payload       json.RawMessage `json:"payload,omitempty"` // se purga al llegar a un estado terminal
	PayloadSHA256 string          `json:"payload_sha256"`
	PayloadBytes  int             `json:"payload_bytes"`
	EquivKey      string          `json:"equiv_key,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	ExpiresAt     time.Time       `json:"expires_at"`
	Approver      *ops.Approver   `json:"approver,omitempty"`
	AutoApproved  bool            `json:"auto_approved,omitempty"` // ejecutada por aprobación automática de la política (sin aprobador humano)
	ApprovedAt    *time.Time      `json:"approved_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	ErrorCode     string          `json:"error_code,omitempty"`
	Evidence      *Evidence       `json:"evidence,omitempty"`
	Reconciled    *Reconciliation `json:"reconciliation,omitempty"`
}

func (r *Record) envelope() Envelope {
	return Envelope{V: 1, Connector: r.Connector, ConnectionID: r.ConnectionID, Alias: r.Alias, Operation: r.Operation, Kind: r.Kind, Body: r.Payload}
}

// NewOp es la solicitud de una operación nueva.
type NewOp struct {
	Connector    string
	ConnectionID string
	Alias        string
	Operation    string // operación de política («pg.change.prepare»)
	Kind         string // «insert», «update», «delete»…
	Payload      json.RawMessage
	// EquivKey identifica el recurso afectado: una operación indeterminada sin conciliar bloquea otra con la misma clave.
	EquivKey string
}

type Store struct {
	dir      string
	now      func() time.Time
	lim      ops.Limits
	red      *secrets.Redactor
	mu       sync.Mutex
	recs     map[string]*Record
	Warnings []string
}

// Open abre (y crea con 0700) el almacén. Rechaza el directorio del almacén de Brevo.
func Open(dir string, lim ops.Limits, red *secrets.Redactor, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%w: debe ser absoluto", ErrWrongStore)
	}
	if filepath.Base(dir) == "operations" {
		return nil, fmt.Errorf("%w: «operations» es el almacén de Brevo", ErrWrongStore)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: no es un directorio", ErrWrongStore)
	}
	if fi.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%w: permisos %o, se exige 0700", ErrWrongStore, fi.Mode().Perm())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if brevoFile.MatchString(e.Name()) {
			return nil, fmt.Errorf("%w: contiene registros del almacén de Brevo (%s)", ErrWrongStore, "formato <id>.json")
		}
	}
	s := &Store{dir: dir, now: now, lim: lim, red: red, recs: map[string]*Record{}}
	if err := s.load(ents); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+recSuffix) }

func (s *Store) load(ents []fs.DirEntry) error {
	for _, e := range ents {
		name := e.Name()
		if strings.HasSuffix(name, tmpSuffix) { // escritura interrumpida (solo nuestros temporales)
			_ = os.Remove(filepath.Join(s.dir, name))
			continue
		}
		if !strings.HasSuffix(name, recSuffix) {
			s.Warnings = append(s.Warnings, "ignorado (nombre): "+name) // nunca se toca lo que no es nuestro
			continue
		}
		id := strings.TrimSuffix(name, recSuffix)
		if !ValidID(id) {
			s.Warnings = append(s.Warnings, "ignorado (nombre): "+name)
			continue
		}
		p := filepath.Join(s.dir, name)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
			s.Warnings = append(s.Warnings, "ignorado (tipo o permisos): "+name)
			continue
		}
		b, err := os.ReadFile(p)
		var r Record
		if err != nil || json.Unmarshal(b, &r) != nil || r.ID != id || r.Schema != Schema {
			s.Warnings = append(s.Warnings, "ignorado (contenido): "+name)
			continue
		}
		if !s.consistent(&r) {
			r.State, r.Payload = Tampered, nil
		}
		if r.State == Executing { // no se reintenta jamás: el destino pudo haber aplicado el cambio
			// el contenido APROBADO se conserva (sin reintentar) para poder verificar el resultado y conciliar
			r.State, r.ErrorCode = Indeterminate, "interrupted_during_execution"
			t := s.now().UTC()
			r.FinishedAt = &t
			if err := s.persist(&r); err != nil {
				return err
			}
		}
		s.recs[id] = &r
	}
	return nil
}

// consistent: el contenido coincide con su hash y con el sobre (conexión, alias, operación).
func (s *Store) consistent(r *Record) bool {
	if r.Payload == nil {
		return r.State.Terminal() // sin contenido solo es válido en estados terminales
	}
	return r.envelope().Hash() == r.PayloadSHA256 && len(r.Payload) == r.PayloadBytes &&
		validEnvelopeFields(r.Connector, r.ConnectionID, r.Alias, r.Operation, r.Kind) == nil
}

func validEnvelopeFields(connector, connID, alias, op, kind string) error {
	if !braceRe.MatchString(connector) || !connIDRe.MatchString(connID) || !aliasRe.MatchString(alias) || !opNameRe.MatchString(op) || !kindRe.MatchString(kind) {
		return ErrBadTarget
	}
	return nil
}

func (s *Store) persist(r *Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, r.ID+tmpSuffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path(r.ID))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, e := os.Open(s.dir); e == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func clone(r *Record) Record {
	c := *r
	if r.Payload != nil {
		c.Payload = append(json.RawMessage(nil), r.Payload...)
	}
	return c
}

func (s *Store) expireLocked(r *Record) {
	if r.State == Pending && !s.now().Before(r.ExpiresAt) {
		r.State, r.Payload = Expired, nil
		t := s.now().UTC()
		r.FinishedAt = &t
		_ = s.persist(r)
	}
}

// New registra una operación PENDIENTE e inmutable. No ejecuta nada.
func (s *Store) New(req ops.Requester, n NewOp, ttl time.Duration) (Record, error) {
	if err := validEnvelopeFields(n.Connector, n.ConnectionID, n.Alias, n.Operation, n.Kind); err != nil {
		return Record{}, err
	}
	if len(n.Payload) == 0 || len(n.Payload) > MaxPayload || !json.Valid(n.Payload) || strings.TrimSpace(string(n.Payload))[0] != '{' {
		return Record{}, ErrBadPayload
	}
	if s.red.Contains(string(n.Payload)) { // un secreto no debe quedar en el almacén
		return Record{}, ErrBadPayload
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, n.Payload); err != nil {
		return Record{}, ErrBadPayload
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.sweepLocked(now)
	pending, total, bytes, recent := 0, 0, 0, 0
	for _, r := range s.recs {
		if r.State == Pending {
			total++
			bytes += r.PayloadBytes
			if r.Requester.UID == req.UID {
				pending++
			}
		}
		if r.Requester.UID == req.UID && now.Sub(r.CreatedAt) < time.Minute {
			recent++
		}
	}
	switch {
	case s.lim.PreparePerMinute > 0 && recent >= s.lim.PreparePerMinute:
		return Record{}, fmt.Errorf("%w: demasiadas solicitudes por minuto", ErrLimit)
	case s.lim.MaxPendingPerUID > 0 && pending >= s.lim.MaxPendingPerUID:
		return Record{}, fmt.Errorf("%w: demasiadas operaciones pendientes de esta identidad", ErrLimit)
	case s.lim.MaxPendingTotal > 0 && total >= s.lim.MaxPendingTotal:
		return Record{}, fmt.Errorf("%w: demasiadas operaciones pendientes", ErrLimit)
	case s.lim.MaxPendingBytes > 0 && bytes+compact.Len() > s.lim.MaxPendingBytes:
		return Record{}, fmt.Errorf("%w: almacenamiento pendiente agotado", ErrLimit)
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	if ttl <= 0 {
		ttl = s.lim.TTL
	}
	r := &Record{Schema: Schema, ID: id, State: Pending, Connector: n.Connector, ConnectionID: n.ConnectionID, Alias: n.Alias,
		Operation: n.Operation, Kind: n.Kind, Requester: req, Payload: json.RawMessage(compact.Bytes()), PayloadBytes: compact.Len(),
		EquivKey: n.EquivKey, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	r.PayloadSHA256 = r.envelope().Hash()
	if err = s.persist(r); err != nil {
		return Record{}, err
	}
	s.recs[id] = r
	return clone(r), nil
}

func (s *Store) Get(id string) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return Record{}, ErrNotFound
	}
	s.expireLocked(r)
	return clone(r), nil
}

// List devuelve las operaciones (sin contenido), las más recientes primero.
func (s *Store) List(uid *uint32, state State) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Record
	for _, r := range s.recs {
		s.expireLocked(r)
		if (uid == nil || r.Requester.UID == *uid) && (state == "" || r.State == state) {
			c := clone(r)
			c.Payload = nil
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Begin consume la aprobación (uso único): comprueba estado, expiración, self_approval, coherencia
// del contenido y hash, y pasa a «executing». Quien ejecuta debe usar EXACTAMENTE el Payload devuelto.
func (s *Store) Begin(id string, ap ops.Approver, approvedSHA string) (Record, error) {
	return s.begin(id, &ap, approvedSHA)
}

// BeginAuto consume la operación por APROBACIÓN AUTOMÁTICA de la política (sin aprobador humano): mismas comprobaciones
// de estado, expiración y coherencia que Begin, sobre el hash que el propio almacén calculó al registrarla. Quien la llama
// debe haber comprobado antes que la política concede la aprobación automática al solicitante sobre esa conexión.
func (s *Store) BeginAuto(id string) (Record, error) {
	return s.begin(id, nil, "")
}

func (s *Store) begin(id string, ap *ops.Approver, approvedSHA string) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return Record{}, ErrNotFound
	}
	s.expireLocked(r)
	switch {
	case r.State == Expired:
		return Record{}, ErrExpired
	case r.State == Tampered:
		return Record{}, ErrTampered
	case r.State != Pending:
		return Record{}, fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	case ap != nil && ap.UID == r.Requester.UID:
		return Record{}, ErrSelfApproval
	case !s.consistent(r):
		r.State, r.Payload = Tampered, nil
		_ = s.persist(r)
		return Record{}, ErrTampered
	case ap != nil && approvedSHA != r.PayloadSHA256:
		return Record{}, ErrHashMismatch
	}
	now := s.now().UTC()
	prev := *r
	r.State, r.Approver, r.AutoApproved, r.ApprovedAt = Executing, ap, ap == nil, &now
	if err := s.persist(r); err != nil {
		*r = prev
		return Record{}, err
	}
	return clone(r), nil
}

func (s *Store) terminalLocked(r *Record, st State, code string, ev *Evidence) error {
	t := s.now().UTC()
	r.State, r.FinishedAt, r.ErrorCode, r.Evidence = st, &t, code, ev
	if st != Indeterminate { // el contenido se purga al terminar; solo una operación INDETERMINADA lo conserva hasta conciliarse
		r.Payload = nil
	}
	return s.persist(r)
}

func cleanEvidence(ev *Evidence, red *secrets.Redactor) *Evidence {
	if ev == nil {
		return nil
	}
	c := *ev
	if len(c.Detail) > 200 {
		c.Detail = c.Detail[:200]
	}
	c.Detail = red.Scrub(c.Detail)
	if len(c.Output) > MaxOutput {
		c.Output, c.OutputNote = "", "truncated"
	}
	c.Output = red.Scrub(c.Output)
	return &c
}

// Finish cierra una ejecución con un resultado CONFIRMADO (Executed, Failed o Stale).
func (s *Store) Finish(id string, st State, code string, ev *Evidence) error {
	if st != Executed && st != Failed && st != Stale {
		return fmt.Errorf("estado final no válido: %s (para un resultado incierto use FinishUncertain)", st)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return ErrNotFound
	}
	if r.State != Executing {
		return fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	return s.terminalLocked(r, st, code, cleanEvidence(ev, s.red))
}

// FinishUncertain cierra una ejecución cuyo resultado no puede afirmarse. NUNCA se reintenta.
func (s *Store) FinishUncertain(id, code string, ev *Evidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return ErrNotFound
	}
	if r.State != Executing {
		return fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	return s.terminalLocked(r, Indeterminate, code, cleanEvidence(ev, s.red))
}

// Blocking: ¿hay una operación indeterminada SIN conciliar sobre el mismo recurso de la misma conexión?
func (s *Store) Blocking(connectionID, operation, equivKey string) (Record, bool) {
	if equivKey == "" {
		return Record{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.State == Indeterminate && r.Reconciled == nil && r.ConnectionID == connectionID && r.Operation == operation && r.EquivKey == equivKey {
			return clone(r), true
		}
	}
	return Record{}, false
}

// ValidEvidence: nota del operador de 10 a 500 caracteres imprimibles, sin secretos.
func (s *Store) ValidEvidence(e string) error {
	e = strings.TrimSpace(e)
	n := 0
	for _, r := range e {
		n++
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			return ErrBadEvidence
		}
	}
	if n < 10 || n > 500 || s.red.Contains(e) {
		return ErrBadEvidence
	}
	return nil
}

// Reconcile registra que un operador comprobó el resultado de una operación indeterminada.
// No ejecuta nada; solo libera el bloqueo de operaciones equivalentes.
func (s *Store) Reconcile(id string, ap ops.Approver, resolution, verification, evidence string) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	if resolution != ops.ResApplied && resolution != ops.ResNotApplied {
		return Record{}, ErrBadResolution
	}
	if verification != ops.VerifRemote && verification != ops.VerifAttested {
		return Record{}, ErrBadResolution
	}
	if err := s.ValidEvidence(evidence); err != nil {
		return Record{}, err
	}
	ev := strings.TrimSpace(evidence)
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return Record{}, ErrNotFound
	}
	if r.State != Indeterminate {
		return clone(r), ErrNotIndeterminate
	}
	if r.Reconciled != nil {
		return clone(r), ErrAlreadyReconciled
	}
	sum := sha256.Sum256([]byte(ev))
	prevPayload := r.Payload
	r.Reconciled = &Reconciliation{Resolution: resolution, Verification: verification, By: ap, At: s.now().UTC(), Evidence: ev, EvidenceSHA256: hex.EncodeToString(sum[:])}
	r.Payload = nil // conciliada: el contenido ya no hace falta
	if err := s.persist(r); err != nil {
		r.Reconciled, r.Payload = nil, prevPayload
		return Record{}, err
	}
	return clone(r), nil
}

// Cancel: el solicitante cancela su operación pendiente (las ajenas no se revelan).
func (s *Store) Cancel(id string, uid uint32) (Record, error) {
	return s.close(id, &uid, Canceled, "canceled_by_requester", nil)
}

// Reject: un aprobador rechaza una operación pendiente.
func (s *Store) Reject(id string, ap ops.Approver, code string) (Record, error) {
	return s.close(id, nil, Rejected, code, &ap)
}

func (s *Store) close(id string, requester *uint32, st State, code string, ap *ops.Approver) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil || (requester != nil && r.Requester.UID != *requester) {
		return Record{}, ErrNotFound
	}
	s.expireLocked(r)
	if r.State != Pending {
		return clone(r), fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	if ap != nil {
		r.Approver = ap
	}
	if err := s.terminalLocked(r, st, code, nil); err != nil {
		return Record{}, err
	}
	return clone(r), nil
}

// Sweep expira lo vencido y purga lo terminal antiguo. Nunca descarta una operación indeterminada sin conciliar.
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now().UTC())
}

func (s *Store) sweepLocked(now time.Time) {
	for id, r := range s.recs {
		s.expireLocked(r)
		if r.State == Indeterminate && r.Reconciled == nil {
			continue
		}
		if r.State.Terminal() && s.lim.Retention > 0 && r.FinishedAt != nil && now.Sub(*r.FinishedAt) > s.lim.Retention {
			if err := os.Remove(s.path(id)); err == nil || errors.Is(err, fs.ErrNotExist) {
				delete(s.recs, id)
			}
		}
	}
}
