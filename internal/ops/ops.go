// Package ops almacena operaciones de escritura pendientes: inmutables, ligadas a
// cuenta (ID estable), operación, contenido (SHA-256) e identidad solicitante, con
// expiración, uso único y persistencia protegida (0700/0600).
package ops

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
)

type State string

const (
	Pending   State = "pending"
	Executing State = "executing"
	Executed  State = "executed"
	Failed    State = "failed"
	Rejected  State = "rejected"
	Canceled  State = "canceled"
	Expired   State = "expired"
	Stale     State = "stale" // la plantilla remota cambió desde la preparación
	// Indeterminate: la escritura remota PUDO haberse aplicado (caída del servicio, error de
	// transporte, tiempo agotado, 5xx, respuesta ilegible). No se reintenta nunca y bloquea
	// una operación equivalente hasta que un aprobador la concilie (Reconcile).
	Indeterminate State = "indeterminate"
	Tampered      State = "tampered" // el archivo almacenado no coincide con su hash
)

func (s State) Terminal() bool { return s != Pending && s != Executing }

type Kind string

const (
	Create Kind = "create"
	Update Kind = "update"
)

// Payload es el contenido canónico que se firma con SHA-256. El ORDEN de los campos
// es parte del formato (encoding/json serializa structs en orden de declaración).
type Payload struct {
	V           int    `json:"v"`
	Kind        Kind   `json:"kind"`
	AccountID   string `json:"account_id"`
	Alias       string `json:"alias"`
	TemplateID  int    `json:"template_id"`
	Name        string `json:"name"`
	Subject     string `json:"subject"`
	SenderEmail string `json:"sender_email"`
	SenderName  string `json:"sender_name"`
	HTML        string `json:"html"`
	BaseSHA256  string `json:"base_sha256"` // update: hash del HTML remoto en que se basó la edición
}

func (p Payload) Canonical() []byte { b, _ := json.Marshal(p); return b }

// PayloadFromBody reconstruye un Payload desde sus bytes canónicos (Canonical). Es el inverso
// exacto de Canonical: Marshal(PayloadFromBody(b)) == b para todo b producido por Canonical.
func PayloadFromBody(b []byte) (Payload, error) {
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Payload{}, err
	}
	return p, nil
}

func (p Payload) Hash() string { return HashBytes(p.Canonical()) }

func HashBytes(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }

func HashString(s string) string { return HashBytes([]byte(s)) }

type Requester struct {
	Name string `json:"name"`
	UID  uint32 `json:"uid"`
	PID  int32  `json:"pid"`
}

type Approver struct {
	Name     string  `json:"name"`
	UID      uint32  `json:"uid"`
	PID      int32   `json:"pid"`
	LoginUID *uint32 `json:"loginuid,omitempty"`
}

type Record struct {
	ID            string          `json:"id"`
	State         State           `json:"state"`
	Requester     Requester       `json:"requester"`
	AccountID     string          `json:"account_id"`
	Alias         string          `json:"alias"`
	Kind          Kind            `json:"kind"`
	TemplateID    int             `json:"template_id"`
	Payload       *Payload        `json:"payload,omitempty"` // se purga al llegar a un estado terminal
	PayloadSHA256 string          `json:"payload_sha256"`
	HTMLSHA256    string          `json:"html_sha256"`
	HTMLBytes     int             `json:"html_bytes"`
	BaseSHA256    string          `json:"base_sha256,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	ExpiresAt     time.Time       `json:"expires_at"`
	Approver      *Approver       `json:"approver,omitempty"`
	ApprovedAt    *time.Time      `json:"approved_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	ErrorCode     string          `json:"error_code,omitempty"`
	ResultID      int             `json:"result_template_id,omitempty"`
	Target        *Target         `json:"target,omitempty"`
	RemoteHTTP    int             `json:"remote_http,omitempty"` // estado HTTP observado de Brevo (evidencia), 0 si no hubo
	Reconciled    *Reconciliation `json:"reconciliation,omitempty"`
}

// Target identifica el destino de la operación SIN contenido (nunca HTML ni claves). Se
// conserva al purgar el payload para poder conciliar a mano qué se intentó escribir.
type Target struct {
	Name        string `json:"name,omitempty"`
	Subject     string `json:"subject,omitempty"`
	SenderEmail string `json:"sender_email,omitempty"`
}

// Resolution es el resultado de la conciliación manual de una operación indeterminada.
const (
	ResApplied    = "applied"     // se comprobó en Brevo que el cambio SÍ se aplicó
	ResNotApplied = "not_applied" // se comprobó en Brevo que el cambio NO se aplicó
)

// Verification: cómo se respaldó la conciliación.
const (
	VerifRemote   = "remote-verified"   // el servicio comprobó el estado en Brevo y coincide con lo declarado
	VerifAttested = "operator-attested" // no se pudo comprobar (o es no concluyente): declaración explícita del operador
)

// Reconciliation nunca borra la incertidumbre en silencio: exige evidencia del operador y,
// cuando es posible, comprobación remota por el servicio; todo queda en el registro.
type Reconciliation struct {
	Resolution     string    `json:"resolution"`
	By             Approver  `json:"by"`
	At             time.Time `json:"at"`
	ResultID       int       `json:"result_template_id,omitempty"`
	Verification   string    `json:"verification"`
	Evidence       string    `json:"evidence"`        // nota del operador (sin secretos), 10–500 caracteres
	EvidenceSHA256 string    `json:"evidence_sha256"` // hash de la nota (va a la auditoría)
	RemoteIDs      []int     `json:"remote_ids,omitempty"`
}

// ReconcileInfo agrupa lo que se registra al conciliar.
type ReconcileInfo struct {
	Resolution   string
	ResultID     int
	Verification string
	Evidence     string
	RemoteIDs    []int
}

type Limits struct {
	TTL              time.Duration
	MaxPendingPerUID int
	MaxPendingTotal  int
	PreparePerMinute int
	Retention        time.Duration
	MaxPendingBytes  int
}

var (
	ErrNotFound          = errors.New("operación no encontrada")
	ErrNotPending        = errors.New("la operación ya no está pendiente")
	ErrExpired           = errors.New("la operación expiró")
	ErrHashMismatch      = errors.New("el hash aprobado no coincide con el contenido")
	ErrTampered          = errors.New("el contenido almacenado fue alterado")
	ErrSelfApproval      = errors.New("el solicitante no puede aprobar su propia operación")
	ErrForbidden         = errors.New("operación de otra identidad")
	ErrLimit             = errors.New("límite operativo alcanzado")
	ErrBadID             = errors.New("identificador de operación no válido")
	ErrNotIndeterminate  = errors.New("la operación no está en estado indeterminate")
	ErrAlreadyReconciled = errors.New("la operación ya fue conciliada")
	ErrBadResolution     = errors.New("resolución no válida")
	ErrBadEvidence       = errors.New("evidencia no válida: de 10 a 500 caracteres imprimibles y sin credenciales")
)

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidID evita que un ID del cliente toque rutas del sistema de archivos.
func ValidID(id string) bool { return idRe.MatchString(id) }

type Store struct {
	dir  string
	now  func() time.Time
	lim  Limits
	mu   sync.Mutex
	recs map[string]*Record
	// Warnings: archivos que se ignoraron al abrir (permisos, JSON inválido, nombre).
	Warnings []string
}

// Open crea (0700) o abre el directorio. Si existe con permisos para grupo/otros → error.
func Open(dir string, lim Limits, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("directorio de operaciones debe ser absoluto")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("el directorio de operaciones no es un directorio")
	}
	if fi.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("directorio de operaciones con permisos %o: se exige 0700", fi.Mode().Perm())
	}
	s := &Store{dir: dir, now: now, lim: lim, recs: map[string]*Record{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		name := e.Name()
		if filepath.Ext(name) == ".tmp" { // escritura interrumpida
			_ = os.Remove(filepath.Join(s.dir, name))
			continue
		}
		id := name[:len(name)-len(filepath.Ext(name))]
		if filepath.Ext(name) != ".json" || !ValidID(id) {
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
		if err != nil || json.Unmarshal(b, &r) != nil || r.ID != id {
			s.Warnings = append(s.Warnings, "ignorado (contenido): "+name)
			continue
		}
		if !s.consistent(&r) {
			r.State, r.Payload = Tampered, nil
		}
		switch r.State {
		case Executing: // no se reintenta jamás: podría haberse escrito en Brevo
			r.State, r.Payload, r.ErrorCode = Indeterminate, nil, "interrupted_during_execution"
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

func (s *Store) consistent(r *Record) bool {
	if r.Payload == nil {
		return r.State.Terminal() // sin contenido solo es válido en estados terminales
	}
	return r.Payload.Hash() == r.PayloadSHA256 && HashString(r.Payload.HTML) == r.HTMLSHA256 &&
		len(r.Payload.HTML) == r.HTMLBytes && r.Payload.AccountID == r.AccountID && r.Payload.Kind == r.Kind
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".json") }

// persist escribe de forma atómica (tmp + fsync + rename + fsync del directorio).
func (s *Store) persist(r *Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := s.path(r.ID) + ".tmp"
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

// expireLocked marca como expirada una operación pendiente vencida.
func (s *Store) expireLocked(r *Record) {
	if r.State == Pending && !s.now().Before(r.ExpiresAt) {
		r.State, r.Payload = Expired, nil
		t := s.now().UTC()
		r.FinishedAt = &t
		_ = s.persist(r)
	}
}

// New registra una operación pendiente. payload es copiado y queda inmutable.
func (s *Store) New(req Requester, p Payload, ttl time.Duration) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.sweepLocked(now)
	pending, total, bytes, recent := 0, 0, 0, 0
	for _, r := range s.recs {
		if r.State == Pending {
			total++
			bytes += r.HTMLBytes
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
	case s.lim.MaxPendingBytes > 0 && bytes+len(p.HTML) > s.lim.MaxPendingBytes:
		return Record{}, fmt.Errorf("%w: almacenamiento pendiente agotado", ErrLimit)
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	if ttl <= 0 {
		ttl = s.lim.TTL
	}
	pc := p
	r := &Record{ID: id, State: Pending, Requester: req, AccountID: p.AccountID, Alias: p.Alias, Kind: p.Kind,
		TemplateID: p.TemplateID, Payload: &pc, PayloadSHA256: p.Hash(), HTMLSHA256: HashString(p.HTML), HTMLBytes: len(p.HTML),
		BaseSHA256: p.BaseSHA256, CreatedAt: now, ExpiresAt: now.Add(ttl),
		Target: &Target{Name: p.Name, Subject: p.Subject, SenderEmail: p.SenderEmail}}
	if err = s.persist(r); err != nil {
		return Record{}, err
	}
	s.recs[id] = r
	return clone(r), nil
}

func clone(r *Record) Record {
	c := *r
	if r.Payload != nil {
		p := *r.Payload
		c.Payload = &p
	}
	return c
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

// List devuelve las operaciones (más recientes primero). uid != nil filtra por solicitante.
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

// Begin consume la autorización (uso único): pending → executing, persistido ANTES de
// tocar Brevo. Verifica expiración, hash aprobado, integridad y que aprobador ≠ solicitante.
func (s *Store) Begin(id string, ap Approver, approvedSHA string) (Record, error) {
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
	case ap.UID == r.Requester.UID:
		return Record{}, ErrSelfApproval
	case !s.consistent(r):
		r.State, r.Payload = Tampered, nil
		_ = s.persist(r)
		return Record{}, ErrTampered
	case approvedSHA != r.PayloadSHA256:
		return Record{}, ErrHashMismatch
	}
	now := s.now().UTC()
	prev := *r
	r.State, r.Approver, r.ApprovedAt = Executing, &ap, &now
	if err := s.persist(r); err != nil {
		*r = prev
		return Record{}, err
	}
	return clone(r), nil
}

// Finish cierra una operación que estaba executing (o la marca de otro modo terminal)
// y purga el contenido almacenado.
func (s *Store) Finish(id string, st State, errCode string, resultID int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return ErrNotFound
	}
	if r.State != Executing {
		return fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	return s.terminalLocked(r, st, errCode, resultID)
}

func (s *Store) terminalLocked(r *Record, st State, errCode string, resultID int) error {
	t := s.now().UTC()
	r.State, r.Payload, r.FinishedAt, r.ErrorCode, r.ResultID = st, nil, &t, errCode, resultID
	return s.persist(r)
}

// FinishUncertain cierra una operación que estaba executing cuando no se puede afirmar si
// Brevo la aplicó. Conserva el destino y la evidencia (código, estado HTTP) para conciliar.
func (s *Store) FinishUncertain(id, errCode string, remoteHTTP int, resultID int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil {
		return ErrNotFound
	}
	if r.State != Executing {
		return fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	r.RemoteHTTP = remoteHTTP
	return s.terminalLocked(r, Indeterminate, errCode, resultID)
}

// Blocking devuelve una operación indeterminada SIN conciliar equivalente a la dada: mismo
// ID de cuenta y, en create, el mismo nombre; en update, la misma plantilla. Mientras exista,
// no se admite preparar otra equivalente (evita duplicados por reintento ciego).
func (s *Store) Blocking(accountID string, kind Kind, name string, templateID int) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.State != Indeterminate || r.Reconciled != nil || r.AccountID != accountID || r.Kind != kind {
			continue
		}
		switch {
		case kind == Update && r.TemplateID == templateID && templateID != 0:
			return clone(r), true
		case kind == Create && r.Target != nil && strings.EqualFold(strings.TrimSpace(r.Target.Name), strings.TrimSpace(name)):
			return clone(r), true
		}
	}
	return Record{}, false
}

// Reconcile registra la revisión manual de una operación indeterminada (tras comprobarla en
// Brevo). Libera el bloqueo de operaciones equivalentes. No ejecuta nada.
func (s *Store) Reconcile(id string, ap Approver, in ReconcileInfo) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	if in.Resolution != ResApplied && in.Resolution != ResNotApplied {
		return Record{}, ErrBadResolution
	}
	if in.Verification != VerifRemote && in.Verification != VerifAttested {
		return Record{}, ErrBadResolution
	}
	if err := ValidEvidence(in.Evidence); err != nil {
		return Record{}, err
	}
	resultID := in.ResultID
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
	prev := r.Reconciled
	prevRes := r.ResultID
	r.Reconciled = &Reconciliation{Resolution: in.Resolution, By: ap, At: s.now().UTC(), ResultID: resultID,
		Verification: in.Verification, Evidence: strings.TrimSpace(in.Evidence), EvidenceSHA256: HashString(strings.TrimSpace(in.Evidence)), RemoteIDs: in.RemoteIDs}
	if resultID > 0 {
		r.ResultID = resultID
	}
	if err := s.persist(r); err != nil {
		r.Reconciled, r.ResultID = prev, prevRes
		return Record{}, err
	}
	return clone(r), nil
}

// ValidEvidence: nota obligatoria del operador al conciliar (10–500 caracteres imprimibles,
// sin forma de credencial). Sin evidencia no se concilia.
func ValidEvidence(e string) error {
	e = strings.TrimSpace(e)
	n := 0
	for _, r := range e {
		n++
		if r < 0x20 || r == 0x7f {
			return ErrBadEvidence
		}
	}
	if n < 10 || n > 500 || strings.Contains(e, "xkeysib-") {
		return ErrBadEvidence
	}
	return nil
}

// Cancel lo usa el solicitante sobre su operación pendiente.
func (s *Store) Cancel(id string, uid uint32) (Record, error) {
	return s.close(id, &uid, Canceled, "canceled_by_requester", nil)
}

// Reject lo usa un aprobador.
func (s *Store) Reject(id string, ap Approver, code string) (Record, error) {
	return s.close(id, nil, Rejected, code, &ap)
}

func (s *Store) close(id string, requester *uint32, st State, code string, ap *Approver) (Record, error) {
	if !ValidID(id) {
		return Record{}, ErrBadID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[id]
	if r == nil || (requester != nil && r.Requester.UID != *requester) {
		return Record{}, ErrNotFound // no revela operaciones ajenas
	}
	s.expireLocked(r)
	if r.State != Pending {
		return clone(r), fmt.Errorf("%w (estado %s)", ErrNotPending, r.State)
	}
	if ap != nil {
		r.Approver = ap
	}
	if err := s.terminalLocked(r, st, code, 0); err != nil {
		return Record{}, err
	}
	return clone(r), nil
}

// Sweep expira operaciones vencidas y elimina las terminales más viejas que la retención.
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now().UTC())
}

func (s *Store) sweepLocked(now time.Time) {
	for id, r := range s.recs {
		s.expireLocked(r)
		if r.State == Indeterminate && r.Reconciled == nil {
			continue // nunca se descarta una operación indeterminada sin conciliar
		}
		if r.State.Terminal() && s.lim.Retention > 0 && r.FinishedAt != nil && now.Sub(*r.FinishedAt) > s.lim.Retention {
			if err := os.Remove(s.path(id)); err == nil || errors.Is(err, fs.ErrNotExist) {
				delete(s.recs, id)
			}
		}
	}
}
