// Package mailconn es el CONECTOR DE CORREO, de SOLO LECTURA: lista carpetas, busca y lee mensajes por IMAP.
//
// El agente nunca ve la contraseña ni elige servidor, buzón o carpeta fuera de los de la conexión. Lo que devuelve es
// CONTENIDO NO CONFIABLE: cualquiera puede escribir a un buzón, así que cada respuesta con texto de un mensaje lo
// dice (mailapi.Notice) y el texto llega sin caracteres de control ni invisibles, y sin lo que el HTML oculta.
//
// Capas:
//  1. carpetas: solo las declaradas en la conexión (nombre exacto); se abren con EXAMINE, nunca con SELECT;
//  2. todo el contenido se pide con BODY.PEEK: leer no marca un mensaje como leído;
//  3. TLS implícito con verificación completa (sin cifrar solo en bucle local y dev, como en PostgreSQL);
//  4. tope de bytes recibidos y plazo único por operación (limitedConn), además de los límites de la conexión;
//  5. dos operaciones a la vez y ratePerMinute por minuto y conexión.
package mailconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/mailapi"
	"example.com/secure-executor/internal/secrets"
)

const (
	OpFolders = connector.Op(auth.OpMailFolders)
	OpSearch  = connector.Op(auth.OpMailSearch)
	OpGet     = connector.Op(auth.OpMailGet)

	// MaxRequestBytes es el tamaño máximo de una solicitud.
	MaxRequestBytes = 8 << 10

	defaultResults = 20
	maxResults     = 50
	maxTerm        = 200
	maxConcurrent  = 2
	ratePerMinute  = 60
)

// Códigos públicos de error (los de conexión son los mismos que en las bases de datos).
const (
	ErrBadRequest     = "invalid_request"
	ErrFolderDenied   = "folder_not_allowed"
	ErrFolderMissing  = "folder_not_found"
	ErrMessageMissing = "message_not_found"
	ErrAuthFailed     = "authentication_failed"
	ErrTLSFailed      = "tls_verification_failed"
	ErrConnectFailed  = "connect_failed"
	ErrConnectTimeout = "connect_timeout"
	ErrTimeout        = "mail_timeout"
	ErrTooLarge       = "response_too_large"
	ErrServer         = "mail_server_error"
	ErrCanceled       = "canceled"
	ErrBusy           = "connection_busy"
	ErrRate           = "rate_limited"
	ErrCredential     = "credential_unavailable"
)

type Options struct {
	Catalog *connections.Catalog
	Store   *connections.Store // lector de la CA (la contraseña la entrega el núcleo mediante Secret)
	Red     *secrets.Redactor
	// Now fija el reloj usado para validar certificados (pruebas). Por defecto, el reloj real.
	Now func() time.Time
}

type Connector struct {
	cat   *connections.Catalog
	st    *connections.Store
	red   *secrets.Redactor
	now   func() time.Time
	mu    sync.Mutex
	inUse map[string]int
	calls map[string][]time.Time
}

var _ connector.Connector = (*Connector)(nil)

func New(o Options) *Connector {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Connector{cat: o.Catalog, st: o.Store, red: o.Red, now: now, inUse: map[string]int{}, calls: map[string][]time.Time{}}
}

func (c *Connector) Descriptor() connector.Descriptor {
	return connector.Descriptor{Engine: connections.Mail, Label: "Correo", Reads: []connector.Op{OpFolders, OpSearch, OpGet}}
}

func fail(status int, tag, msg string) *connector.Failure {
	return &connector.Failure{Status: status, Tag: tag, Msg: msg}
}

var errReadOnly = errors.New("el conector de correo es de solo lectura")

// Classify, Prepare, Execute y Verify: no hay escrituras en esta versión.
func (c *Connector) Classify([]byte) (connector.Op, *connector.Failure) {
	return "", fail(403, "not_authorized", errReadOnly.Error())
}
func (c *Connector) Prepare(context.Context, connector.Target, connector.Secret, []byte) (connector.Prepared, *connector.Failure) {
	return connector.Prepared{}, fail(403, "not_authorized", errReadOnly.Error())
}
func (c *Connector) Execute(context.Context, connector.Target, connector.Secret, connector.Approved) connector.Outcome {
	return connector.Outcome{Result: connector.Failed, Code: "not_supported"}
}
func (c *Connector) Verify(context.Context, connector.Target, connector.Secret, connector.Evidence) (connector.Proof, error) {
	return connector.Proof{State: connector.ProofInconclusive}, errReadOnly
}

// ---------- solicitudes ----------

// Request es una solicitud ya validada.
type Request struct {
	mailapi.Request
	since, before time.Time
	uidValidity   uint32
	uid           uint32
}

// ParseRequest decodifica y valida una solicitud para la operación op.
func ParseRequest(op connector.Op, raw []byte) (Request, error) {
	var r Request
	if len(raw) > MaxRequestBytes {
		return r, errors.New("solicitud demasiado grande")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r.Request); err != nil {
		return r, errors.New("JSON inválido")
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, errors.New("JSON inválido: datos tras el documento")
	}
	for _, v := range []string{r.Folder, r.From, r.To, r.Subject, r.Text} {
		if len(v) > maxTerm || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return r, fmt.Errorf("texto no válido (UTF-8 sin caracteres de control, ≤ %d bytes)", maxTerm)
		}
	}
	folder, id := r.Folder, r.ID
	switch op {
	case OpFolders:
		if r.Request != (mailapi.Request{}) {
			return r, errors.New("la lista de carpetas no admite parámetros")
		}
		return r, nil
	case OpGet:
		if r.Request != (mailapi.Request{Folder: folder, ID: id}) {
			return r, errors.New("leer un mensaje solo admite folder e id")
		}
		v, u, ok := strings.Cut(id, "-")
		uv, e1 := strconv.ParseUint(v, 10, 32)
		un, e2 := strconv.ParseUint(u, 10, 32)
		if !ok || e1 != nil || e2 != nil || un == 0 {
			return r, errors.New("id no válido: use el que devuelve la búsqueda")
		}
		r.uidValidity, r.uid = uint32(uv), uint32(un)
	case OpSearch:
		if id != "" {
			return r, errors.New("la búsqueda no admite id")
		}
		var err error
		if r.since, err = day(r.Since); err != nil {
			return r, err
		}
		if r.before, err = day(r.Before); err != nil {
			return r, err
		}
		if !r.since.IsZero() && !r.before.IsZero() && !r.since.Before(r.before) {
			return r, errors.New("since debe ser anterior a before")
		}
		if r.MaxResults < 0 || r.MaxResults > maxResults {
			return r, fmt.Errorf("maxResults debe estar entre 1 y %d", maxResults)
		}
		if r.MaxResults == 0 {
			r.MaxResults = defaultResults
		}
	default:
		return r, errors.New("operación no válida")
	}
	if folder == "" {
		return r, errors.New("falta folder")
	}
	return r, nil
}

func day(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return t, errors.New("fecha no válida (AAAA-MM-DD)")
	}
	return t, nil
}

// ---------- lectura ----------

// admit aplica la concurrencia y la frecuencia por conexión.
func (c *Connector) admit(id string) (release func(), f *connector.Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	recent := c.calls[id][:0]
	for _, t := range c.calls[id] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	c.calls[id] = recent
	switch {
	case c.inUse[id] >= maxConcurrent:
		return nil, fail(429, ErrBusy, "la conexión ya tiene otras lecturas en curso; reintente en unos segundos")
	case len(recent) >= ratePerMinute:
		return nil, fail(429, ErrRate, fmt.Sprintf("más de %d lecturas por minuto en esta conexión; espere un minuto", ratePerMinute))
	}
	c.calls[id] = append(recent, now)
	c.inUse[id]++
	return func() {
		c.mu.Lock()
		c.inUse[id]--
		c.mu.Unlock()
	}, nil
}

// Read ejecuta una lectura. Params["request"] es la solicitud JSON del agente.
func (c *Connector) Read(ctx context.Context, t connector.Target, key connector.Secret, req connector.ReadRequest) (connector.ReadResult, *connector.Failure) {
	none := connector.ReadResult{}
	conn, ok := c.cat.ByID(t.ID)
	if !ok || conn.Engine != connections.Mail || conn.Mail == nil || !conn.Enabled {
		return none, fail(403, "not_authorized", "la identidad no tiene permiso para esta conexión y operación")
	}
	r, err := ParseRequest(req.Op, []byte(req.Params["request"]))
	if err != nil {
		return none, fail(400, ErrBadRequest, err.Error())
	}
	if req.Op != OpFolders && !conn.Mail.AllowsFolder(r.Folder) {
		return none, fail(403, ErrFolderDenied, "la carpeta no está entre las de la conexión (vea la lista de carpetas)")
	}
	release, f := c.admit(conn.ID)
	if f != nil {
		return none, f
	}
	defer release()
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(conn.Limits.StatementTimeoutMs)*time.Millisecond)
	defer cancel()
	s, f := c.open(ctx, conn, key)
	if f != nil {
		return none, f
	}
	defer s.close()
	switch req.Op {
	case OpFolders:
		b, err := s.folders(conn.Mail.Folders)
		if err != nil {
			return none, s.classify(err)
		}
		b.DurationMs = time.Since(start).Milliseconds()
		return connector.ReadResult{Body: b}, nil
	case OpSearch:
		r.MaxResults = min(r.MaxResults, conn.Limits.MaxRows)
		b, err := s.search(r)
		if err != nil {
			return none, s.classify(err)
		}
		b.DurationMs = time.Since(start).Milliseconds()
		return connector.ReadResult{Body: b}, nil
	default:
		b, err := s.get(r, conn.Limits.MaxBytes)
		if err != nil {
			return none, s.classify(err)
		}
		b.DurationMs = time.Since(start).Milliseconds()
		return connector.ReadResult{Body: b}, nil
	}
}

// password prepara la contraseña para el servidor. Google muestra las contraseñas de aplicación en grupos de cuatro
// letras: los espacios no son parte de ella.
func (c *Connector) password(host string, key connector.Secret) (string, *connector.Failure) {
	pw, err := key()
	if err != nil || pw == "" || !utf8.ValidString(pw) {
		return "", fail(503, ErrCredential, "la credencial de la conexión no está disponible o no es válida")
	}
	c.red.Add(pw)
	if strings.EqualFold(host, connections.GmailIMAPHost) {
		if p := strings.Join(strings.Fields(pw), ""); len(p) == 16 { // Fields también quita los espacios duros de una web
			pw = p
			c.red.Add(pw)
		}
	}
	return pw, nil
}

func (c *Connector) tlsConfig(conn connections.Connection) (*tls.Config, *connector.Failure) {
	if conn.TLS.Mode == connections.TLSDisable {
		// solo bucle local y dev (el catálogo lo impone); se vuelve a comprobar aquí
		if ip := net.ParseIP(conn.Host); !(strings.EqualFold(conn.Host, "localhost") || ip != nil && ip.IsLoopback()) || conn.Environment != connections.EnvDev {
			return nil, fail(500, "internal_error", "configuración TLS no válida")
		}
		return nil, nil
	}
	ca, err := c.st.LoadCA(conn)
	if err != nil {
		return nil, fail(503, ErrCredential, "la CA de la conexión no está disponible")
	}
	var pool *x509.CertPool
	if ca != nil {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fail(503, ErrCredential, "la CA de la conexión no es un PEM válido")
		}
	} else if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
		return nil, fail(503, ErrCredential, "no se pudieron cargar las raíces del sistema")
	}
	return &tls.Config{ServerName: conn.Host, RootCAs: pool, MinVersion: tls.VersionTLS12, Time: c.now}, nil
}
