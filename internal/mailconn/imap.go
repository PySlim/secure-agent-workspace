package mailconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"mime"
	"net"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-message/charset"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/mailapi"
)

const (
	connectTimeout = 15 * time.Second
	// maxReceived: bytes que una operación acepta del servidor, en total. La biblioteca IMAP no limita el tamaño de
	// las respuestas: sin este tope, un servidor (o un mensaje hostil) podría agotar la memoria del ejecutor.
	maxReceived = 8 << 20
	maxPartRaw  = 1 << 20 // bytes sin descodificar que se piden de cada parte de texto
	maxParts    = 10      // partes de texto que se leen de un mensaje
	maxListed   = 50      // direcciones y adjuntos que se devuelven
)

var (
	errTooLarge       = errors.New("el servidor envió demasiados datos")
	errFolderMissing  = errors.New("la carpeta no existe")
	errMessageMissing = errors.New("el mensaje no existe")
)

// limitedConn impone el plazo de la operación (la biblioteca fija los suyos, más largos) y el tope de bytes recibidos.
type limitedConn struct {
	net.Conn
	deadline time.Time
	left     atomic.Int64
	depth    depthMeter // solo lo usa la gorrutina que lee
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left.Load() <= 0 {
		return 0, errTooLarge
	}
	n, err := c.Conn.Read(p)
	c.left.Add(-int64(n))
	if !c.depth.ok(p[:n]) {
		c.left.Store(0)
		return 0, errTooLarge
	}
	return n, err
}

func (c *limitedConn) clamp(t time.Time) time.Time {
	if t.IsZero() || t.After(c.deadline) {
		return c.deadline
	}
	return t
}
func (c *limitedConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *limitedConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *limitedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

// session es una conexión IMAP autenticada, para una sola operación.
type session struct {
	ctx  context.Context
	conn *limitedConn
	cl   *imapclient.Client
	stop func() bool
}

func (c *Connector) open(ctx context.Context, conn connections.Connection, key connector.Secret) (*session, *connector.Failure) {
	pw, f := c.password(conn.Host, key)
	if f != nil {
		return nil, f
	}
	tlsCfg, f := c.tlsConfig(conn)
	if f != nil {
		return nil, f
	}
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port)))
	if err != nil {
		return nil, classifyConnect(ctx, err)
	}
	if tlsCfg != nil {
		tc := tls.Client(raw, tlsCfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			raw.Close()
			return nil, classifyConnect(ctx, err)
		}
		raw = tc
	}
	deadline, _ := ctx.Deadline()
	lc := &limitedConn{Conn: raw, deadline: deadline}
	lc.left.Store(maxReceived)
	_ = lc.SetDeadline(deadline)
	s := &session{ctx: ctx, conn: lc, stop: context.AfterFunc(ctx, func() { raw.Close() })}
	s.cl = imapclient.New(lc, &imapclient.Options{WordDecoder: &mime.WordDecoder{CharsetReader: charset.Reader}})
	if err := s.cl.WaitGreeting(); err != nil {
		defer s.close()
		return nil, s.classify(err)
	}
	if err := s.cl.Login(conn.Read.User, pw).Wait(); err != nil {
		defer s.close()
		var ie *imap.Error
		if errors.As(err, &ie) {
			// el texto del servidor no se reenvía: no lo controla el ejecutor
			return nil, fail(502, ErrAuthFailed, "el servidor de correo rechazó el usuario o la contraseña (Gmail y Zoho con verificación en dos pasos exigen una contraseña de aplicación; IMAP debe estar activado)")
		}
		return nil, s.classify(err)
	}
	return s, nil
}

func (s *session) close() {
	if s.ctx.Err() == nil {
		t := time.AfterFunc(2*time.Second, func() { s.conn.Close() })
		_ = s.cl.Logout().Wait()
		t.Stop()
	}
	s.stop()
	_ = s.cl.Close()
}

func classifyConnect(ctx context.Context, err error) *connector.Failure {
	var (
		ua x509.UnknownAuthorityError
		hn x509.HostnameError
		ci x509.CertificateInvalidError
		cv *tls.CertificateVerificationError
		ne net.Error
	)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return fail(499, ErrCanceled, "operación cancelada")
	case errors.As(err, &cv), errors.As(err, &ua), errors.As(err, &hn), errors.As(err, &ci):
		return fail(502, ErrTLSFailed, "no se pudo verificar el certificado del servidor de correo")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return fail(504, ErrConnectTimeout, "no se pudo abrir la conexión con el servidor de correo a tiempo")
	}
	return fail(502, ErrConnectFailed, "no se pudo conectar con el servidor de correo")
}

func (s *session) classify(err error) *connector.Failure {
	var ne net.Error
	switch {
	case errors.Is(err, errFolderMissing):
		return fail(404, ErrFolderMissing, "la carpeta está en la conexión pero no existe en el buzón; un operador debe corregir su nombre")
	case errors.Is(err, errMessageMissing):
		return fail(404, ErrMessageMissing, "el mensaje ya no está en la carpeta o su id caducó; repita la búsqueda")
	case s.conn.left.Load() <= 0:
		return fail(502, ErrTooLarge, "la respuesta del servidor supera el límite; acote la búsqueda")
	case errors.Is(s.ctx.Err(), context.Canceled):
		return fail(499, ErrCanceled, "operación cancelada")
	case s.ctx.Err() != nil, errors.As(err, &ne) && ne.Timeout():
		return fail(504, ErrTimeout, "el servidor de correo no respondió a tiempo; acote la búsqueda")
	}
	return fail(502, ErrServer, "el servidor de correo rechazó la operación o cortó la conexión")
}

// missing informa si el servidor respondió NO (p. ej. una carpeta que no existe), frente a un fallo de la conexión.
func missing(err error) bool {
	var ie *imap.Error
	return errors.As(err, &ie) && ie.Type == imap.StatusResponseTypeNo
}

func (s *session) folders(names []string) (*mailapi.FoldersBody, error) {
	b := &mailapi.FoldersBody{Folders: []mailapi.Folder{}}
	for _, n := range names {
		d, err := s.cl.Status(n, &imap.StatusOptions{NumMessages: true, NumUnseen: true}).Wait()
		if missing(err) {
			b.Folders = append(b.Folders, mailapi.Folder{Name: n})
			continue
		}
		if err != nil {
			return nil, err
		}
		f := mailapi.Folder{Name: n, Exists: true}
		if d.NumMessages != nil {
			f.Messages = *d.NumMessages
		}
		if d.NumUnseen != nil {
			f.Unread = *d.NumUnseen
		}
		b.Folders = append(b.Folders, f)
	}
	return b, nil
}

// examine abre la carpeta en SOLO LECTURA (EXAMINE).
func (s *session) examine(folder string) (*imap.SelectData, error) {
	d, err := s.cl.Select(folder, &imap.SelectOptions{ReadOnly: true}).Wait()
	if missing(err) {
		return nil, errFolderMissing
	}
	return d, err
}

func (s *session) search(r Request) (*mailapi.SearchBody, error) {
	box, err := s.examine(r.Folder)
	if err != nil {
		return nil, err
	}
	crit := &imap.SearchCriteria{Since: r.since, Before: r.before}
	for _, h := range [][2]string{{"From", r.From}, {"To", r.To}, {"Subject", r.Subject}} {
		if h[1] != "" {
			crit.Header = append(crit.Header, imap.SearchCriteriaHeaderField{Key: h[0], Value: h[1]})
		}
	}
	if r.Text != "" {
		crit.Text = []string{r.Text}
	}
	if r.Unread {
		crit.NotFlag = []imap.Flag{imap.FlagSeen}
	}
	var opts *imap.SearchOptions
	if s.cl.Caps().Has(imap.CapESearch) {
		opts = &imap.SearchOptions{ReturnAll: true} // respuesta compacta (rangos)
	}
	d, err := s.cl.UIDSearch(crit, opts).Wait()
	if err != nil {
		return nil, err
	}
	b := &mailapi.SearchBody{Notice: mailapi.Notice, Folder: r.Folder, Messages: []mailapi.Summary{}}
	set, _ := d.All.(imap.UIDSet)
	uids, total := newest(set, r.MaxResults)
	b.Total, b.Truncated = total, total > uint64(len(uids))
	if len(uids) == 0 {
		return b, nil
	}
	msgs, err := s.cl.Fetch(imap.UIDSetNum(uids...), &imap.FetchOptions{UID: true, Envelope: true, Flags: true, RFC822Size: true, InternalDate: true}).Collect()
	if err != nil {
		return nil, err
	}
	byUID := map[imap.UID]*imapclient.FetchMessageBuffer{}
	for _, m := range msgs {
		byUID[m.UID] = m
	}
	for _, u := range uids { // orden propio (más recientes primero) y solo lo pedido
		if m := byUID[u]; m != nil && m.Envelope != nil {
			b.Messages = append(b.Messages, summary(box.UIDValidity, m))
		}
	}
	return b, nil
}

// newest devuelve los n UID más altos del conjunto y cuántos hay, sin expandir los rangos (los fija el servidor).
func newest(set imap.UIDSet, n int) (out []imap.UID, total uint64) {
	rs := make([]imap.UIDRange, 0, len(set))
	for _, r := range set {
		if r.Start == 0 || r.Stop == 0 {
			continue
		}
		if r.Start > r.Stop {
			r.Start, r.Stop = r.Stop, r.Start
		}
		rs = append(rs, r)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Stop > rs[j].Stop })
	next := uint64(1) << 32 // los UID ya contados son ≥ next (los rangos pueden solaparse)
	for _, r := range rs {
		hi := min(uint64(r.Stop), next-1)
		if hi < uint64(r.Start) {
			continue
		}
		total += hi - uint64(r.Start) + 1
		for u := hi; u >= uint64(r.Start) && len(out) < n; u-- {
			out = append(out, imap.UID(u))
		}
		next = uint64(r.Start)
	}
	return out, total
}

func summary(validity uint32, m *imapclient.FetchMessageBuffer) mailapi.Summary {
	e := m.Envelope
	date := e.Date
	if date.IsZero() {
		date = m.InternalDate
	}
	s := mailapi.Summary{ID: strconv.FormatUint(uint64(validity), 10) + "-" + strconv.FormatUint(uint64(m.UID), 10),
		Date: date.UTC().Format(time.RFC3339), From: addresses(e.From), To: addresses(e.To), Subject: line(e.Subject), Unread: true, Size: m.RFC822Size}
	for _, f := range m.Flags {
		if f == imap.FlagSeen {
			s.Unread = false
		}
	}
	return s
}

func addresses(l []imap.Address) []string {
	out := []string{}
	for _, a := range l {
		addr := a.Addr()
		if addr == "" {
			continue // marcas de grupo
		}
		if len(out) == maxListed {
			out = append(out, "…")
			break
		}
		addr = line(addr)
		if n := line(a.Name); n != "" {
			addr = n + " <" + addr + ">"
		}
		out = append(out, addr)
	}
	return out
}

type textPart struct {
	path []int
	bs   *imap.BodyStructureSinglePart
}

func (s *session) get(r Request, maxText int) (*mailapi.MessageBody, error) {
	box, err := s.examine(r.Folder)
	if err != nil {
		return nil, err
	}
	if box.UIDValidity != r.uidValidity {
		return nil, errMessageMissing
	}
	uid := imap.UID(r.uid)
	m, err := s.fetchOne(uid, &imap.FetchOptions{UID: true, Envelope: true, Flags: true, RFC822Size: true, InternalDate: true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true}})
	if err != nil {
		return nil, err
	}
	if m.Envelope == nil || m.BodyStructure == nil {
		return nil, errors.New("respuesta incompleta")
	}
	e := m.Envelope
	b := &mailapi.MessageBody{Notice: mailapi.Notice, Folder: r.Folder, Summary: summary(box.UIDValidity, m), Cc: addresses(e.Cc), ReplyTo: addresses(e.ReplyTo),
		MessageID: line(e.MessageID), InReplyTo: []string{}, TextSource: "none", Attachments: []mailapi.Attachment{}}
	for _, x := range e.InReplyTo {
		if len(b.InReplyTo) < maxListed {
			b.InReplyTo = append(b.InReplyTo, line(x))
		}
	}
	var plain, html []textPart
	m.BodyStructure.Walk(func(path []int, part imap.BodyStructure) bool {
		p, ok := part.(*imap.BodyStructureSinglePart)
		if !ok {
			return true
		}
		tp := textPart{append([]int(nil), path...), p}
		d := p.Disposition()
		attached := d != nil && equalFold(d.Value, "attachment")
		switch {
		case !attached && p.MediaType() == "text/plain":
			plain = append(plain, tp)
		case !attached && p.MediaType() == "text/html":
			html = append(html, tp)
		case len(b.Attachments) < maxListed:
			b.Attachments = append(b.Attachments, mailapi.Attachment{Name: line(fileName(p)), Type: line(p.MediaType()), Size: p.Size})
		default:
			b.Truncated = true
		}
		return true
	})
	for _, src := range []struct {
		name  string
		parts []textPart
	}{{"plain", plain}, {"html", html}} {
		text, cut, err := s.text(uid, src.parts, src.name == "html", maxText)
		if err != nil {
			return nil, err
		}
		b.Truncated = b.Truncated || cut
		if text != "" {
			b.Text, b.TextSource = text, src.name
			break
		}
	}
	return b, nil
}

func (s *session) fetchOne(uid imap.UID, o *imap.FetchOptions) (*imapclient.FetchMessageBuffer, error) {
	msgs, err := s.cl.Fetch(imap.UIDSetNum(uid), o).Collect()
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if m.UID == uid {
			return m, nil
		}
	}
	return nil, errMessageMissing
}

// text lee, descodifica y limpia las partes de texto de un mensaje, hasta maxText bytes.
func (s *session) text(uid imap.UID, parts []textPart, isHTML bool, maxText int) (out string, cut bool, err error) {
	for i, p := range parts {
		if i == maxParts || len(out) >= maxText {
			return out, true, nil
		}
		sec := &imap.FetchItemBodySection{Part: p.path, Peek: true, Partial: &imap.SectionPartial{Size: maxPartRaw}}
		m, err := s.fetchOne(uid, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{sec}})
		if err != nil {
			return "", false, err
		}
		var raw []byte
		if len(m.BodySection) > 0 {
			raw = m.BodySection[0].Bytes
		}
		cut = cut || p.bs.Size > maxPartRaw
		t := decodePart(p.bs, raw)
		if isHTML {
			var ok bool
			if t, ok = htmlText(t); !ok {
				cut = true // no se pudo interpretar: se avisa en vez de dar el mensaje por vacío
			}
		}
		if t = clean(t); t == "" {
			continue
		}
		if out != "" {
			out += "\n\n"
		}
		out += t
	}
	if len(out) > maxText {
		out, cut = cutUTF8(out, maxText), true
	}
	return out, cut, nil
}
