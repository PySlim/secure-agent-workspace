package server

import (
	"log"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"example.com/secure-executor/internal/accounts"
	"example.com/secure-executor/internal/audit"
	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/secrets"
)

type mailLiteral struct{ *strings.Reader }

func (l mailLiteral) Size() int64 { return l.Reader.Size() }

// Ruta completa: agente → política → conector → servidor IMAP en memoria, y lo que queda en la auditoría.
func TestCorreoDeExtremoAExtremo(t *testing.T) {
	const pass = "clave-ficticia-0001"
	u := imapmemserver.NewUser("soporte@example.com", pass)
	_ = u.Create("INBOX", nil)
	raw := "From: Ana <ana@example.org>\r\nSubject: ASUNTO-PRIVADO\r\nDate: Mon, 02 Nov 2026 10:00:00 +0000\r\n\r\nCUERPO-PRIVADO\r\n"
	if _, err := u.Append("INBOX", mailLiteral{strings.NewReader(raw)}, &imap.AppendOptions{}); err != nil {
		t.Fatal(err)
	}
	mem := imapmemserver.New()
	mem.AddUser(u)
	isrv := imapserver.New(&imapserver.Options{InsecureAuth: true, NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
		return mem.NewSession(), nil, nil
	}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go isrv.Serve(ln)
	t.Cleanup(func() { isrv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mail-pw"), []byte(pass+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	conn := func(id, alias, user, secret string) string {
		return `{"id":"` + id + `","alias":"` + alias + `","engine":"mail","project":"prueba","environment":"dev","enabled":true,"host":"127.0.0.1","port":` + port + `,
 "tls":{"mode":"disable"},"credentials":{"read":{"user":"` + user + `","secret":"` + secret + `"}},"mail":{"folders":["INBOX"]}}`
	}
	conns, err := connections.Parse([]byte(`{"version":1,"connections":[` + conn("conn-mail1", "soporte", "soporte@example.com", "mail-pw") + `,` + conn("conn-mail2", "ajeno", "otro@example.com", "mail-otro") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := config.Parse([]byte(`{"version":1,"accounts":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	pol := mustPolicy(t, `{"version":2,"identities":[{"name":"claude-agent","uid":2001,"role":"agent"}],"grants":[],
 "connection_grants":[{"identity":"claude-agent","connection":"soporte","operations":["mail.folder.list","mail.search","mail.get"]}]}`)
	if err := pol.CheckConnections(conns, cat); err != nil {
		t.Fatal(err)
	}
	red := secrets.Default()
	aud := &syncBuf{}
	srv := New(Options{Catalog: cat, Resolver: accounts.New(cat, dir), Brevo: brevotest.New(t).Client(), Logger: log.New(&syncBuf{}, "", 0), Policy: pol,
		Audit: audit.Multi{audit.NewLines(aud, "")}, Connections: conns, ConnStore: connections.NewStore(dir, red), Redactor: red})
	a := httptest.NewServer(injectCred(srv.AgentHandler(), auth.Cred{PID: 4001, UID: 2001, GID: 2001}))
	t.Cleanup(a.Close)
	do := func(path string, body any) (int, string) {
		t.Helper()
		return doReq(t, a.URL, "POST", "/v1/connections/"+path, body)
	}

	if code, out := do("soporte/mail/folders", map[string]any{}); code != 200 || !strings.Contains(out, `"messages":1`) {
		t.Fatalf("carpetas: %d %s", code, out)
	}
	code, out := do("soporte/mail/search", map[string]any{"folder": "INBOX", "from": "ana@example.org"})
	if code != 200 || !strings.Contains(out, "ASUNTO-PRIVADO") || !strings.Contains(out, "NO CONFIABLE") {
		t.Fatalf("búsqueda: %d %s", code, out)
	}
	_, id, _ := strings.Cut(out, `"id":"`)
	id, _, _ = strings.Cut(id, `"`)
	if code, out := do("soporte/mail/get", map[string]any{"folder": "INBOX", "id": id}); code != 200 || !strings.Contains(out, "CUERPO-PRIVADO") {
		t.Fatalf("lectura: %d %s", code, out)
	}
	for _, x := range []struct {
		path, want string
		body       any
		code       int
	}{
		{"soporte/mail/search", "folder_not_allowed", map[string]any{"folder": "Privado"}, 403},
		{"soporte/mail/search", "invalid_request", map[string]any{"folder": "INBOX", "raw": "x"}, 400},
		{"ajeno/mail/folders", "not_authorized", map[string]any{}, 403},
		{"noexiste/mail/folders", "not_authorized", map[string]any{}, 403},
		{"soporte/query", "not_authorized", map[string]any{"sql": "select 1"}, 403},
		{"soporte/changes", "", map[string]any{}, 0},
	} {
		code, out := do(x.path, x.body)
		if code < 400 || x.code != 0 && code != x.code || !strings.Contains(out, x.want) {
			t.Errorf("%s: %d %s", x.path, code, out)
		}
	}
	if code, out := doReq(t, a.URL, "GET", "/v1/connections", nil); code != 200 || !strings.Contains(out, `"mail":{"folders":["INBOX"]}`) || strings.Contains(out, "soporte@example.com") {
		t.Errorf("lista: %d %s", code, out)
	}
	log := aud.String()
	for _, bad := range []string{"PRIVADO", "ana@example.org", pass} {
		if strings.Contains(log, bad) {
			t.Errorf("la auditoría contiene %q", bad)
		}
	}
	for _, want := range []string{`"operation":"mail.get"`, `"resource":"INBOX"`, `"rows":1`, `"payload_sha256"`, `"error_code":"folder_not_allowed"`} {
		if !strings.Contains(log, want) {
			t.Errorf("la auditoría no contiene %s:\n%s", want, log)
		}
	}
}
