package ws

import (
	"bytes"
	"strings"
	"testing"
)

const mailManifest = `version: 1
project: acme
connections:
  acme-mail:
    engine: mail
    provider: gmail
    env: qa
    user: support@example.com
    folders: [inbox, "Invoices, 2026"]
    agent: read
`

func TestManifestMail(t *testing.T) {
	_, conns, err := ParseManifest([]byte(mailManifest))
	if err != nil {
		t.Fatal(err)
	}
	c := conns[0]
	if c.Host != "imap.gmail.com" || c.Port != 993 || c.Folders[0] != "INBOX" || strings.Join(c.GrantOps(), ",") != "folders,search,get" {
		t.Fatalf("%+v", c)
	}
	for _, x := range []struct{ from, to, want string }{
		{"provider: gmail", "provider: microsoft", "needs OAuth"},
		{"provider: gmail", "provider: yahoo", "expected gmail, zoho or custom"},
		{"provider: gmail", "provider: custom", "needs imap"},
		{"provider: gmail", "provider: gmail\n    imap: evil.example.com", "fixed server"},
		{"provider: gmail", "provider: zoho\n    imap: https://x", "not valid"},
		{"provider: gmail", "provider: zoho\n    imap: a b", "expected HOST"},
		{"user: support@example.com", "user: support", "mailbox address"},
		{`folders: [inbox, "Invoices, 2026"]`, "folders: []", "folders"},
		{"agent: read", "agent: write", "read only for now"},
		{"env: qa", "env: prod", "prod is not allowed"},
		{"agent: read", "agent: read\n    url: postgres://u@h/d", "uses only"},
		{"engine: mail", "engine: postgresql", "are for engine: mail"},
	} {
		if _, _, err := ParseManifest([]byte(strings.Replace(mailManifest, x.from, x.to, 1))); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.to, err)
		}
	}
	_, conns, err = ParseManifest([]byte(strings.Replace(mailManifest, "provider: gmail", "provider: zoho\n    imap: imappro.zoho.eu:1993", 1)))
	if err != nil || conns[0].Host != "imappro.zoho.eu" || conns[0].Port != 1993 {
		t.Errorf("zoho: %v %+v", err, conns)
	}
	twice := mailManifest + strings.Replace(mailManifest[strings.Index(mailManifest, "  acme-mail"):], "acme-mail", "acme-mail2", 1)
	if _, _, err := ParseManifest([]byte(twice)); err == nil || !strings.Contains(err.Error(), "same mailbox") {
		t.Errorf("same mailbox twice: %v", err)
	}
}

func TestPlanAndApplyMail(t *testing.T) {
	_, conns, err := ParseManifest([]byte(mailManifest))
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ParseExecConns(`{"format":"secure-executor/connection-list","schema_version":1,"connections":[
 {"alias":"acme-mail","engine":"mail","project":"acme","environment":"qa","enabled":true,"host":"imap.gmail.com","port":993,"read_user":"support@example.com",
  "tls_mode":"verify-full","mail_folders":["INBOX","Invoices, 2026"],"grants":[{"identity":"claude-acme","operations":["mail.folder.list","mail.search","mail.get"]}]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if a := Plan("acme", conns, ex, "claude-acme"); len(a) != 1 || a[0].Kind != ActOK {
		t.Fatalf("%+v", a)
	}
	ex[0].MailFolders = []string{"INBOX"} // a wider folder list is never applied silently
	if a := Plan("acme", conns, ex, "claude-acme"); a[0].Kind != ActConflict || !strings.Contains(a[0].Why, "folders") {
		t.Fatalf("%+v", a)
	}
	add := Plan("acme", conns, nil, "claude-acme")
	var b bytes.Buffer
	RenderPlan(&b, add)
	if !strings.Contains(b.String(), "mailbox support@example.com on imap.gmail.com:993") || !strings.Contains(b.String(), "INBOX, Invoices, 2026") {
		t.Errorf("plan:\n%s", b.String())
	}
	rt := &recRuntime{resp: map[string]string{"exec claude-ws-acme secure-exec mail test --connection acme-mail": "ok=true  carpetas=2"}}
	x, out := newTestExecutor(rt)
	if err := x.Apply(add); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	all := strings.Join(rt.calls, "\n")
	if want := "--engine mail --project acme --env qa --host imap.gmail.com --port 993 --read-user support@example.com --folder INBOX --folder Invoices, 2026 --tls-mode verify-full --enable --grant-agent folders,search,get --grant-identity claude-acme"; !strings.Contains(all, want) {
		t.Errorf("missing %q in:\n%s", want, all)
	}
}

func TestProfileMail(t *testing.T) {
	if p := Profile([]string{"mail.folder.list", "mail.search", "mail.get"}); p != "read" {
		t.Error(p)
	}
	if p := Profile([]string{"mail.search"}); p != "custom" {
		t.Error(p)
	}
}
