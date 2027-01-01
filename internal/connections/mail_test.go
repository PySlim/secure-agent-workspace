package connections

import (
	"strings"
	"testing"
)

const mailConn = `{"id":"conn-mail1","alias":"soporte","engine":"mail","project":"ejemplo","environment":"qa","enabled":true,
  "host":"imap.gmail.com","port":993,"credentials":{"read":{"user":"soporte@example.com","secret":"mail-soporte"}},
  "mail":{"folders":["inbox","Facturas 2026"]}}`

func TestMailCatalogo(t *testing.T) {
	parse := func(s string) (*Catalog, error) { return Parse([]byte(`{"version":1,"connections":[` + s + `]}`)) }
	cat, err := parse(mailConn)
	if err != nil {
		t.Fatal(err)
	}
	c := cat.Connections[0]
	if c.TLS.Mode != TLSVerifyFull || c.Write != nil || len(c.Schemas) != 0 || c.Limits.StatementTimeoutMs != MailTimeoutMs || c.Limits.MaxBytes != MailMaxBytes {
		t.Errorf("%+v", c)
	}
	for f, want := range map[string]bool{"INBOX": true, "Inbox": true, "Facturas 2026": true, "facturas 2026": false, "Facturas": false, "": false} {
		if c.Mail.AllowsFolder(f) != want {
			t.Errorf("AllowsFolder(%q) = %v", f, !want)
		}
	}
	for _, x := range []struct{ from, to, want string }{
		{`"mail":{"folders":["inbox","Facturas 2026"]}`, `"mail":{"folders":[]}`, "folders"},
		{`"Facturas 2026"`, `"*"`, "folders"},
		{`"Facturas 2026"`, `"INBOX"`, "repeated"},
		{`"Facturas 2026"`, `"a\r\nb"`, "folders"},
		{`"user":"soporte@example.com"`, `"user":"soporte"`, "dirección de correo"},
		{`"port":993,`, `"port":993,"tls":{"mode":"disable"},`, "bucle local"},
		{`"port":993,`, `"port":993,"tls":{"mode":"require"},`, "tls.mode"},
		{`"port":993,`, `"port":993,"database":"x",`, "no usa database"},
		{`"port":993,`, `"port":993,"schemas":["public"],`, "no usa database"},
		{`"port":993,`, `"port":993,"limits":{"lock_timeout_ms":5},`, "solo admite los límites"},
		{`"secret":"mail-soporte"}`, `"secret":"mail-soporte"},"write":{"user":"a","secret":"b-c"}`, "solo lectura"},
		{`"engine":"mail"`, `"engine":"postgresql","database":"d"`, "solo es válido con el motor mail"},
		{`,
  "mail":{"folders":["inbox","Facturas 2026"]}`, ``, "falta el bloque"},
	} {
		doc := strings.Replace(mailConn, x.from, x.to, 1)
		if doc == mailConn {
			t.Fatalf("el caso %q no cambió el documento", x.to)
		}
		if _, err := parse(doc); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.to, err)
		}
	}
	// dos buzones del mismo servidor, sí; el mismo buzón dos veces, no
	other := strings.NewReplacer("conn-mail1", "conn-mail2", `"alias":"soporte"`, `"alias":"ventas"`, "mail-soporte", "mail-ventas").Replace(mailConn)
	if _, err := parse(mailConn + "," + other); err == nil || !strings.Contains(err.Error(), "mismo buzón") {
		t.Errorf("buzón repetido: %v", err)
	}
	if _, err := parse(mailConn + "," + strings.Replace(other, "soporte@", "ventas@", 1)); err != nil {
		t.Errorf("dos buzones: %v", err)
	}
}
