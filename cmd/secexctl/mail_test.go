package main

import (
	"strings"
	"testing"
)

const mailPw = "clave-ficticia-0001"

func mailArgs(alias string, extra ...string) []string {
	return append([]string{"--alias", alias, "--engine", "mail", "--project", "demo", "--env", "qa", "--host", "imap.gmail.com", "--port", "993",
		"--read-user", "soporte@example.com"}, extra...)
}

func TestProposeApplyMail(t *testing.T) {
	f := newFx(t, "")
	f.base()
	mustOK(t, "", func() error {
		_, e := f.ctlX("", func(e *Env) { e.EnforceAdmin = true; e.EUID = func() int { return 0 }; e.SudoUID = "1000" }, "policy", "migrate-v2")
		return e
	}())
	prop, _, err := f.propose("mail.json", mailArgs("demo-mail", "--folder", "INBOX", "--folder", "Facturas, 2026", "--enable", "--grant-agent", "folders,search,get")...)
	if err != nil {
		t.Fatal(err)
	}
	sha := shaOf(f, prop)
	tm := &fakeTerm{answers: []string{"APPLY demo-mail " + sha[:8], mailPw, mailPw}}
	out, err := f.ctlX("", asRoot(tm), "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	rev := tm.log.String()
	for _, want := range []string{"Mail (IMAP, read only)", "imap.gmail.com", "soporte@example.com", "INBOX, Facturas, 2026", "EVERY message", "app password", "folders, search, get"} {
		if !strings.Contains(rev, want) {
			t.Errorf("la revisión no muestra %q:\n%s", want, rev)
		}
	}
	if conns := f.read("/etc/secure-executor/connections.json"); !strings.Contains(conns, `"Facturas, 2026"`) || strings.Contains(conns, mailPw) || strings.Contains(rev, mailPw) {
		t.Errorf("catálogo:\n%s", conns)
	}
	if pol := f.read("/etc/secure-executor/policy.json"); !strings.Contains(pol, `"mail.search"`) || !strings.Contains(pol, `"mail.get"`) {
		t.Errorf("política:\n%s", pol)
	}
	out, err = f.ctlX("", asRoot(nil), "connection", "list", "--json")
	mustOK(t, out, err)
	if !strings.Contains(out, `"mail_folders"`) || !strings.Contains(out, `"can_write": false`) {
		t.Errorf("connection list --json:\n%s", out)
	}
}

func TestProposeMailRechazos(t *testing.T) {
	f := newFx(t, "")
	f.base()
	in := []string{"--folder", "INBOX"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{mailArgs("m" + "ail"), "folders"},
		{mailArgs("mail", "--folder", "*"), "folders"},
		{mailArgs("mail", append(in, "--write-user", "x")...), "read only"},
		{mailArgs("mail", append(in, "--grant-agent", "query")...), "does not apply to mail"},
		{mailArgs("mail", append(in, "--read-user", "soporte")...), "dirección de correo"},
		{mailArgs("mail", append(in, "--tls-mode", "disable")...), "bucle local"},
		{append(pgArgs("pg-x"), in...), "goes with the mail engine"},
	} {
		if _, _, err := f.propose("p.json", c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}
