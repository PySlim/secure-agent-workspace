package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// containerChange proposes and applies a change as the container wrapper does (--context container --confirm yes-no).
func (f *fx) containerChange(answer string, args ...string) (string, error) {
	f.t.Helper()
	prop, o, err := f.change("cc.json", args...)
	mustOK(f.t, o, err)
	if answer == "phrase" {
		c, sha := changeSha(f, prop)
		answer = phraseOf(c, sha)
	}
	return f.ctlX("", asRoot(&fakeTerm{answers: []string{answer}}), "--context", "container", "--confirm", "yes-no", "change", "apply", "--proposal", prop)
}

func TestRegisterContainerIdentityGrantAndRevoke(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.setupConn("pg-dev", "--write-user", "rw_user")
	f.setupConn("pg-qa", "--database", "app2")
	f.doChange("migrate-v2")

	out, err := f.containerChange("s", "register-container", "--identity", "claude-acme", "--uid", "1201")
	mustOK(t, out, err)
	pol := f.read(pathPolicy)
	if !strings.Contains(pol, `"claude-acme"`) || !strings.Contains(pol, "1201") {
		t.Fatalf("identity not registered:\n%s", pol)
	}
	// a project identity gets grants on its own connections only
	out, err = f.containerChange("s", "grant", "--alias", "pg-dev", "--identity", "claude-acme", "--ops", "test,query,change")
	mustOK(t, out, err)
	if p := f.read(pathPolicy); !strings.Contains(p, `"identity": "claude-acme"`) {
		t.Fatalf("grant:\n%s", p)
	}
	out, err = f.ctlX("", nil, "connection", "list", "--json")
	mustOK(t, out, err)
	var doc connListDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Connections {
		for _, g := range c.Grants {
			if g.Identity == "claude-acme" && c.Alias != "pg-dev" {
				t.Errorf("claude-acme got a grant on %s", c.Alias)
			}
		}
	}
	// revoke: identity, its grants and the approval nobody needs any more
	out, err = f.containerChange("s", "revoke-container", "--identity", "claude-acme")
	mustOK(t, out, err)
	if p := f.read(pathPolicy); strings.Contains(p, "claude-acme") || !strings.Contains(p, `"connection_grants": []`) {
		t.Errorf("revoke left traces:\n%s", p)
	}
}

func TestRegisterContainerRejections(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.doChange("migrate-v2")
	out, err := f.containerChange("s", "register-container", "--identity", "claude-acme", "--uid", "1201")
	mustOK(t, out, err)
	for name, args := range map[string][]string{
		"same name":            {"register-container", "--identity", "claude-acme", "--uid", "1202"},
		"same uid":             {"register-container", "--identity", "claude-other", "--uid", "1201"},
		"uid 0":                {"register-container", "--identity", "claude-root", "--uid", "0"},
		"uid of another agent": {"register-container", "--identity", "claude-dup", "--uid", "1001"},
		"uid out of range":     {"register-container", "--identity", "claude-big", "--uid", "70000"},
		"revoke unknown":       {"revoke-container", "--identity", "claude-none"},
		"revoke approver":      {"revoke-container", "--identity", "root"},
	} {
		before := f.read(pathPolicy)
		if _, err := f.containerChange("s", args...); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
		if f.read(pathPolicy) != before {
			t.Errorf("%s: policy changed", name)
		}
	}
	// without a uid the proposal itself is refused
	if _, o, err := f.change("x.json", "register-container", "--identity", "claude-x"); err == nil {
		t.Errorf("register-container without --uid accepted:\n%s", o)
	}
	// only in container context
	prop, o, err := f.change("h.json", "register-container", "--identity", "claude-h", "--uid", "1203")
	mustOK(t, o, err)
	c, sha := changeSha(f, prop)
	if _, err := f.ctlX("", asRoot(&fakeTerm{answers: []string{phraseOf(c, sha)}}), "change", "apply", "--proposal", prop); err == nil || !strings.Contains(err.Error(), "--context container") {
		t.Errorf("host context must be refused: %v", err)
	}
}

func TestConnectionProposalGrantsTheProjectIdentity(t *testing.T) {
	f := newFx(t, "")
	f.base()
	f.doChange("migrate-v2")
	out, err := f.containerChange("s", "register-container", "--identity", "claude-acme", "--uid", "1201")
	mustOK(t, out, err)
	prop, _, err := f.propose("p.json", append(pgArgs("pg-dev"), "--enable", "--grant-agent", "test,query", "--grant-identity", "claude-acme")...)
	if err != nil {
		t.Fatal(err)
	}
	tm := &fakeTerm{answers: []string{"s", pwRead, pwRead}}
	out, err = f.ctlX("", asRoot(tm), "--context", "container", "--confirm", "yes-no", "connection", "apply", "--proposal", prop)
	mustOK(t, out, err)
	if !strings.Contains(tm.log.String(), "identity claude-acme") {
		t.Errorf("the review must name the identity that gets the grants:\n%s", tm.log.String())
	}
	out, err = f.ctlX("", nil, "connection", "list", "--json")
	mustOK(t, out, err)
	var doc connListDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if g := doc.Connections[0].Grants; len(g) != 1 || g[0].Identity != "claude-acme" {
		t.Errorf("grants must go to claude-acme only: %+v", g)
	}
	// an unknown identity is refused at apply, before anything is written
	prop2, _, _ := f.propose("p2.json", append(pgArgs("pg-qa"), "--database", "app2", "--grant-agent", "query", "--grant-identity", "claude-nobody")...)
	tm2 := &fakeTerm{answers: []string{"s", pwRead, pwRead}}
	if _, err := f.ctlX("", asRoot(tm2), "--context", "container", "--confirm", "yes-no", "connection", "apply", "--proposal", prop2); err == nil {
		t.Error("granting to an identity that is not in the policy must fail")
	}
	if strings.Contains(f.read(pathConns), "pg-qa") {
		t.Error("the failed apply left the connection behind")
	}
}
