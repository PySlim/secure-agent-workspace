package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminCmd(t *testing.T) {
	dir := t.TempDir()
	confDir = dir
	defer func() { confDir = "" }()
	if got := adminCmd(); got != defaultAdminCmd {
		t.Errorf("without a conf file: %q", got)
	}
	for body, want := range map[string]string{
		"admin_command=ws admin\n":                 "ws admin",
		"# launcher\n admin_command = ws admin \n": "ws admin",
		"admin_command=ws admin; rm -rf /\n":       defaultAdminCmd, // shown only, but still restricted to plain words
		"admin_command=$(id)\n":                    defaultAdminCmd,
		"admin_command=\n":                         defaultAdminCmd,
		"other=x\n":                                defaultAdminCmd,
		"admin_command=ws\n":                       "ws",
	} {
		if err := os.WriteFile(filepath.Join(dir, confName), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		if got := adminCmd(); got != want {
			t.Errorf("%q: got %q, want %q", body, got, want)
		}
	}
}

func TestDBHintForNotAuthorized(t *testing.T) {
	if h := dbErrHints["not_authorized"]; h == "" || strings.Contains(h, "brevo") {
		t.Errorf("db hint must not point to Brevo: %q", h)
	}
	if !strings.Contains(errHints["not_authorized"], "brevo") {
		t.Error("the Brevo hint must stay for brevo commands")
	}
}
