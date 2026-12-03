package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/secrets"
)

// Los campos nuevos (v0.3) son opcionales: un evento de Brevo se serializa exactamente igual
// que en v0.2.0 (sin «connector» ni «connection»).
func TestCamposNuevosSonOpcionalesYNoAlteranLosEventosDeBrevo(t *testing.T) {
	uid := uint32(2001)
	e := Event{Time: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC), Event: "prepare", Outcome: "ok", HTTPStatus: 202,
		RequesterName: "claude-agent", RequesterUID: &uid, RequesterPID: 4001, AccountAlias: "tienda-a", AccountID: "acct-a",
		Operation: "templates.create", OpID: "0123456789abcdef0123456789abcdef", State: "pending", PayloadSHA256: "ab", HTMLBytes: 5}
	var buf bytes.Buffer
	if err := NewLines(&buf, "").Write(e); err != nil {
		t.Fatal(err)
	}
	const want = `{"ts":"2026-11-21T12:00:00Z","event":"prepare","outcome":"ok","http_status":202,"requester":"claude-agent","requester_uid":2001,"requester_pid":4001,"account":"tienda-a","account_id":"acct-a","operation":"templates.create","op_id":"0123456789abcdef0123456789abcdef","state":"pending","payload_sha256":"ab","html_bytes":5}` + "\n"
	if buf.String() != want {
		t.Fatalf("la serialización de un evento de Brevo cambió:\n got  %s\n want %s", buf.String(), want)
	}
	if strings.Contains(buf.String(), "connector") || strings.Contains(buf.String(), "connection") {
		t.Fatal("los campos nuevos no deben aparecer vacíos")
	}
	e.Connector, e.Connection = "postgres", "ejemplo-pg-dev"
	buf.Reset()
	_ = NewLines(&buf, "").Write(e)
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil || m["connector"] != "postgres" || m["connection"] != "ejemplo-pg-dev" {
		t.Fatalf("%v %s", err, buf.String())
	}
}

func TestLosSumiderosSiguenRechazandoCredencialesDeBrevo(t *testing.T) {
	var buf bytes.Buffer
	for _, e := range []Event{
		{Event: "x", Outcome: "ok", Operation: "xkeysib-ABC"},
		{Event: "x", Outcome: "ok", ErrorCode: "xkeysib-ABC"},
		{Event: "x", Outcome: "ok", Connector: "xkeysib-ABC"},
		{Event: "x", Outcome: "ok", Connection: "xkeysib-ABC"},
	} {
		if err := NewLines(&buf, "").Write(e); !errors.Is(err, ErrSecretInEvent) {
			t.Errorf("%+v: %v", e, err)
		}
	}
	if buf.Len() != 0 {
		t.Fatal("no debe escribirse nada")
	}
}

type memSink struct{ n int }

func (m *memSink) Write(Event) error { m.n++; return nil }

func TestGuardedRechazaSecretosRegistradosSinEscribir(t *testing.T) {
	red := secrets.Default()
	inner := &memSink{}
	g := Guarded{Sink: inner, Red: red}
	if err := g.Write(Event{Event: "a", Outcome: "ok"}); err != nil || inner.n != 1 {
		t.Fatal("un evento normal pasa")
	}
	red.Add("secreto-registrado-1234")
	if err := g.Write(Event{Event: "a", Outcome: "ok", OpID: "x-secreto-registrado-1234-y"}); !errors.Is(err, ErrSecretInEvent) || inner.n != 1 {
		t.Fatalf("debe rechazar sin escribir: %v %d", err, inner.n)
	}
}

// F2: los eventos de conexiones llevan «connector» y «connection», nunca credenciales.
func TestEventosDeConexionesNoAdmitenCredencialesEnSusCampos(t *testing.T) {
	red := secrets.Default()
	red.Add("contraseña-ficticia-123")
	inner := &memSink{}
	g := Guarded{Sink: inner, Red: red}
	ok := Event{Event: "prepare", Outcome: "ok", Connector: "postgresql", Connection: "pg-dev", Operation: "pg.change.prepare", OpID: "0123456789abcdef0123456789abcdef"}
	if err := g.Write(ok); err != nil || inner.n != 1 {
		t.Fatal(err)
	}
	for name, e := range map[string]Event{
		"conexión": {Event: "x", Outcome: "ok", Connection: "pg-contraseña-ficticia-123"},
		"conector": {Event: "x", Outcome: "ok", Connector: "contraseña-ficticia-123"},
		"código":   {Event: "x", Outcome: "error", ErrorCode: "fallo con contraseña-ficticia-123"},
		"prefijo":  {Event: "x", Outcome: "ok", Connection: "xkeysib-abc"},
	} {
		if err := g.Write(e); !errors.Is(err, ErrSecretInEvent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if inner.n != 1 {
		t.Fatal("no debe escribirse ningún evento con secretos")
	}
	// un sumidero de archivo/líneas también rechaza el prefijo en los campos nuevos
	var buf bytes.Buffer
	if err := NewLines(&buf, "").Write(Event{Event: "x", Outcome: "ok", Connection: "xkeysib-abc"}); !errors.Is(err, ErrSecretInEvent) || buf.Len() != 0 {
		t.Fatal("Lines")
	}
}
