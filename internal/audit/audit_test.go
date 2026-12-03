package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func u(v uint32) *uint32 { return &v }

func sample() Event {
	return Event{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Event: "prepare", Outcome: "ok", RequesterName: "claude-agent", RequesterUID: u(2001), RequesterPID: 99,
		ApproverName: "op-admin", ApproverUID: u(0), AccountAlias: "tienda-a", AccountID: "acct-a", Operation: "templates.create", TemplateID: 7, OpID: "abc", State: "pending",
		PayloadSHA256: strings.Repeat("a", 64), HTMLBytes: 10}
}

func TestLinesJSONUnaLinea(t *testing.T) {
	var b bytes.Buffer
	l := NewLines(&b, "AUDIT ")
	if err := l.Write(sample()); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(b.String(), "\n")
	if !strings.HasPrefix(line, "AUDIT {") || strings.Contains(line, "\n") {
		t.Fatalf("%q", line)
	}
	var e Event
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "AUDIT ")), &e); err != nil || e.RequesterName != "claude-agent" || *e.RequesterUID != 2001 || *e.ApproverUID != 0 || e.TemplateID != 7 {
		t.Fatalf("%v %+v", err, e)
	}
}

// El UID 0 de un aprobador debe aparecer (no omitirse por ser cero).
func TestUIDCeroNoSeOmite(t *testing.T) {
	var b bytes.Buffer
	_ = NewLines(&b, "").Write(sample())
	if !strings.Contains(b.String(), `"approver_uid":0`) {
		t.Fatal(b.String())
	}
}

func TestRechazaEventosConFormaDeCredencial(t *testing.T) {
	var b bytes.Buffer
	l := NewLines(&b, "")
	for _, mut := range []func(*Event){
		func(e *Event) { e.ErrorCode = "fallo con xkeysib-ABCDEF" },
		func(e *Event) { e.RequesterName = "xkeysib-1" },
		func(e *Event) { e.AccountAlias = "xkeysib-1" },
		func(e *Event) { e.Operation = "xkeysib-1" },
	} {
		e := sample()
		mut(&e)
		if err := l.Write(e); !errors.Is(err, ErrSecretInEvent) {
			t.Errorf("debió rechazarse: %v", err)
		}
	}
	if b.Len() != 0 {
		t.Fatal("no debe escribirse nada")
	}
}

func TestFileArchivoPrivadoYAppend(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := f.Write(sample()); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	f2, _ := OpenFile(p) // reabrir añade al final
	_ = f2.Write(sample())
	f2.Close()
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), "\n"); n != 4 {
		t.Fatalf("%d líneas", n)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
		t.Fatalf("modo %v", fi.Mode().Perm())
	}
	// un archivo preexistente con permisos laxos se corrige
	_ = os.Chmod(p, 0644)
	f3, _ := OpenFile(p)
	f3.Close()
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
		t.Fatalf("modo tras reabrir %v", fi.Mode().Perm())
	}
}

func TestFileConcurrente(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	f, _ := OpenFile(p)
	defer f.Close()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = f.Write(sample()) }()
	}
	wg.Wait()
	b, _ := os.ReadFile(p)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e Event
		if json.Unmarshal([]byte(line), &e) != nil {
			t.Fatalf("línea corrupta: %q", line)
		}
	}
}

type bad struct{}

func (bad) Write(Event) error { return errors.New("fallo") }

func TestMultiFallaSiAlgunoFalla(t *testing.T) {
	var b bytes.Buffer
	m := Multi{NewLines(&b, ""), bad{}}
	if err := m.Write(sample()); err == nil {
		t.Fatal("debe fallar si algún destino falla")
	}
	if b.Len() == 0 {
		t.Fatal("los demás destinos sí registran")
	}
}
