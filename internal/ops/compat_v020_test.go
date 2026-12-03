package ops

// COMPATIBILIDAD DE OPERACIONES PERSISTIDAS (F1 v0.3.0).
//
// testdata/v020/ contiene registros REALES generados por el código de v0.2.0 (commit ae9c07b),
// en todos los estados relevantes (pending, executing, executed, failed, stale, rejected,
// canceled, expired, indeterminate conciliada). El código actual debe leerlos, conservar su
// estado y volver a serializarlos BYTE A BYTE igual: así un rollback a v0.2.0 puede seguir
// leyendo lo que escriba v0.3.0 para Brevo.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func copyFixtures(t *testing.T) (dir string, files map[string][]byte) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "operations")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir("testdata/v020")
	if err != nil || len(ents) < 10 {
		t.Fatalf("fixtures de v0.2.0 ausentes: %v (%d)", err, len(ents))
	}
	files = map[string][]byte{}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join("testdata/v020", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0600); err != nil {
			t.Fatal(err)
		}
		files[strings.TrimSuffix(e.Name(), ".json")] = b
	}
	return dir, files
}

func TestRegistrosDeV020SeLeenConservanEstadoYBytes(t *testing.T) {
	dir, files := copyFixtures(t)
	now := time.Date(2026, 11, 21, 12, 20, 0, 0, time.UTC) // los pendientes aún no vencen
	s, err := Open(dir, Limits{TTL: 15 * time.Minute, Retention: 168 * time.Hour}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings) != 0 {
		t.Fatalf("avisos al cargar registros de v0.2.0: %v", s.Warnings)
	}
	states := map[State]int{}
	for id, raw := range files {
		var orig Record
		if err := json.Unmarshal(raw, &orig); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		states[got.State]++
		want := orig.State
		if want == Executing { // una ejecución interrumpida NUNCA se reintenta
			want = Indeterminate
			if got.ErrorCode != "interrupted_during_execution" || got.Payload != nil {
				t.Errorf("executing debe pasar a indeterminate sin payload: %+v", got)
			}
		}
		if got.State != want {
			t.Errorf("%s: estado %s, se esperaba %s", id, got.State, want)
		}
		if orig.State == Executing {
			continue // el estado se reescribe (comportamiento de v0.2.0); no aplica la igualdad de bytes
		}
		b, _ := json.Marshal(got)
		if string(b) != strings.TrimSpace(string(raw)) {
			t.Errorf("%s: la re-serialización difiere de v0.2.0\n  v0.2.0: %s\n  actual: %s", id, raw, b)
		}
		if got.Payload != nil && got.Payload.Hash() != got.PayloadSHA256 {
			t.Errorf("%s: el hash del payload ya no coincide con el de v0.2.0", id)
		}
	}
	for _, st := range []State{Pending, Executed, Failed, Stale, Rejected, Canceled, Expired, Indeterminate} {
		if states[st] == 0 {
			t.Errorf("los fixtures no cubren el estado %s", st)
		}
	}
}

func TestRegistroPendienteDeV020SeApruebaConSuHashYNoPorElSolicitante(t *testing.T) {
	dir, files := copyFixtures(t)
	now := time.Date(2026, 11, 21, 12, 20, 0, 0, time.UTC)
	s, err := Open(dir, Limits{TTL: 15 * time.Minute, Retention: 168 * time.Hour}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for id, raw := range files {
		var r Record
		_ = json.Unmarshal(raw, &r)
		if r.State != Pending {
			continue
		}
		if _, err := s.Begin(id, Approver{Name: "yo", UID: r.Requester.UID}, r.PayloadSHA256); !errors.Is(err, ErrSelfApproval) {
			t.Errorf("%s: el solicitante no puede aprobar su propia operación: %v", id, err)
		}
		if _, err := s.Begin(id, Approver{Name: "op", UID: 3001}, strings.Repeat("0", 64)); !errors.Is(err, ErrHashMismatch) {
			t.Errorf("%s: un hash distinto debe rechazarse: %v", id, err)
		}
		rec, err := s.Begin(id, Approver{Name: "op", UID: 3001}, r.PayloadSHA256)
		if err != nil || rec.State != Executing || rec.Payload == nil {
			t.Errorf("%s: aprobación con el hash de v0.2.0: %v %+v", id, err, rec)
		}
		checked++
	}
	if checked < 2 {
		t.Fatalf("se esperaban ≥2 pendientes, hubo %d", checked)
	}
}

func TestAlteracionDeRegistroDeV020SeDetecta(t *testing.T) {
	dir, files := copyFixtures(t)
	for id, raw := range files {
		var r Record
		_ = json.Unmarshal(raw, &r)
		if r.State != Pending {
			continue
		}
		b := strings.Replace(string(raw), `\u003chtml\u003e`, `\u003chtml\u003eMANIPULADO`, 1)
		if b == string(raw) {
			continue
		}
		_ = os.WriteFile(filepath.Join(dir, id+".json"), []byte(b), 0600)
		now := time.Date(2026, 11, 21, 12, 20, 0, 0, time.UTC)
		s, err := Open(dir, Limits{TTL: 15 * time.Minute, Retention: 168 * time.Hour}, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := s.Get(id); got.State != Tampered {
			t.Fatalf("un registro alterado debe quedar tampered: %s", got.State)
		}
		return
	}
	t.Fatal("no se pudo alterar ningún pendiente")
}

func TestAlmacenesEnDirectoriosDistintosSonIndependientes(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	open := func() (*Store, string) {
		d := filepath.Join(t.TempDir(), "operations")
		s, err := Open(d, Limits{TTL: time.Minute}, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return s, d
	}
	a, da := open()
	b, db := open()
	p := Payload{V: 1, Kind: Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>uno</html>"}
	ra, err := a.New(Requester{Name: "x", UID: 1}, p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ra.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("un almacén no debe ver las operaciones de otro directorio")
	}
	if ents, _ := os.ReadDir(db); len(ents) != 0 {
		t.Fatal("no debe escribirse en el otro directorio")
	}
	if ents, _ := os.ReadDir(da); len(ents) != 1 {
		t.Fatal("la operación debe estar en su directorio")
	}
}

func TestPayloadDesdeBytesCanonicosEsInversoExacto(t *testing.T) {
	htmls := []string{
		"<html>simple</html>",
		"<!DOCTYPE html>\r\n<body>{{ params.n }} {% if a %}b{% endif %} ñ 日本 €    <>&\" ' \\ /</body>\n\n",
		strings.Repeat("x", 100000),
		"tab\t nul-escapado \u0000 control \u001f fin",
	}
	for i, h := range htmls {
		for _, k := range []Kind{Create, Update} {
			p := Payload{V: 1, Kind: k, AccountID: "acct-a", Alias: "tienda-a", TemplateID: i, Name: "Ñ <n>", Subject: "S&S", SenderEmail: "a@b.test", SenderName: "Rém", HTML: h, BaseSHA256: strings.Repeat("a", 64)}
			canon := p.Canonical()
			q, err := PayloadFromBody(canon)
			if err != nil {
				t.Fatal(err)
			}
			if string(q.Canonical()) != string(canon) || q.Hash() != p.Hash() || q != p {
				t.Fatalf("caso %d/%s: la ida y vuelta cambia el payload", i, k)
			}
		}
	}
	if _, err := PayloadFromBody([]byte(`{"v":1,"zzz":1}`)); err == nil {
		t.Fatal("un campo desconocido debe rechazarse")
	}
	if _, err := PayloadFromBody([]byte(`no json`)); err == nil {
		t.Fatal("JSON inválido")
	}
}

// Defensa en profundidad: aunque el registro se corrompa EN MEMORIA tras cargarse (error de
// programación, memoria), Begin comprueba la coherencia payload/hashes y lo marca tampered.
func TestBeginDetectaContenidoAlteradoEnMemoria(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "operations"), Limits{TTL: time.Minute}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{V: 1, Kind: Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>original</html>"}
	rec, err := s.New(Requester{Name: "x", UID: 1}, p, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.recs[rec.ID].Payload.HTML = "<html>ALTERADO EN MEMORIA</html>"
	s.mu.Unlock()
	if _, err := s.Begin(rec.ID, Approver{Name: "op", UID: 2}, rec.PayloadSHA256); !errors.Is(err, ErrTampered) {
		t.Fatalf("debe detectarse el contenido alterado: %v", err)
	}
	if got, _ := s.Get(rec.ID); got.State != Tampered {
		t.Fatalf("estado %s", got.State)
	}
}
