package server

// SECEX-IDENTITY-001: un agente en MODO DIRECTO (usuario personal existente, p. ej. uid 1000) convive con la identidad
// aislada. El servicio autoriza SOLO por UID (SO_PEERCRED) y política: la política resultante del registro directo no
// cambia de formato y no requiere un ejecutable nuevo. Todo FICTICIO.

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/auth"
)

const directPolicy = `{"version":2,
 "identities":[{"name":"claude-worker","uid":1001,"role":"agent"},{"name":"root","uid":0,"role":"approver"},{"name":"slim","uid":1000,"role":"agent"}],
 "grants":[{"identity":"claude-worker","account":"tienda-a","operations":["templates.list","templates.get"]},{"identity":"root","account":"tienda-a","operations":["operations.approve"]},
  {"identity":"slim","account":"tienda-a","operations":["templates.list","templates.get"]}],
 "connection_grants":[
  {"identity":"claude-worker","connection":"pg-test","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query"]},
  {"identity":"slim","connection":"pg-test","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query"]}]}`

func TestAgenteDirectoLeeSinEscribirYElAisladoSigueFuncionando(t *testing.T) {
	r := newDBRig(t, directPolicy, nil)
	const direct, isolated, root = 1000, 1001, 0

	for _, uid := range []uint32{direct, isolated} { // CA-03/CA-04/CA-09: db test por alias, para ambos modos
		if code, body := r.do(uid, "POST", "/v1/connections/pg-test/test", nil); code != 200 || !strings.Contains(body, `"readOnlyRole":true`) {
			t.Fatalf("uid %d db test: %d %s", uid, code, body)
		}
	}
	if code, body := r.query(direct, "SELECT 1::int AS uno"); code != 200 { // CA-05: consulta de solo lectura
		t.Fatalf("consulta del agente directo: %d %s", code, body)
	}
	// CA-06: sin pg.change.prepare no puede preparar escrituras (este banco no habilita la ruta de escritura: 404; con ella, 403)
	code, body := r.do(direct, "POST", "/v1/connections/pg-test/changes", map[string]any{"op": "insert", "schema": "public", "table": "t", "rows": []any{map[string]any{"a": 1}}})
	if code != 403 && code != 404 {
		t.Fatalf("el agente directo preparó una escritura sin permiso: %d %s", code, body)
	}
	pol := mustPolicy(t, directPolicy)
	if pol.AllowedConn(direct, "pg-test", auth.OpPGChange) || pol.Allowed(direct, "tienda-a", auth.OpApprove) || pol.Allowed(direct, "tienda-a", auth.OpCreate) {
		t.Fatal("la política concede escritura o aprobación al agente directo")
	}
	// conexión sin permiso: denegada
	if code, _ := r.do(direct, "POST", "/v1/connections/pg-test2/test", nil); code != 403 {
		t.Fatalf("pg-test2 sin permiso debía denegarse: %d", code)
	}
	// CA-08: el aprobador sigue fuera del canal del agente
	if code, body := r.do(root, "POST", "/v1/connections/pg-test/test", nil); code != 403 || !strings.Contains(body, "wrong_channel") {
		t.Fatalf("root en el canal del agente: %d %s", code, body)
	}
	// la auditoría identifica al agente directo por nombre y UID
	found := false
	for _, e := range r.events() {
		if e.RequesterName == "slim" && e.RequesterUID != nil && *e.RequesterUID == direct {
			found = true
		}
	}
	if !found {
		t.Fatal("la auditoría no registra al agente directo")
	}
}
