package server

import (
	"fmt"
	"strings"
	"testing"
)

// Una política v2 SIN permisos de conexión debe comportarse exactamente igual que su equivalente v1
// para todo lo de Brevo: mismas respuestas, mismos códigos, mismos estados y misma auditoría.
func TestPoliticaV2SinPermisosDeConexionEsIdenticaAV1ParaBrevo(t *testing.T) {
	run := func(policy string) string {
		r := newRig(t, rigOpts{policy: policy})
		r.A.Add("A1", "s", false, "<html>a1</html>")
		var b strings.Builder
		rec := func(name string, code int, body string) {
			fmt.Fprintf(&b, "%s %d %s\n", name, code, strings.TrimSpace(body))
		}
		do := func(name string, uid uint32, m, p string, body any) {
			c, out := r.do(uid, m, p, body)
			rec(name, c, out)
		}
		do("cuentas", uAgent, "GET", "/v1/accounts", nil)
		do("lista", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
		do("get", uAgent, "GET", "/v1/accounts/tienda-a/brevo/templates/1", nil)
		do("sin permiso", uOther, "GET", "/v1/accounts/tienda-a/brevo/templates", nil)
		do("desconocido", uStranger, "GET", "/v1/accounts", nil)
		do("legacy", uAgent, "POST", "/brevo/templates", map[string]string{"x": "y"})
		code, body, id := r.prepare(uAgent, "tienda-a", createBody("<html>nuevo</html>"))
		rec("preparar", code, body)
		c2, b2 := r.approve(uApprover, id, r.hashOf(id))
		rec("aprobar", c2, b2)
		c3, b3 := r.approve(uApprover, id, r.hashOf(id))
		rec("aprobar otra vez", c3, b3)
		c4, b4 := r.adm(uAgent, "GET", "/admin/v1/operations", nil)
		rec("agente en canal admin", c4, b4)
		fmt.Fprintf(&b, "auditoría:\n%s", r.audBuf.String())
		return hex32.ReplaceAllString(b.String(), "OP")
	}
	v1 := stdPolicy
	v2 := strings.Replace(stdPolicy, `"version":1`, `"version":2`, 1)
	if v1 == v2 {
		t.Fatal("la política de prueba debe cambiar de versión")
	}
	a, b := run(v1), run(v2)
	if a != b {
		t.Fatalf("una política v2 sin permisos de conexión cambia el comportamiento de Brevo:\n--- v1\n%s\n--- v2\n%s", a, b)
	}
	if !strings.Contains(a, "aprobar 200") {
		t.Fatalf("el escenario no ejecutó la aprobación:\n%s", a)
	}
}
