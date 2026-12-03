package main

// PRUEBA DE ORO de la CLI de agente (F1 v0.3.0): salidas estándar/de error, códigos de salida,
// archivos generados (HTML, .meta.json, respaldos) y llamadas salientes a Brevo, contra el
// servidor REAL (server.Run). Referencia capturada con el código de v0.2.0 (ae9c07b) antes de
// refactorizar. Normalización (única, justificada): los opId aleatorios → OP#n; los instantes
// ISO-8601 (reloj real del servidor) → <TS>; rutas temporales → <TMP>.
// GOLDEN_UPDATE=1 regenera la referencia (solo se hizo sobre ae9c07b).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGoldenCLI(t *testing.T) {
	r := startServer(t, tmpDir(t), multiFiles(`,"legacy":{"alias":"tienda-a","writes":false}`), t.TempDir())
	html := "<!DOCTYPE html>\r\n<body>{{ params.n }} {% if a %}b{% endif %} ñ 日本 €</body>\n\n"
	r.A.Add("Plantilla A1", "Asunto A1", false, html)
	r.A.Add("Plantilla A2 activa", "Asunto A2", true, "<html>a2</html>")
	r.B.Add("Plantilla B1", "Asunto B1", false, "<html>b1</html>")

	work := t.TempDir()
	bk := filepath.Join(work, "bk")
	_ = os.Mkdir(bk, 0700)
	newHTML := writeFile(t, work, "nuevo.html", "<html>nuevo {{ contact.FIRSTNAME }}</html>\r\n")
	var b strings.Builder
	run := func(name string, args ...string) {
		out, errs, code := runCLIAt(t, r.sock, args...)
		fmt.Fprintf(&b, "### %s\n> secure-exec %s\n< exit=%d\n< stdout: %q\n< stderr: %q\n\n", name, strings.Join(args, " "), code, out, errs)
	}
	file := func(name, p string) {
		c, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(&b, "### archivo %s: %v\n\n", name, err)
			return
		}
		fmt.Fprintf(&b, "### archivo %s: %q\n\n", name, c)
	}

	run("sin argumentos")
	run("version", "version")
	run("health", "health")
	run("ayuda", "--help")
	run("comando desconocido", "foo")
	run("cuentas", "brevo", "accounts", "list")
	run("cuentas json", "brevo", "accounts", "list", "--json")
	run("lista", "brevo", "templates", "list", "--account", "tienda-a")
	run("lista json", "brevo", "templates", "list", "--account", "tienda-a", "--json")
	run("lista sin cuenta", "brevo", "templates", "list")
	run("lista cuenta sin permiso", "brevo", "templates", "list", "--account", "nadie")
	run("lista cuenta deshabilitada", "brevo", "templates", "list", "--account", "tienda-c")
	run("lista cuenta sin credencial", "brevo", "templates", "list", "--account", "tienda-d")
	dl := filepath.Join(work, "a1.html")
	run("get", "brevo", "templates", "get", "1", "--account", "tienda-a", "--output", dl)
	file("a1.html", dl)
	file("a1.html.meta.json", dl+".meta.json")
	run("get sin --output", "brevo", "templates", "get", "1", "--account", "tienda-a")
	run("get inexistente", "brevo", "templates", "get", "99", "--account", "tienda-a", "--output", filepath.Join(work, "x.html"))
	file("x.html (no debe existir)", filepath.Join(work, "x.html"))
	run("get id inválido", "brevo", "templates", "get", "abc", "--account", "tienda-a", "--output", filepath.Join(work, "y.html"))
	run("legacy lista", "brevo", "templates", "list", "--legacy")
	run("create", "brevo", "templates", "create", "--account", "tienda-a", "--file", newHTML, "--name", "Nueva", "--subject", "S", "--sender-email", "a@b.test", "--sender-name", "Rem")
	run("create sin remitente", "brevo", "templates", "create", "--account", "tienda-a", "--file", newHTML, "--name", "Nueva", "--subject", "S")
	run("create con --confirm (obsoleto)", "brevo", "templates", "create", "--account", "tienda-a", "--file", newHTML, "--name", "N", "--subject", "S", "--sender-email", "a@b.test", "--confirm")
	run("update", "brevo", "templates", "update", "1", "--account", "tienda-a", "--file", newHTML, "--backup-dir", bk)
	run("update sin backup-dir", "brevo", "templates", "update", "1", "--account", "tienda-a", "--file", newHTML)
	run("update de plantilla activa", "brevo", "templates", "update", "2", "--account", "tienda-a", "--file", newHTML, "--backup-dir", bk)
	run("update en cuenta sin permiso de escritura", "brevo", "templates", "update", "1", "--account", "tienda-b", "--file", newHTML, "--backup-dir", bk)
	ents, _ := os.ReadDir(bk)
	for _, e := range ents {
		file("respaldo", filepath.Join(bk, e.Name()))
	}
	run("operaciones", "brevo", "operations", "list")
	run("operaciones json", "brevo", "operations", "list", "--json")
	_, _, _ = runCLIAt(t, r.sock, "brevo", "operations", "list")
	out, _, _ := runCLIAt(t, r.sock, "brevo", "operations", "list", "--json")
	ids := regexp.MustCompile(`[0-9a-f]{32}`).FindAllString(out, -1)
	if len(ids) < 2 {
		t.Fatalf("faltan operaciones: %q", out)
	}
	run("estado", "brevo", "operations", "status", ids[0])
	run("estado id inválido", "brevo", "operations", "status", "zz")
	run("cancelar", "brevo", "operations", "cancel", ids[0])
	run("cancelar otra vez", "brevo", "operations", "cancel", ids[0])
	run("approve no existe en la CLI del agente", "brevo", "operations", "approve", ids[1])
	run("operación inexistente", "brevo", "operations", "status", "0123456789abcdef0123456789abcdef")
	fmt.Fprintf(&b, "### llamadas salientes a Brevo (A)\n")
	for _, c := range r.A.Calls() {
		fmt.Fprintf(&b, "%s %s?%s body=%s\n", c.Method, c.Path, c.Query, c.Body)
	}
	fmt.Fprintf(&b, "### llamadas a Brevo (B): %d · escrituras en A: %d\n", len(r.B.Calls()), r.A.Writes())

	got := b.String()
	// el orden de las operaciones listadas por el agente depende de instantes reales: se ordena por
	// aparición tras normalizar
	seen := map[string]int{}
	got = regexp.MustCompile(`\b[0-9a-f]{32}\b`).ReplaceAllStringFunc(got, func(s string) string {
		if _, ok := seen[s]; !ok {
			seen[s] = len(seen) + 1
		}
		return fmt.Sprintf("OP#%d", seen[s])
	})
	got = regexp.MustCompile(`\d{4}-\d\d-\d\dT[0-9:.]+(…|Z)|\d{8}T\d{6}(\.\d+)?Z`).ReplaceAllString(got, "<TS>")
	got = strings.ReplaceAll(got, work, "<TMP>")
	path := filepath.Join("testdata", "golden", "cli.golden")
	if os.Getenv("GOLDEN_UPDATE") == "1" {
		_ = os.MkdirAll(filepath.Dir(path), 0755)
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		_ = os.WriteFile(path+".actual", []byte(got), 0644)
		t.Fatalf("la transcripción de la CLI difiere de la referencia de v0.2.0 (ver %s.actual)", path)
	}
}
