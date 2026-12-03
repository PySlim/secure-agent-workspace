package oracle

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// INVENTARIOS por AST/texto del código del producto (sin Oracle): impiden que un cambio accidental degrade las garantías.

func productFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "experiments" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestNingunaConfiguracionInsegura(t *testing.T) {
	re := map[string]*regexp.Regexp{
		"InsecureSkipVerify activado":      regexp.MustCompile(`InsecureSkipVerify\s*(:|=)\s*(true|[a-z!])`),
		"TRACE en el DSN":                  regexp.MustCompile(`Set\("TRACE`),
		"privilegio DBA en el DSN":         regexp.MustCompile(`Set\("DBA PRIVILEGE`),
		"MinVersion inferior a TLS 1.2":    regexp.MustCompile(`MinVersion\s*:\s*tls\.VersionT?L?S?(SSL30|10|11|TLS10|TLS11)`),
		"BuildUrl (parte las contraseñas)": regexp.MustCompile(`go_ora\.BuildUrl`),
	}
	root := filepath.Join("..", "..")
	for _, p := range productFiles(t, root) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for i, ln := range strings.Split(string(b), "\n") {
			if c := strings.Index(ln, "//"); c >= 0 && !strings.Contains(ln[:c], `"`) {
				ln = ln[:c]
			}
			// SSL VERIFY solo puede fijarse a "true"; FAST LOGIN solo a "false"
			if strings.Contains(ln, `"SSL VERIFY"`) && strings.Contains(ln, `Set(`) && !strings.Contains(ln, `"SSL VERIFY", "true"`) {
				t.Errorf("%s:%d: SSL VERIFY distinto de true: %s", p, i+1, strings.TrimSpace(ln))
			}
			if strings.Contains(ln, `"FAST LOGIN"`) && strings.Contains(ln, `Set(`) && !strings.Contains(ln, `"FAST LOGIN", "false"`) {
				t.Errorf("%s:%d: FAST LOGIN distinto de false: %s", p, i+1, strings.TrimSpace(ln))
			}
			for name, r := range re {
				if r.MatchString(ln) {
					t.Errorf("%s:%d: %s: %s", p, i+1, name, strings.TrimSpace(ln))
				}
			}
		}
	}
}

func TestGoOraSoloEnElAdaptador(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, p := range productFiles(t, root) {
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), "sijms/go-ora") && !strings.Contains(filepath.ToSlash(p), "internal/oracle/") {
			t.Errorf("go-ora solo puede importarse en internal/oracle: %s", p)
		}
	}
	// y dentro de internal/oracle, solo el adaptador (adapter.go) construye conexiones; exec.go usa el paquete network solo para clasificar errores
	for _, p := range productFiles(t, ".") {
		b, _ := os.ReadFile(p)
		s := string(b)
		if strings.Contains(s, `go_ora "github.com/sijms/go-ora/v3"`) && filepath.Base(p) != "adapter.go" {
			t.Errorf("solo adapter.go puede importar go-ora: %s", p)
		}
	}
}

// El conector Oracle NO escribe: toda sentencia enviada con ExecContext es de la lista fija; no hay transacciones con
// confirmación, Prepare ni Begin; ningún SQL se construye con valores del agente.
func TestConectorOracleNoTieneRutasDeEscritura(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowedExec := map[string]bool{"SET TRANSACTION READ ONLY": true, "ROLLBACK": true}
	forbidden := map[string]bool{"Commit": true, "Begin": true, "BeginTx": true, "Prepare": true, "PrepareContext": true, "Exec": true, "Raw": true}
	for _, pkg := range pkgs {
		for fn, f := range pkg.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				pos := fset.Position(call.Pos())
				switch {
				case forbidden[name]:
					t.Errorf("%s: llamada prohibida .%s()", pos, name)
				case name == "ExecContext":
					if len(call.Args) < 2 {
						t.Errorf("%s: ExecContext sin SQL", pos)
						break
					}
					lit, ok := call.Args[1].(*ast.BasicLit)
					if !ok {
						t.Errorf("%s: ExecContext con SQL no constante", pos)
						break
					}
					s, _ := strconv.Unquote(lit.Value)
					if !allowedExec[s] {
						t.Errorf("%s: ExecContext con SQL no autorizado %q", pos, s)
					}
				case name == "QueryContext" || name == "QueryRowContext":
					// el SQL debe ser una constante, una concatenación de constantes y llamadas a funciones del paquete con listas de marcadores, o el SQL YA clasificado
					if len(call.Args) < 2 {
						break
					}
					switch a := call.Args[1].(type) {
					case *ast.BasicLit, *ast.BinaryExpr, *ast.Ident, *ast.SelectorExpr:
						_ = a
					default:
						t.Errorf("%s: QueryContext con SQL de forma no prevista", pos)
					}
				}
				return true
			})
			_ = fn
		}
	}
}

// Ninguna cadena SQL del conector contiene verbos de escritura (las consultas fijas son solo SELECT).
func TestSQLFijoDelConectorSoloLee(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "exec.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`'[^']*'`)
	bad := regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|CREATE|TRUNCATE|GRANT|COMMIT|EXECUTE|BEGIN)\b`)
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, _ := strconv.Unquote(lit.Value)
		s = quoted.ReplaceAllString(s, "''") // los literales entre comillas simples (nombres de privilegios) no son verbos
		if strings.Contains(strings.ToUpper(s), "SELECT") && bad.MatchString(s) {
			t.Errorf("%s: la consulta fija contiene un verbo de escritura: %.80s", fset.Position(lit.Pos()), s)
		}
		return true
	})
}
