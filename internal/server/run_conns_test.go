package server

// F2: carga y validación del catálogo de conexiones y de la política v2 en el arranque REAL (Run).
// No hay drivers ni conexiones reales: solo se interpreta configuración FICTICIA.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/brevotest"
)

const connCatalog = `{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-dev","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"},"write":{"user":"u_rw","secret":"s-pg-dev-rw"}}},
 {"id":"conn-0002","alias":"pg-prod","engine":"postgresql","project":"proj","environment":"prod","host":"h3.example.invalid","port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-prod-ro"}}}]}`

func runPolicyV2(agentUID, approverUID uint32) string {
	p := strings.Replace(runPolicy(agentUID, approverUID), `"version":1`, `"version":2`, 1)
	return strings.TrimSuffix(p, "}") + `,
 "connection_grants":[
  {"identity":"claude-agent","connection":"pg-dev","operations":["db.test","pg.query","pg.change.prepare"]},
  {"identity":"op-admin","connection":"pg-dev","operations":["operations.approve"]}]}`
}

func connRunCreds(extra map[string]string) map[string]string {
	m := fullCreds(map[string]string{"policy.json": runPolicyV2(myUID(), 2000), "connections.json": connCatalog,
		"s-pg-dev-ro": "FICTICIA-ro-CANARIO\n", "s-pg-dev-rw": "FICTICIA-rw-CANARIO\n"})
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestRunSinCatalogoDeConexionesSeComportaComoV02(t *testing.T) {
	state := t.TempDir()
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(myUID(), 2000)}))
	l, err := startWith(t, startOpts{creds: creds, state: state, adminGrp: myGroup(t), fake: brevotest.New(t)}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state, "operations-db")); err == nil {
		t.Fatal("sin connections.json no debe existir operations-db/")
	}
	if _, err := os.Stat(filepath.Join(state, "operations")); err != nil {
		t.Fatal("el almacén de Brevo sí")
	}
	if strings.Contains(l.logs.String(), "Conexión alias") {
		t.Fatal("sin catálogo no debe registrarse ninguna conexión")
	}
}

func TestRunConCatalogoYPoliticaV2ArrancaYCreaSoloSuAlmacen(t *testing.T) {
	state := t.TempDir()
	creds := writeCreds(t, connRunCreds(nil))
	fake := brevotest.New(t)
	l, err := startWith(t, startOpts{creds: creds, state: state, adminGrp: myGroup(t), fake: fake}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatalf("arranque con catálogo válido: %v", err)
	}
	fi, err := os.Stat(filepath.Join(state, "operations-db"))
	if err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("operations-db/ 0700: %v %v", err, fi)
	}
	if ents, _ := os.ReadDir(filepath.Join(state, "operations-db")); len(ents) != 0 {
		t.Fatal("el almacén nuevo empieza vacío")
	}
	logs := l.logs.String()
	for _, want := range []string{"Conexión alias=pg-dev id=conn-0001 motor=postgresql ambiente=dev habilitada=true escritura=true", "alias=pg-prod id=conn-0002 motor=postgresql ambiente=prod habilitada=false escritura=false"} {
		if !strings.Contains(logs, want) {
			t.Errorf("falta en el registro: %q\n%s", want, logs)
		}
	}
	for _, leak := range []string{"CANARIO", "h1.example", "u_ro", "u_rw", "s-pg-dev-ro", "xkeysib-"} {
		if strings.Contains(logs, leak) {
			t.Errorf("el registro revela %q", leak)
		}
	}
	// Brevo no cambia: cuentas y rutas siguen igual; las rutas de conexiones aún no existen
	if code, body := l.get(t, "/v1/accounts"); code != 200 || !strings.Contains(body, "tienda-a") || strings.Contains(body, "pg-dev") {
		t.Fatalf("%d %s", code, body)
	}
	// F3: con catálogo existen las rutas de LECTURA de conexiones. La prueba corre con el UID real del proceso
	if code, body := l.get(t, "/v1/connections"); code != 200 || !strings.Contains(body, `"alias":"pg-dev"`) || strings.Contains(body, "pg-prod") ||
		strings.Contains(body, "change.prepare") || !strings.Contains(body, `"operations":["db.test","pg.query"]`) {
		t.Fatalf("%d %s", code, body)
	} else {
		for _, leak := range []string{"h1.example", "u_ro", "s-pg-dev", "5432", "appdb", "CANARIO"} {
			if strings.Contains(body, leak) {
				t.Errorf("el listado revela %q", leak)
			}
		}
	}
	if code, body := l.get(t, "/v1/connections/pg-prod/schemas"); code != 403 || !strings.Contains(body, "not_authorized") {
		t.Fatalf("%d %s", code, body)
	}
	for _, p := range []string{"/v1/connections/pg-dev", "/v1/connections/pg-dev/db/test", "/v1/connections/pg-dev/operations"} {
		if code, _ := l.get(t, p); code != 404 && code != 405 {
			t.Errorf("%s: %d (no existe esa ruta)", p, code)
		}
	}
}

func TestRunRechazaCatalogosYPoliticasDeConexionesInvalidos(t *testing.T) {
	const canary = "HUNTER2@CANARIO xkeysib-ZZZ!"
	pol2 := runPolicyV2(myUID(), 2000)
	for name, files := range map[string]map[string]string{
		"catálogo JSON inválido":              {"connections.json": `{`},
		"catálogo con campo password":         {"connections.json": strings.Replace(connCatalog, `"enabled":true,`, `"enabled":true,"password":"`+canary+`",`, 1)},
		"host con credenciales":               {"connections.json": strings.Replace(connCatalog, `h1.example.invalid`, canary, 1)},
		"producción habilitada sin reconocer": {"connections.json": strings.Replace(connCatalog, `"environment":"prod",`, `"environment":"prod","enabled":true,`, 1)},
		"límite sobre el tope": {"connections.json": strings.Replace(connCatalog, `"port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}`, `"port":5432,"database":"a","limits":{"max_rows":501},
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}`, 1)},
		"credencial compartida con cuenta Brevo": {"connections.json": strings.Replace(connCatalog, `"secret":"s-pg-dev-ro"`, `"secret":"brevo_a"`, 1)},
		"alias igual al de una cuenta":           {"connections.json": strings.Replace(connCatalog, `"alias":"pg-dev"`, `"alias":"tienda-a"`, 1), "policy.json": strings.Replace(pol2, `"connection":"pg-dev"`, `"connection":"tienda-a"`, -1)},
		"permiso a conexión inexistente":         {"policy.json": strings.Replace(pol2, `"connection":"pg-dev","operations":["db.test"`, `"connection":"fantasma","operations":["db.test"`, 1)},
		"permisos de conexión sin catálogo":      {"connections.json": ""},
		"pg.query sobre una conexión oracle": {"connections.json": strings.Replace(strings.Replace(connCatalog, `"engine":"postgresql","project":"proj","environment":"dev"`, `"engine":"oracle","project":"proj","environment":"dev"`, 1), `"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}`, `"service_name":"SVC",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"}`, 1)},
		"escritura sin credencial de escritura": {"connections.json": strings.Replace(connCatalog, `,"write":{"user":"u_rw","secret":"s-pg-dev-rw"}`, ``, 1)},
		"escritura en producción":               {"policy.json": strings.Replace(pol2, `"connection":"pg-dev","operations":["db.test","pg.query","pg.change.prepare"]`, `"connection":"pg-prod","operations":["pg.change.prepare"]`, 1)},
		"aprobador con pg.query":                {"policy.json": strings.Replace(pol2, `"operations":["operations.approve"]}]}`, `"operations":["pg.query"]}]}`, 1)},
		"v1 con connection_grants":              {"policy.json": strings.Replace(pol2, `"version":2`, `"version":1`, 1)},
	} {
		m := connRunCreds(files)
		if name == "permisos de conexión sin catálogo" {
			delete(m, "connections.json")
		}
		creds := writeCreds(t, m)
		sock := filepath.Join(shortDir(t), "e.sock")
		state := t.TempDir()
		_, err := startWith(t, startOpts{creds: creds, state: state, adminGrp: myGroup(t), fake: brevotest.New(t)}, sock)
		if err == nil {
			t.Errorf("%s: el servicio no debe iniciar", name)
			continue
		}
		if _, e := os.Lstat(sock); e == nil {
			t.Errorf("%s: no debe crear socket", name)
		}
		for _, leak := range []string{"HUNTER2", "xkeysib-", "CANARIO", kA} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: el error revela %q: %v", name, leak, err)
			}
		}
	}
}

func TestRunPoliticaV1ConCatalogoDeConexionesNoConcedeNada(t *testing.T) {
	creds := writeCreds(t, connRunCreds(map[string]string{"policy.json": runPolicy(myUID(), 2000)}))
	l, err := startWith(t, startOpts{creds: creds, state: t.TempDir(), adminGrp: myGroup(t), fake: brevotest.New(t)}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatalf("una política v1 con catálogo de conexiones debe arrancar: %v", err)
	}
	if code, body := l.get(t, "/v1/accounts"); code != 200 && code != 403 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestRunLosSecretosDeConexionesNoSeLeenNiSeFiltranAlArrancar(t *testing.T) {
	// aun con credenciales de conexión ilegibles o inválidas, el arranque (solo catálogo) no las lee ni las reporta
	creds := writeCreds(t, connRunCreds(map[string]string{"s-pg-dev-ro": "\x00\x01basura-CANARIO"}))
	l, err := startWith(t, startOpts{creds: creds, state: t.TempDir(), adminGrp: myGroup(t), fake: brevotest.New(t)}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(l.logs.String(), "CANARIO") || strings.Contains(l.logs.String(), "basura") {
		t.Fatal("el registro no debe contener credenciales")
	}
}
