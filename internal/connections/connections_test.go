package connections

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/secure-executor/internal/config"
)

// Todos los valores son FICTICIOS. Ningún alias, host ni credencial existe realmente.

const goodCatalog = `{"version":1,"connections":[
 {"id":"conn-0001","alias":"ejemplo-pg-dev","engine":"postgresql","project":"ejemplo","environment":"dev","enabled":true,
  "host":"db1.dev.example.invalid","port":5432,"database":"appdb",
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-dev-ro"},"write":{"user":"secex_rw","secret":"pgc-ejemplo-dev-rw"}},
  "limits":{"max_rows":200,"statement_timeout_ms":5000}},
 {"id":"conn-0002","alias":"ejemplo-ora-qa","engine":"oracle","project":"ejemplo","environment":"qa","enabled":false,
  "host":"ora1.qa.example.invalid","port":1521,"service_name":"SVC_EJEMPLO",
  "credentials":{"read":{"user":"SECEX_RO","secret":"orac-ejemplo-qa-ro"}}},
 {"id":"conn-0003","alias":"ejemplo-pg-prod","engine":"postgresql","project":"ejemplo","environment":"prod",
  "host":"db1.prod.example.invalid","port":5432,"database":"appdb",
  "credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-prod-ro"}}}
]}`

func mustParse(t *testing.T, doc string) *Catalog {
	t.Helper()
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("catálogo válido rechazado: %v", err)
	}
	return c
}

func TestCatalogoValido(t *testing.T) {
	c := mustParse(t, goodCatalog)
	if !c.Present || len(c.Connections) != 3 {
		t.Fatal(c)
	}
	pg, _ := c.ByAlias("ejemplo-pg-dev")
	if !pg.Enabled || !pg.CanWrite() || pg.Read.User != "secex_ro" || pg.Write.Secret != "pgc-ejemplo-dev-rw" {
		t.Fatalf("%+v", pg)
	}
	// límites: los declarados (más estrictos) y los topes por omisión
	if pg.Limits.MaxRows != 200 || pg.Limits.StatementTimeoutMs != 5000 || pg.Limits.MaxBytes != Caps.MaxBytes || pg.Limits.LockTimeoutMs != Caps.LockTimeoutMs || pg.Limits.MaxRowsChanged != Caps.MaxRowsChanged {
		t.Fatalf("%+v", pg.Limits)
	}
	ora, _ := c.ByAlias("ejemplo-ora-qa")
	if ora.Enabled || ora.CanWrite() || ora.Limits != Caps {
		t.Fatalf("%+v", ora)
	}
	if Caps != (Limits{500, 1 << 20, 10000, 2000, 100}) {
		t.Fatal("los topes duros aprobados son 500 filas, 1 MiB, 10 s, 2 s y 100 filas modificadas")
	}
}

func TestProduccionDeshabilitadaPorDefectoYSoloSeHabilitaConReconocimiento(t *testing.T) {
	c := mustParse(t, goodCatalog)
	p, _ := c.ByAlias("ejemplo-pg-prod")
	if p.Enabled {
		t.Fatal("sin «enabled» la producción debe quedar deshabilitada")
	}
	if _, err := c.Resolve("ejemplo-pg-prod"); err != ErrDisabled {
		t.Fatalf("%v", err)
	}
	prod := func(extra string) string {
		return `{"version":1,"connections":[{"id":"conn-0003","alias":"ejemplo-pg-prod","engine":"postgresql","project":"ejemplo","environment":"prod",` + extra + `
 "host":"db1.prod.example.invalid","port":5432,"database":"appdb","credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-prod-ro"}}}]}`
	}
	if _, err := Parse([]byte(prod(`"enabled":true,`))); err == nil || !strings.Contains(err.Error(), "prod_acknowledged") {
		t.Fatalf("habilitar producción sin reconocimiento debe fallar: %v", err)
	}
	if c, err := Parse([]byte(prod(`"enabled":true,"prod_acknowledged":true,`))); err != nil || !c.Connections[0].Enabled {
		t.Fatalf("con reconocimiento explícito sí: %v", err)
	}
	if c, err := Parse([]byte(prod(`"enabled":false,`))); err != nil || c.Connections[0].Enabled {
		t.Fatal(err)
	}
	// el reconocimiento no vale fuera de producción
	dev := strings.Replace(goodCatalog, `"environment":"dev","enabled":true,`, `"environment":"dev","enabled":true,"prod_acknowledged":true,`, 1)
	if _, err := Parse([]byte(dev)); err == nil {
		t.Fatal("prod_acknowledged solo es válido en producción")
	}
}

func TestSinCredencialDeEscrituraNoHayCapacidadDeEscritura(t *testing.T) {
	c := mustParse(t, goodCatalog)
	for _, a := range []string{"ejemplo-ora-qa", "ejemplo-pg-prod"} {
		x, _ := c.ByAlias(a)
		if x.CanWrite() || x.Write != nil {
			t.Errorf("%s no debe poder escribir", a)
		}
	}
	// v0.3.0 no admite credencial de escritura en producción
	doc := strings.Replace(goodCatalog, `"credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-prod-ro"}}`, `"credentials":{"read":{"user":"secex_ro","secret":"pgc-ejemplo-prod-ro"},"write":{"user":"secex_rw","secret":"pgc-ejemplo-prod-rw"}}`, 1)
	if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "producción") {
		t.Fatalf("%v", err)
	}
}

func patch(old, new string) string { return strings.Replace(goodCatalog, old, new, 1) }

func TestConfiguracionesInvalidas(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"vacío":                        {`{"version":1,"connections":[]}`, "no define conexiones"},
		"versión":                      {patch(`"version":1`, `"version":2`), "version 2"},
		"campo desconocido":            {patch(`"enabled":true,`, `"enabled":true,"nota":"x",`), "campo desconocido"},
		"campo password":               {patch(`"enabled":true,`, `"enabled":true,"password":"HUNTER2",`), "campo desconocido"},
		"password en credencial":       {patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":"pgc-ejemplo-dev-ro","password":"HUNTER2"`), "campo desconocido"},
		"dos documentos":               {goodCatalog + `{}`, "datos tras el documento"},
		"JSON roto":                    {`{"version":1,"connections":[`, "incompleto"},
		"tipo erróneo":                 {patch(`"port":5432`, `"port":"5432"`), "tipo de dato"},
		"alias duplicado":              {patch(`"alias":"ejemplo-ora-qa"`, `"alias":"ejemplo-pg-dev"`), "alias"},
		"id duplicado":                 {patch(`"id":"conn-0002"`, `"id":"conn-0001"`), "duplicado"},
		"alias inválido":               {patch(`"alias":"ejemplo-ora-qa"`, `"alias":"Ejemplo_QA"`), "alias"},
		"alias comodín":                {patch(`"alias":"ejemplo-ora-qa"`, `"alias":"*"`), "alias"},
		"id inválido":                  {patch(`"id":"conn-0002"`, `"id":"X"`), "id"},
		"motor desconocido":            {patch(`"engine":"oracle"`, `"engine":"mysql"`), "motor no válido"},
		"motor con otro nombre":        {patch(`"engine":"postgresql"`, `"engine":"postgres"`), "motor no válido"},
		"motor vacío":                  {patch(`"engine":"oracle"`, `"engine":""`), "motor no válido"},
		"ambiente inválido":            {patch(`"environment":"qa"`, `"environment":"test"`), "ambiente no válido"},
		"ambiente vacío":               {patch(`"environment":"qa"`, `"environment":""`), "ambiente no válido"},
		"proyecto inválido":            {patch(`"project":"ejemplo","environment":"qa"`, `"project":"","environment":"qa"`), "proyecto"},
		"falta enabled":                {patch(`"environment":"dev","enabled":true,`, `"environment":"dev",`), "enabled"},
		"host con esquema":             {patch(`db1.dev.example.invalid`, `postgres://u:HUNTER2@h`), "host no válido"},
		"host con credenciales":        {patch(`db1.dev.example.invalid`, `u:HUNTER2@h`), "host no válido"},
		"host con espacio":             {patch(`db1.dev.example.invalid`, `db 1`), "host no válido"},
		"host vacío":                   {patch(`db1.dev.example.invalid`, ``), "host no válido"},
		"puerto cero":                  {patch(`"port":5432`, `"port":0`), "puerto"},
		"puerto enorme":                {patch(`"port":5432`, `"port":70000`), "puerto"},
		"pg sin database":              {patch(`"database":"appdb",`, ``), "database"},
		"pg con service_name":          {patch(`"database":"appdb",`, `"database":"appdb","service_name":"X",`), "solo son válidos en oracle"},
		"oracle con database":          {patch(`"service_name":"SVC_EJEMPLO"`, `"service_name":"SVC","database":"d"`), "no «database»"},
		"oracle sin service ni sid":    {patch(`"service_name":"SVC_EJEMPLO",`, ``), "exactamente uno"},
		"oracle con service y sid":     {patch(`"service_name":"SVC_EJEMPLO"`, `"service_name":"SVC","sid":"ORCL"`), "exactamente uno"},
		"sin credencial de lectura":    {patch(`"credentials":{"read":{"user":"SECEX_RO","secret":"orac-ejemplo-qa-ro"}}`, `"credentials":{}`), "credentials.read"},
		"sin credenciales":             {patch(`"credentials":{"read":{"user":"SECEX_RO","secret":"orac-ejemplo-qa-ro"}}`, `"x":1`), "campo desconocido"},
		"usuario inválido":             {patch(`"user":"secex_ro","secret":"pgc-ejemplo-dev-ro"`, `"user":"a b","secret":"pgc-ejemplo-dev-ro"`), "usuario técnico"},
		"secreto con valor (mayús.)":   {patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":"Hunter2!"`), "referencia de credencial no válida"},
		"secreto con ruta":             {patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":"../etc/shadow"`), "referencia de credencial no válida"},
		"secreto vacío":                {patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":""`), "referencia de credencial no válida"},
		"secreto reservado":            {patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":"policy"`), "reservada"},
		"secreto compartido":           {patch(`"secret":"orac-ejemplo-qa-ro"`, `"secret":"pgc-ejemplo-dev-ro"`), "ya la usa"},
		"lectura=escritura (secreto)":  {patch(`"secret":"pgc-ejemplo-dev-rw"`, `"secret":"pgc-ejemplo-dev-ro"`), "ya la usa"},
		"lectura=escritura (usuario)":  {patch(`"user":"secex_rw"`, `"user":"secex_ro"`), "usuarios técnicos distintos"},
		"límite cero":                  {patch(`"max_rows":200`, `"max_rows":0`), "≥ 1"},
		"límite negativo":              {patch(`"max_rows":200`, `"max_rows":-5`), "≥ 1"},
		"límite sobre el tope":         {patch(`"max_rows":200`, `"max_rows":501`), "tope duro"},
		"bytes sobre el tope":          {patch(`"max_rows":200`, `"max_bytes":2097152`), "tope duro"},
		"timeout sobre el tope":        {patch(`"statement_timeout_ms":5000`, `"statement_timeout_ms":10001`), "tope duro"},
		"bloqueo sobre el tope":        {patch(`"max_rows":200`, `"lock_timeout_ms":2001`), "tope duro"},
		"filas modificadas sobre tope": {patch(`"max_rows":200`, `"max_rows_changed":101`), "tope duro"},
		"demasiado grande":             {strings.Repeat(" ", MaxCatalogBytes+1), "supera"},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, quería %q", name, err, c.want)
		}
	}
}

// Los errores no deben repetir valores del archivo: un secreto escrito por error en cualquier campo
// no debe aparecer en mensajes ni registros.
func TestLosErroresNuncaRepitenValoresSensibles(t *testing.T) {
	const canary = "HUNTER2@CANARIO xkeysib-ABC!"
	for name, doc := range map[string]string{
		"host":            patch(`db1.dev.example.invalid`, canary),
		"usuario lectura": patch(`"user":"secex_ro"`, `"user":"`+canary+`"`),
		"secreto":         patch(`"secret":"pgc-ejemplo-dev-ro"`, `"secret":"`+canary+`"`),
		"database":        patch(`"database":"appdb"`, `"database":"`+canary+`"`),
		"service":         patch(`"service_name":"SVC_EJEMPLO"`, `"service_name":"`+canary+`"`),
		"proyecto":        patch(`"project":"ejemplo","environment":"qa"`, `"project":"`+canary+`","environment":"qa"`),
		"motor":           patch(`"engine":"oracle"`, `"engine":"`+canary+`"`),
		"ambiente":        patch(`"environment":"qa"`, `"environment":"`+canary+`"`),
		"campo extra":     patch(`"enabled":true,`, `"enabled":true,"`+canary+`":1,`),
		"tipo erróneo":    patch(`"port":5432`, `"port":"`+canary+`"`),
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: debía rechazarse", name)
			continue
		}
		if strings.Contains(err.Error(), "HUNTER2") || strings.Contains(err.Error(), "xkeysib") {
			t.Errorf("%s: el error repite el valor: %v", name, err)
		}
	}
}

func TestVariasConexionesDelMismoProyectoYAmbienteNoComparteNada(t *testing.T) {
	// mismo proyecto y ambiente, destinos y credenciales distintos: válido, sin identidad implícita compartida
	doc := `{"version":1,"connections":[
	 {"id":"conn-0001","alias":"app-a","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"a","credentials":{"read":{"user":"u1","secret":"s-a-ro"}}},
	 {"id":"conn-0002","alias":"app-b","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"b","credentials":{"read":{"user":"u1","secret":"s-b-ro"}}}]}`
	c := mustParse(t, doc)
	a, _ := c.ByAlias("app-a")
	b, _ := c.ByAlias("app-b")
	if a.Target() == b.Target() || a.Read.Secret == b.Read.Secret {
		t.Fatal("deben ser destinos y credenciales distintos")
	}
	// misma base en el mismo servidor (aunque cambie el usuario, el alias o la capitalización del host): rechazada
	dup := strings.Replace(doc, `"host":"h1.example.invalid","port":5432,"database":"b"`, `"host":"H1.Example.Invalid","port":5432,"database":"A"`, 1)
	if _, err := Parse([]byte(dup)); err == nil || !strings.Contains(err.Error(), "mismo destino") {
		t.Fatalf("%v", err)
	}
	// misma base en otro puerto o motor sí es otro destino
	if _, err := Parse([]byte(strings.Replace(dup, `"port":5432,"database":"A"`, `"port":5433,"database":"A"`, 1))); err != nil {
		t.Fatal(err)
	}
}

func TestAliasExplicitoSinConexionPorDefecto(t *testing.T) {
	c := mustParse(t, goodCatalog)
	for _, a := range []string{"", "ejemplo", "EJEMPLO-PG-DEV", "ejemplo-pg-de", "ejemplo-pg-dev ", "*", "ejemplo-*"} {
		if _, err := c.Resolve(a); err == nil {
			t.Errorf("%q no debe resolverse", a)
		}
	}
	if _, err := c.Resolve("ejemplo-pg-dev"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve("ejemplo-ora-qa"); err != ErrDisabled {
		t.Fatalf("una conexión deshabilitada no se resuelve: %v", err)
	}
	if _, err := c.Resolve("nada-aqui"); err != ErrUnknown {
		t.Fatal(err)
	}
	if _, err := c.Resolve("NO_VALIDO"); err != ErrBadAlias {
		t.Fatal(err)
	}
	if x, ok := c.ByID("conn-0001"); !ok || x.Alias != "ejemplo-pg-dev" {
		t.Fatal("ByID")
	}
}

func TestCoherenciaConElCatalogoDeCuentasBrevo(t *testing.T) {
	accts, err := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-0001","alias":"principal","enabled":true,"credential":"brevo_principal"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := mustParse(t, goodCatalog)
	if err := c.CheckAccounts(accts); err != nil {
		t.Fatal(err)
	}
	clash := mustParse(t, patch(`"alias":"ejemplo-ora-qa"`, `"alias":"principal"`))
	if err := clash.CheckAccounts(accts); err == nil || !strings.Contains(err.Error(), "cuenta Brevo") {
		t.Fatalf("alias compartido con una cuenta: %v", err)
	}
	clash = mustParse(t, patch(`"secret":"orac-ejemplo-qa-ro"`, `"secret":"brevo_principal"`))
	if err := clash.CheckAccounts(accts); err == nil {
		t.Fatal("credencial compartida con una cuenta")
	}
	var nilc *Catalog
	if nilc.CheckAccounts(accts) != nil || c.CheckAccounts(nil) != nil {
		t.Fatal("nil seguro")
	}
}

func TestLoadAusenteValidoEInseguro(t *testing.T) {
	d := t.TempDir()
	c, err := Load(d)
	if err != nil || c.Present || len(c.Connections) != 0 {
		t.Fatalf("sin archivo: catálogo vacío, igual que v0.2.x: %v %+v", err, c)
	}
	if err := os.WriteFile(filepath.Join(d, CatalogCredential), []byte(goodCatalog), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(d); err != nil || !c.Present || len(c.Connections) != 3 {
		t.Fatalf("%v", err)
	}
	// enlace simbólico: no seguro
	d2 := t.TempDir()
	real := filepath.Join(d2, "real.json")
	_ = os.WriteFile(real, []byte(goodCatalog), 0600)
	_ = os.Symlink(real, filepath.Join(d2, CatalogCredential))
	if _, err := Load(d2); err == nil {
		t.Fatal("un enlace simbólico no debe aceptarse")
	}
	// inválido: el error se propaga
	d3 := t.TempDir()
	_ = os.WriteFile(filepath.Join(d3, CatalogCredential), []byte(`{"version":1,"connections":[{}]}`), 0600)
	if _, err := Load(d3); err == nil {
		t.Fatal("catálogo inválido")
	}
}

func TestHostsValidos(t *testing.T) {
	for _, h := range []string{"db", "db.example.invalid", "10.0.0.5", "::1", "2001:db8::1", "a-b.c-d.example"} {
		if !validHost(h) {
			t.Errorf("%q debe ser válido", h)
		}
	}
	for _, h := range []string{"", "-a", "a-", "a..b", "a b", "a/b", "u@h", "h:5432", "http://h", "h?x", "h#x", "h\\x", strings.Repeat("a", 254), "ñandú.example"} {
		if validHost(h) {
			t.Errorf("%q no debe ser válido", h)
		}
	}
}

func TestTopesNoSePuedenAmpliar(t *testing.T) {
	// cada límite igual al tope es válido; uno por encima, no
	for name, max := range map[string]int{"max_rows": Caps.MaxRows, "max_bytes": Caps.MaxBytes, "statement_timeout_ms": Caps.StatementTimeoutMs, "lock_timeout_ms": Caps.LockTimeoutMs, "max_rows_changed": Caps.MaxRowsChanged} {
		lim := func(v int) string {
			return strings.Replace(goodCatalog, `"limits":{"max_rows":200,"statement_timeout_ms":5000}`, fmt.Sprintf(`"limits":{"%s":%d}`, name, v), 1)
		}
		ok := lim(max)
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s=%d debe ser válido: %v", name, max, err)
		}
		bad := lim(max + 1)
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s=%d debe rechazarse", name, max+1)
		}
	}
}

// ---------- F3: transporte, huella del destino y esquemas ----------

func TestTLSPorDefectoVerificacionCompleta(t *testing.T) {
	c := mustParse(t, goodCatalog)
	pg, _ := c.ByAlias("ejemplo-pg-dev")
	if pg.TLS.Mode != TLSVerifyFull || pg.TLS.CARef != "" || len(pg.Schemas) != 1 || pg.Schemas[0] != "public" || pg.SystemIdentifier != "" {
		t.Fatalf("%+v", pg)
	}
}

func TestTLSYHuellaYEsquemas(t *testing.T) {
	withTLS := func(tls string) string {
		return strings.Replace(goodCatalog, `"host":"db1.dev.example.invalid","port":5432,"database":"appdb",`, `"host":"db1.dev.example.invalid","port":5432,"database":"appdb",`+tls+`,`, 1)
	}
	local := func(tls string) string {
		return strings.Replace(strings.Replace(goodCatalog, `db1.dev.example.invalid`, `127.0.0.1`, 1), `"database":"appdb",`, `"database":"appdb",`+tls+`,`, 1)
	}
	// válidos
	for name, doc := range map[string]string{
		"verify-full con CA":   withTLS(`"tls":{"mode":"verify-full","ca_credential":"pg-ca-ejemplo"}`),
		"modo omitido con CA":  withTLS(`"tls":{"ca_credential":"pg-ca-ejemplo"}`),
		"disable en 127.0.0.1": local(`"tls":{"mode":"disable"}`),
		"huella":               withTLS(`"identity_pin":{"system_identifier":"7312345678901234567"}`),
		"esquemas":             withTLS(`"schemas":["public","app","reportes_2026"]`),
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := mustParse(t, withTLS(`"tls":{"ca_credential":"pg-ca-ejemplo"},"schemas":["app","public"],"identity_pin":{"system_identifier":"42"}`))
	pg, _ := c.ByAlias("ejemplo-pg-dev")
	if pg.TLS.CARef != "pg-ca-ejemplo" || pg.SystemIdentifier != "42" || len(pg.Schemas) != 2 || pg.Schemas[0] != "app" {
		t.Fatalf("%+v", pg)
	}
	// TLS deshabilitado: SOLO bucle local + dev + explícito
	for name, doc := range map[string]string{
		"disable en host remoto":     withTLS(`"tls":{"mode":"disable"}`),
		"disable en nombre no local": local(`"tls":{"mode":"disable"}`) + "",
		"disable con CA":             local(`"tls":{"mode":"disable","ca_credential":"pg-ca-ejemplo"}`),
		"modo desconocido":           withTLS(`"tls":{"mode":"require"}`),
		"modo prefer":                withTLS(`"tls":{"mode":"prefer"}`),
		"CA con forma de valor":      withTLS(`"tls":{"ca_credential":"-----BEGIN CERTIFICATE-----"}`),
		"CA igual a credencial":      withTLS(`"tls":{"ca_credential":"pgc-ejemplo-dev-ro"}`),
		"campo desconocido en tls":   withTLS(`"tls":{"sslmode":"disable"}`),
		"huella no numérica":         withTLS(`"identity_pin":{"system_identifier":"abc"}`),
		"huella vacía":               withTLS(`"identity_pin":{"system_identifier":""}`),
		"esquema pg_*":               withTLS(`"schemas":["pg_catalog"]`),
		"esquema information_schema": withTLS(`"schemas":["information_schema"]`),
		"esquema con mayúsculas":     withTLS(`"schemas":["Public"]`),
		"esquema con comillas":       withTLS(`"schemas":["a\"b"]`),
		"esquema repetido":           withTLS(`"schemas":["public","public"]`),
		"esquemas vacíos":            withTLS(`"schemas":[]`),
		"demasiados esquemas":        withTLS(`"schemas":["a1","a2","a3","a4","a5","a6","a7","a8","a9","b1","b2","b3","b4","b5","b6","b7","b8"]`),
	} {
		if name == "disable en nombre no local" {
			doc = strings.Replace(doc, `127.0.0.1`, `db1.dev.example.invalid`, 1)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: debe rechazarse", name)
		}
	}
	// disable fuera de dev (aunque sea bucle local)
	qa := strings.Replace(local(`"tls":{"mode":"disable"}`), `"environment":"dev"`, `"environment":"qa"`, 1)
	if _, err := Parse([]byte(qa)); err == nil || !strings.Contains(err.Error(), "dev") {
		t.Fatalf("%v", err)
	}
	// producción: nunca
	prod := strings.Replace(goodCatalog, `"host":"db1.prod.example.invalid","port":5432,"database":"appdb",`, `"host":"127.0.0.1","port":5432,"database":"appdb","tls":{"mode":"disable"},`, 1)
	if _, err := Parse([]byte(prod)); err == nil {
		t.Fatal("tls disable en producción")
	}
	// oracle no admite estos campos todavía
	ora := strings.Replace(goodCatalog, `"service_name":"SVC_EJEMPLO",`, `"service_name":"SVC_EJEMPLO","tls":{"mode":"verify-full"},`, 1)
	if _, err := Parse([]byte(ora)); err == nil {
		t.Fatal("oracle con tls")
	}
	// los bucles locales válidos
	for _, h := range []string{"localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1"} {
		if !loopbackHost(h) {
			t.Errorf("%s es bucle local", h)
		}
	}
	for _, h := range []string{"", "127.0.0.1.example.invalid", "10.0.0.1", "0.0.0.0", "localhost.example.invalid", "::2", "db"} {
		if loopbackHost(h) {
			t.Errorf("%s no es bucle local", h)
		}
	}
}

func TestLaCAPuedeCompartirseYSeLeeSinSerSecreto(t *testing.T) {
	doc := strings.Replace(goodCatalog, `"host":"db1.dev.example.invalid","port":5432,"database":"appdb",`, `"host":"db1.dev.example.invalid","port":5432,"database":"appdb","tls":{"ca_credential":"pg-ca-ejemplo"},`, 1)
	doc = strings.Replace(doc, `"host":"db1.prod.example.invalid","port":5432,"database":"appdb",`, `"host":"db1.prod.example.invalid","port":5432,"database":"appdb","tls":{"ca_credential":"pg-ca-ejemplo"},`, 1)
	c := mustParse(t, doc) // dos conexiones con la misma CA: válido
	d := credDir(t, map[string]string{"pg-ca-ejemplo": "-----BEGIN CERTIFICATE-----\nFICTICIO\n-----END CERTIFICATE-----\n"})
	st := NewStore(d, nil)
	pg, _ := c.ByAlias("ejemplo-pg-dev")
	ca, err := st.LoadCA(pg)
	if err != nil || !strings.Contains(string(ca), "FICTICIO") {
		t.Fatalf("%v", err)
	}
	// sin CA declarada: nil (raíces del sistema)
	other := conn(t, "ejemplo-pg-dev")
	if ca, err = st.LoadCA(other); err != nil || ca != nil {
		t.Fatalf("%v %v", ca, err)
	}
	// ausente, deshabilitada, enorme o con ruta
	if _, err = NewStore(t.TempDir(), nil).LoadCA(pg); !errors.Is(err, ErrCredentialMissing) {
		t.Fatalf("%v", err)
	}
	off := pg
	off.Enabled = false
	if _, err = st.LoadCA(off); !errors.Is(err, ErrConnDisabled) {
		t.Fatalf("%v", err)
	}
	big := pg
	big.TLS.CARef = "pg-ca-grande"
	if _, err = NewStore(credDir(t, map[string]string{"pg-ca-grande": strings.Repeat("x", maxCA+1)}), nil).LoadCA(big); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("%v", err)
	}
	bad := pg
	bad.TLS.CARef = "../etc/ca"
	if _, err = st.LoadCA(bad); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("%v", err)
	}
	// una CA coincidente con una credencial de cuenta Brevo se rechaza en el cruce
	accts, _ := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-0001","alias":"principal","enabled":true,"credential":"pg-ca-ejemplo"}]}`))
	if err := c.CheckAccounts(accts); err == nil {
		t.Fatal("CA igual a credencial de cuenta")
	}
}

func TestSecretoConUTF8InvalidoSeRechaza(t *testing.T) {
	// (x/text/norm puede no terminar con UTF-8 inválido: la contraseña debe ser UTF-8 válido; ver docs F3)
	st := NewStore(credDir(t, map[string]string{"pgc-ejemplo-dev-ro": "clave-\xff\xfe-invalida"}), nil)
	if _, err := st.Load(conn(t, "ejemplo-pg-dev"), RoleRead); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("%v", err)
	}
	st = NewStore(credDir(t, map[string]string{"pgc-ejemplo-dev-ro": "contraseña-ñandú-日本"}), nil)
	if s, err := st.Load(conn(t, "ejemplo-pg-dev"), RoleRead); err != nil || string(s.Bytes()) != "contraseña-ñandú-日本" {
		t.Fatalf("%v", err)
	}
}
