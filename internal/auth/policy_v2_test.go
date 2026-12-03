package auth

import (
	"strings"
	"testing"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// Modelo de la instalación real (slim agente uid 1000 / root aprobador uid 0) con datos FICTICIOS.
const polHead = `"identities":[{"name":"slim","uid":1000,"role":"agent"},{"name":"root","uid":0,"role":"approver"}]`

const polV1 = `{"version":1,` + polHead + `,"grants":[
 {"identity":"slim","account":"principal","operations":["templates.list","templates.get","templates.create","templates.update"]},
 {"identity":"root","account":"principal","operations":["operations.approve"]}]}`

const polV2 = `{"version":2,` + polHead + `,"grants":[
 {"identity":"slim","account":"principal","operations":["templates.list","templates.get","templates.create","templates.update"]},
 {"identity":"root","account":"principal","operations":["operations.approve"]}],
 "connection_grants":[
 {"identity":"slim","connection":"pg-dev","operations":["db.test","db.schema.list","db.table.list","db.column.list","pg.query","pg.change.prepare"]},
 {"identity":"slim","connection":"ora-qa","operations":["db.test","ora.query"]},
 {"identity":"root","connection":"pg-dev","operations":["operations.approve"]}]}`

const catPG = `{"version":1,"connections":[
 {"id":"conn-0001","alias":"pg-dev","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev-ro"},"write":{"user":"u_rw","secret":"s-pg-dev-rw"}}},
 {"id":"conn-0002","alias":"pg-dev2","engine":"postgresql","project":"proj","environment":"dev","enabled":true,"host":"h1.example.invalid","port":5432,"database":"b",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-dev2-ro"}}},
 {"id":"conn-0003","alias":"ora-qa","engine":"oracle","project":"proj","environment":"qa","enabled":true,"host":"h2.example.invalid","port":1521,"service_name":"SVC",
  "credentials":{"read":{"user":"U_RO","secret":"s-ora-qa-ro"}}},
 {"id":"conn-0004","alias":"pg-prod","engine":"postgresql","project":"proj","environment":"prod","host":"h3.example.invalid","port":5432,"database":"a",
  "credentials":{"read":{"user":"u_ro","secret":"s-pg-prod-ro"}}}]}`

func mustPol(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("política válida rechazada: %v", err)
	}
	return p
}

func mustCat(t *testing.T) *connections.Catalog {
	t.Helper()
	c, err := connections.Parse([]byte(catPG))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func accts(t *testing.T) *config.Catalog {
	t.Helper()
	c, err := config.Parse([]byte(`{"version":1,"accounts":[{"id":"acct-0001","alias":"principal","enabled":true,"credential":"brevo_principal"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPoliticaV1SigueFuncionandoSinMigrar(t *testing.T) {
	p := mustPol(t, polV1)
	if p.Version != 1 || len(p.ConnGrants) != 0 {
		t.Fatalf("%d %v", p.Version, p.ConnGrants)
	}
	for _, op := range []string{"templates.list", "templates.get", "templates.create", "templates.update"} {
		if !p.Allowed(1000, "principal", op) {
			t.Errorf("v1: %s", op)
		}
	}
	if !p.Allowed(0, "principal", OpApprove) || !p.HasApprovers() {
		t.Fatal("aprobador v1")
	}
	if p.HasConnApprovers() || p.AllowedConn(1000, "pg-dev", OpPGQuery) || len(p.ConnectionsFor(1000)) != 0 {
		t.Fatal("una política v1 no concede nada sobre conexiones")
	}
	if err := p.CheckConnections(nil, accts(t)); err != nil {
		t.Fatalf("v1 sin catálogo de conexiones: %v", err)
	}
	if err := p.CheckConnections(&connections.Catalog{}, nil); err != nil {
		t.Fatal(err)
	}
	// una política v1 NO puede contener permisos de conexión
	bad := strings.Replace(polV1, `"grants"`, `"connection_grants":[],"grants"`, 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "requiere version 2") {
		t.Fatalf("%v", err)
	}
	if _, err := Parse([]byte(`{"version":1,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-dev","operations":["pg.query"]}]}`)); err == nil {
		t.Fatal("v1 + connection_grants")
	}
}

func TestPoliticaV2DeniegaPorDefectoYConcedeSoloLoExplicito(t *testing.T) {
	p := mustPol(t, polV2)
	if p.Version != 2 || len(p.ConnGrants) != 3 {
		t.Fatal(p.Version)
	}
	// agente slim
	for _, op := range []string{OpDBTest, OpDBSchemaList, OpDBTableList, OpDBColumnList, OpPGQuery, OpPGChange} {
		if !p.AllowedConn(1000, "pg-dev", op) {
			t.Errorf("slim/pg-dev/%s", op)
		}
	}
	if !p.AllowedConn(1000, "ora-qa", OpOraQuery) || !p.AllowedConn(1000, "ora-qa", OpDBTest) {
		t.Fatal("slim/ora-qa")
	}
	// denegación por defecto
	for name, ok := range map[string]bool{
		"pg-dev2 (mismo proyecto y ambiente, sin permiso)": p.AllowedConn(1000, "pg-dev2", OpPGQuery),
		"pg-prod (sin permiso)":                            p.AllowedConn(1000, "pg-prod", OpPGQuery),
		"ora-qa pg.query":                                  p.AllowedConn(1000, "ora-qa", OpPGQuery),
		"ora-qa escritura":                                 p.AllowedConn(1000, "ora-qa", OpOraChange),
		"pg-dev ora.query":                                 p.AllowedConn(1000, "pg-dev", OpOraQuery),
		"desconocido":                                      p.AllowedConn(4242, "pg-dev", OpPGQuery),
		"alias inexistente":                                p.AllowedConn(1000, "nada", OpPGQuery),
		"comodín":                                          p.AllowedConn(1000, "*", OpPGQuery),
		"operación vacía":                                  p.AllowedConn(1000, "pg-dev", ""),
		"slim aprueba":                                     p.AllowedConn(1000, "pg-dev", OpApprove),
		"root consulta":                                    p.AllowedConn(0, "pg-dev", OpPGQuery),
		"root aprueba otra conexión":                       p.AllowedConn(0, "ora-qa", OpApprove),
	} {
		if ok {
			t.Errorf("debe denegarse: %s", name)
		}
	}
	if !p.AllowedConn(0, "pg-dev", OpApprove) {
		t.Fatal("root aprueba en pg-dev")
	}
	if got := p.ConnectionsFor(1000); len(got) != 2 || got[0] != "ora-qa" || got[1] != "pg-dev" {
		t.Fatalf("%v", got)
	}
	if !p.HasAnyOnConn(1000, "pg-dev") || p.HasAnyOnConn(1000, "pg-dev2") {
		t.Fatal("HasAnyOnConn")
	}
	if !p.HasConnApprovers() {
		t.Fatal("hay un aprobador de conexiones")
	}
}

func TestPermisosBrevoYConexionesNoSeHeredan(t *testing.T) {
	p := mustPol(t, polV2)
	// el permiso Brevo no da nada sobre conexiones, ni el de conexión sobre cuentas
	if p.AllowedConn(1000, "principal", "templates.list") || p.Allowed(1000, "pg-dev", OpPGQuery) || p.Allowed(1000, "pg-dev", "templates.list") {
		t.Fatal("herencia entre cuentas y conexiones")
	}
	if p.Allowed(1000, "pg-dev", OpApprove) {
		t.Fatal("v1 Allowed no ve las conexiones")
	}
	// un aprobador solo de conexiones NO habilita las escrituras de Brevo (HasApprovers sigue mirando cuentas)
	only := mustPol(t, `{"version":2,`+polHead+`,"grants":[{"identity":"slim","account":"principal","operations":["templates.list"]}],
	 "connection_grants":[{"identity":"root","connection":"pg-dev","operations":["operations.approve"]}]}`)
	if only.HasApprovers() || !only.HasConnApprovers() {
		t.Fatal("un aprobador de conexiones no habilita escrituras Brevo")
	}
	// y un permiso de cuenta Brevo no puede nombrar una conexión
	clash := mustPol(t, `{"version":2,`+polHead+`,"grants":[{"identity":"slim","account":"pg-dev","operations":["templates.list"]}]}`)
	if err := clash.CheckConnections(mustCat(t), accts(t)); err == nil || !strings.Contains(err.Error(), "es una conexión") {
		t.Fatalf("%v", err)
	}
}

func TestSinPermisosImplicitosPorProyectoNiAmbiente(t *testing.T) {
	// pg-dev y pg-dev2 comparten proyecto, ambiente, host y motor: el permiso sobre una no cubre la otra
	p := mustPol(t, polV2)
	if p.AllowedConn(1000, "pg-dev2", OpDBTest) || p.AllowedConn(1000, "pg-dev2", OpPGQuery) {
		t.Fatal("permiso implícito por proyecto/ambiente")
	}
	for _, alias := range []string{"proj", "dev", "qa", "prod", "postgresql", "*", "pg-*", "pg-dev*"} {
		doc := `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"` + alias + `","operations":["db.test"]}]}`
		p2, err := Parse([]byte(doc))
		if err != nil {
			continue // alias con comodín: rechazado al leer (válido)
		}
		// si el alias tiene formato válido (p. ej. «proj»), solo concede ESE alias exacto
		if p2.AllowedConn(1000, "pg-dev", OpDBTest) || p2.AllowedConn(1000, "pg-dev2", OpDBTest) || p2.AllowedConn(1000, "ora-qa", OpDBTest) {
			t.Errorf("el permiso sobre %q se extendió a otras conexiones", alias)
		}
		if err := p2.CheckConnections(mustCat(t), nil); err == nil {
			t.Errorf("%q no existe en el catálogo: debe rechazarse al cruzar", alias)
		}
	}
	if _, err := Parse([]byte(`{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"*","operations":["db.test"]}]}`)); err == nil || !strings.Contains(err.Error(), "comodines") {
		t.Fatalf("%v", err)
	}
}

func TestPoliticaV2Invalida(t *testing.T) {
	cg := func(g string) string {
		return `{"version":2,` + polHead + `,"grants":[],"connection_grants":[` + g + `]}`
	}
	cases := map[string]struct{ doc, want string }{
		"identidad desconocida":           {cg(`{"identity":"nadie","connection":"pg-dev","operations":["db.test"]}`), "no declarada"},
		"alias inválido":                  {cg(`{"identity":"slim","connection":"PG_DEV","operations":["db.test"]}`), "alias"},
		"sin operaciones":                 {cg(`{"identity":"slim","connection":"pg-dev","operations":[]}`), "sin operaciones"},
		"operación desconocida":           {cg(`{"identity":"slim","connection":"pg-dev","operations":["pg.drop"]}`), "no válida para un agente"},
		"operación Brevo en una conexión": {cg(`{"identity":"slim","connection":"pg-dev","operations":["templates.list"]}`), "no válida para un agente"},
		"agente aprueba":                  {cg(`{"identity":"slim","connection":"pg-dev","operations":["operations.approve"]}`), "no válida para un agente"},
		"aprobador consulta":              {cg(`{"identity":"root","connection":"pg-dev","operations":["pg.query"]}`), "solo admite operations.approve"},
		"aprobador prepara":               {cg(`{"identity":"root","connection":"pg-dev","operations":["pg.change.prepare"]}`), "solo admite operations.approve"},
		"operación repetida":              {cg(`{"identity":"slim","connection":"pg-dev","operations":["db.test","db.test"]}`), "repetida"},
		"permiso duplicado":               {cg(`{"identity":"slim","connection":"pg-dev","operations":["db.test"]},{"identity":"slim","connection":"pg-dev","operations":["pg.query"]}`), "duplicado"},
		"campo desconocido":               {cg(`{"identity":"slim","connection":"pg-dev","operations":["db.test"],"project":"x"}`), "JSON inválida"},
		"permiso por proyecto":            {cg(`{"identity":"slim","project":"proj","operations":["db.test"]}`), "JSON inválida"},
		"permiso por ambiente":            {cg(`{"identity":"slim","environment":"dev","operations":["db.test"]}`), "JSON inválida"},
		"mismo UID agente y aprobador":    {strings.Replace(polV2, `"uid":0,`, `"uid":1000,`, 1), "distintas"},
		"versión desconocida":             {strings.Replace(polV2, `"version":2`, `"version":3`, 1), "se espera 1 o 2"},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, quería %q", name, err, c.want)
		}
	}
}

func TestCruceDePoliticaConCatalogoDeConexiones(t *testing.T) {
	cat := mustCat(t)
	if err := mustPol(t, polV2).CheckConnections(cat, accts(t)); err != nil {
		t.Fatalf("política coherente: %v", err)
	}
	cases := map[string]struct{ grants, want string }{
		"conexión inexistente":                 {`{"identity":"slim","connection":"nada","operations":["db.test"]}`, "no existe en el catálogo"},
		"pg.query sobre oracle":                {`{"identity":"slim","connection":"ora-qa","operations":["pg.query"]}`, "no corresponde al motor"},
		"ora.query sobre postgresql":           {`{"identity":"slim","connection":"pg-dev","operations":["ora.query"]}`, "no corresponde al motor"},
		"escribir sin credencial de escritura": {`{"identity":"slim","connection":"pg-dev2","operations":["pg.change.prepare"]}`, "exige credencial de escritura"},
		"escribir en oracle sin credencial":    {`{"identity":"slim","connection":"ora-qa","operations":["ora.change.prepare"]}`, "no corresponde al motor PostgreSQL"},
	}
	for name, c := range cases {
		err := mustPol(t, `{"version":2,`+polHead+`,"grants":[],"connection_grants":[`+c.grants+`]}`).CheckConnections(cat, nil)
		if err == nil {
			t.Errorf("%s: debía rechazarse", name)
			continue
		}
		if name == "escribir en oracle sin credencial" { // el mensaje exacto es del motor; basta con rechazar
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// producción: ni siquiera con una credencial de escritura declarada se admiten escrituras (se rechaza el catálogo)
	if _, err := connections.Parse([]byte(strings.Replace(catPG, `"credentials":{"read":{"user":"u_ro","secret":"s-pg-prod-ro"}}`, `"credentials":{"read":{"user":"u_ro","secret":"s-pg-prod-ro"},"write":{"user":"u_rw","secret":"s-pg-prod-rw"}}`, 1))); err == nil {
		t.Fatal("producción con credencial de escritura")
	}
	// política con permisos de conexión y sin connections.json
	if err := mustPol(t, polV2).CheckConnections(&connections.Catalog{}, nil); err == nil || !strings.Contains(err.Error(), "no existe connections.json") {
		t.Fatalf("%v", err)
	}
	if err := mustPol(t, polV2).CheckConnections(nil, nil); err == nil {
		t.Fatal("catálogo nil")
	}
}

func TestAliasDeConexionYDeCuentaNoPuedenCoincidir(t *testing.T) {
	clash := strings.Replace(catPG, `"alias":"pg-dev2"`, `"alias":"principal"`, 1)
	cat, err := connections.Parse([]byte(clash))
	if err != nil {
		t.Fatal(err)
	}
	if err := mustPol(t, polV1).CheckConnections(cat, accts(t)); err == nil || !strings.Contains(err.Error(), "cuenta Brevo") {
		t.Fatalf("%v", err)
	}
}

func TestEscrituraEnProduccionNoSePermiteAunqueElCatalogoLaDeclare(t *testing.T) {
	// defensa en profundidad: aunque el catálogo se construyera en memoria con escritura en producción, la política lo rechaza
	cat := mustCat(t)
	for i := range cat.Connections {
		if cat.Connections[i].Alias == "pg-prod" {
			cat.Connections[i].Write = &connections.Credential{User: "u_rw", Secret: "s-pg-prod-rw"}
		}
	}
	p := mustPol(t, `{"version":2,`+polHead+`,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-prod","operations":["pg.change.prepare"]}]}`)
	if err := p.CheckConnections(cat, nil); err == nil || !strings.Contains(err.Error(), "producción") {
		t.Fatalf("%v", err)
	}
}

func TestAprobacionAutomaticaDeEscrituras(t *testing.T) {
	g := func(ops string) string {
		return `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-dev","operations":[` + ops + `]}]}`
	}
	p := mustPol(t, g(`"pg.query","pg.change.prepare","pg.change.auto"`))
	if !p.AutoApproved(1000, "pg-dev", OpPGChange) || p.AutoApproved(1000, "pg-dev2", OpPGChange) || p.AutoApproved(0, "pg-dev", OpPGChange) {
		t.Fatal("la aprobación automática es por identidad y alias exacto")
	}
	if err := p.CheckConnections(mustCat(t), nil); err != nil {
		t.Fatalf("válida en dev con credencial de escritura: %v", err)
	}
	if p := mustPol(t, g(`"pg.query","pg.change.prepare"`)); p.AutoApproved(1000, "pg-dev", OpPGChange) {
		t.Fatal("sin pg.change.auto no hay aprobación automática")
	}
	// exige pg.change.prepare en el mismo permiso
	if _, err := Parse([]byte(g(`"pg.query","pg.change.auto"`))); err == nil || !strings.Contains(err.Error(), "pg.change.prepare") {
		t.Fatalf("%v", err)
	}
	// un aprobador no puede recibirla
	ap := `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"root","connection":"pg-dev","operations":["operations.approve","pg.change.auto"]}]}`
	if _, err := Parse([]byte(ap)); err == nil {
		t.Fatal("un aprobador no recibe pg.change.auto")
	}
	// ni sin credencial de escritura ni en Oracle
	for _, alias := range []string{"pg-dev2", "ora-qa"} {
		doc := `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"` + alias + `","operations":["pg.change.prepare","pg.change.auto"]}]}`
		if err := mustPol(t, doc).CheckConnections(mustCat(t), nil); err == nil {
			t.Fatalf("%s: debió rechazarse", alias)
		}
	}
	// nunca en producción, aunque el catálogo declarase escritura
	cat := mustCat(t)
	for i := range cat.Connections {
		if cat.Connections[i].Alias == "pg-prod" {
			cat.Connections[i].Write = &connections.Credential{User: "u_rw", Secret: "s-pg-prod-rw"}
		}
	}
	prod := `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-prod","operations":["pg.change.prepare","pg.change.auto"]}]}`
	if err := mustPol(t, prod).CheckConnections(cat, nil); err == nil || !strings.Contains(err.Error(), "producción") {
		t.Fatalf("%v", err)
	}
}

func TestPermisosDeMigracion(t *testing.T) {
	g := func(ops string) string {
		return `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-dev","operations":[` + ops + `]}]}`
	}
	p := mustPol(t, g(`"pg.migrate.prepare","pg.migrate.auto"`))
	if !p.AutoApproved(1000, "pg-dev", OpPGMigrate) || p.AutoApproved(1000, "pg-dev", OpPGChange) {
		t.Fatal("la aprobación automática es por clase de operación")
	}
	if err := p.CheckConnections(mustCat(t), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(g(`"pg.migrate.auto"`))); err == nil || !strings.Contains(err.Error(), "pg.migrate.prepare") {
		t.Fatalf("%v", err)
	}
	cat := mustCat(t)
	for i := range cat.Connections {
		if cat.Connections[i].Alias == "pg-prod" {
			cat.Connections[i].Write = &connections.Credential{User: "u_rw", Secret: "s-pg-prod-rw"}
		}
	}
	prod := `{"version":2,` + polHead + `,"grants":[],"connection_grants":[{"identity":"slim","connection":"pg-prod","operations":["pg.migrate.prepare"]}]}`
	if err := mustPol(t, prod).CheckConnections(cat, nil); err == nil || !strings.Contains(err.Error(), "producción") {
		t.Fatalf("%v", err)
	}
}
