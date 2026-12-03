package auth

import (
	"os"
	"strings"
	"testing"

	"example.com/secure-executor/internal/config"
)

const goodPolicy = `{"version":1,
 "identities":[
  {"name":"claude-agent","uid":2001,"role":"agent"},
  {"name":"op-admin","uid":0,"role":"approver"}],
 "grants":[
  {"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get","templates.create"]},
  {"identity":"claude-agent","account":"tienda-b","operations":["templates.list"]},
  {"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`

func TestParseValida(t *testing.T) {
	p, err := Parse([]byte(goodPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := p.Identity(2001); !ok || id.Name != "claude-agent" || id.Role != RoleAgent {
		t.Fatalf("%+v", id)
	}
	if id, ok := p.Identity(0); !ok || id.Role != RoleApprover {
		t.Fatalf("uid 0 debe admitirse explícitamente: %+v", id)
	}
	if p.Limits.PendingTTLSeconds != 900 || p.Limits.MaxPendingPerIdentity != 10 || p.Limits.PreparePerMinute != 10 || p.Limits.MaxPendingTotal != 100 || p.Limits.RetentionHours != 168 {
		t.Fatalf("valores por defecto: %+v", p.Limits)
	}
	if !p.HasApprovers() {
		t.Fatal("HasApprovers")
	}
}

// Denegación por defecto: solo lo concedido explícitamente.
func TestAllowedDenegacionPorDefecto(t *testing.T) {
	p, _ := Parse([]byte(goodPolicy))
	for _, c := range []struct {
		uid   uint32
		alias string
		op    string
		want  bool
	}{
		{2001, "tienda-a", OpList, true},
		{2001, "tienda-a", OpGet, true},
		{2001, "tienda-a", OpCreate, true},
		{2001, "tienda-a", OpUpdate, false}, // no concedida
		{2001, "tienda-a", OpApprove, false},
		{2001, "tienda-b", OpList, true},
		{2001, "tienda-b", OpGet, false},
		{2001, "tienda-c", OpList, false}, // sin permiso
		{2001, "*", OpList, false},        // sin comodines
		{2001, "", OpList, false},
		{2001, "tienda-a", "", false},
		{2001, "tienda-a", "templates.delete", false},
		{0, "tienda-a", OpApprove, true},
		{0, "tienda-b", OpApprove, false},
		{0, "tienda-a", OpGet, false},
		{4242, "tienda-a", OpList, false}, // identidad desconocida
	} {
		if got := p.Allowed(c.uid, c.alias, c.op); got != c.want {
			t.Errorf("%d %s %s = %v, quería %v", c.uid, c.alias, c.op, got, c.want)
		}
	}
	if got := p.AccountsFor(2001); strings.Join(got, ",") != "tienda-a,tienda-b" {
		t.Errorf("AccountsFor: %v", got)
	}
	if len(p.AccountsFor(4242)) != 0 {
		t.Error("una identidad desconocida no ve cuentas")
	}
	if !p.HasAnyOnAccount(2001, "tienda-b") || p.HasAnyOnAccount(2001, "tienda-c") {
		t.Error("HasAnyOnAccount")
	}
}

func TestPoliticaVaciaDeniegaTodo(t *testing.T) {
	p := Empty()
	if _, ok := p.Identity(0); ok || p.Allowed(0, "a", OpList) || p.HasApprovers() || len(p.AccountsFor(0)) != 0 {
		t.Fatal("la política vacía debe denegar todo")
	}
	if p.Limits.PendingTTLSeconds == 0 {
		t.Error("límites por defecto incluso en política vacía")
	}
}

func TestParseRechaza(t *testing.T) {
	ok := func(s string) string { return s }
	cases := map[string]struct{ doc, want string }{
		"JSON":               {`{`, "JSON inválida"},
		"vacío":              {``, "JSON inválida"},
		"datos extra":        {goodPolicy + `{}`, "datos tras el documento"},
		"campo desconocido":  {strings.Replace(goodPolicy, `"version":1`, `"version":1,"admin":true`, 1), "JSON inválida"},
		"versión":            {strings.Replace(goodPolicy, `"version":1`, `"version":3`, 1), "version 3"},
		"nombre inválido":    {strings.Replace(goodPolicy, `"claude-agent"`, `"Claude Agent"`, 2), "nombre"},
		"rol inválido":       {strings.Replace(goodPolicy, `"role":"agent"`, `"role":"root"`, 1), "role"},
		"falta uid":          {strings.Replace(goodPolicy, `"uid":2001,`, ``, 1), "uid"},
		"uid duplicado":      {strings.Replace(goodPolicy, `"uid":0`, `"uid":2001`, 1), "ya asignado"},
		"nombre duplicado":   {strings.Replace(goodPolicy, `"name":"op-admin"`, `"name":"claude-agent"`, 1), "duplicado"},
		"grant identidad":    {strings.Replace(goodPolicy, `"identity":"op-admin"`, `"identity":"fantasma"`, 1), "no declarada"},
		"grant alias":        {strings.Replace(goodPolicy, `"account":"tienda-b"`, `"account":"*"`, 1), "comodines"},
		"grant alias raro":   {strings.Replace(goodPolicy, `"account":"tienda-b"`, `"account":"../x"`, 1), "alias"},
		"grant duplicado":    {strings.Replace(goodPolicy, `"account":"tienda-b"`, `"account":"tienda-a"`, 1), "duplicado"},
		"op desconocida":     {strings.Replace(goodPolicy, `"templates.create"`, `"templates.delete"`, 1), "solo admite"},
		"agente aprueba":     {strings.Replace(goodPolicy, `"templates.create"`, `"operations.approve"`, 1), "solo admite"},
		"aprobador lee":      {strings.Replace(goodPolicy, `"operations.approve"`, `"templates.get"`, 1), "separación de funciones"},
		"op repetida":        {strings.Replace(goodPolicy, `"templates.create"`, `"templates.list"`, 1), "repetida"},
		"sin operaciones":    {strings.Replace(goodPolicy, `"operations":["templates.list"]`, `"operations":[]`, 1), "sin operaciones"},
		"ttl muy bajo":       {strings.Replace(goodPolicy, `"grants"`, `"limits":{"pending_ttl_seconds":5},"grants"`, 1), "pending_ttl_seconds"},
		"ttl muy alto":       {strings.Replace(goodPolicy, `"grants"`, `"limits":{"pending_ttl_seconds":999999},"grants"`, 1), "pending_ttl_seconds"},
		"límite por minuto":  {strings.Replace(goodPolicy, `"grants"`, `"limits":{"prepare_per_minute":1000},"grants"`, 1), "prepare_per_minute"},
		"límite desconocido": {strings.Replace(goodPolicy, `"grants"`, `"limits":{"x":1},"grants"`, 1), "JSON inválida"},
		"demasiado grande":   {strings.Repeat(" ", MaxPolicyBytes+1), "supera"},
	}
	_ = ok
	for name, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, quería %q", name, err, c.want)
		}
	}
}

func TestLimitesPersonalizados(t *testing.T) {
	p, err := Parse([]byte(strings.Replace(goodPolicy, `"grants"`, `"limits":{"pending_ttl_seconds":120,"max_pending_per_identity":2,"max_pending_total":3,"prepare_per_minute":5,"retention_hours":24},"grants"`, 1)))
	if err != nil || p.Limits.PendingTTLSeconds != 120 || p.Limits.MaxPendingPerIdentity != 2 || p.Limits.MaxPendingTotal != 3 || p.Limits.PreparePerMinute != 5 || p.Limits.RetentionHours != 24 {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestCheckCatalog(t *testing.T) {
	p, _ := Parse([]byte(goodPolicy))
	cat := &config.Catalog{Accounts: []config.Account{{ID: "acct-a", Alias: "tienda-a", Enabled: true, Credential: "x"}, {ID: "acct-b", Alias: "tienda-b", Enabled: false, Credential: "y"}}}
	if err := p.CheckCatalog(cat); err != nil {
		t.Fatal(err) // un permiso sobre una cuenta deshabilitada es válido
	}
	cat.Accounts = cat.Accounts[:1]
	if err := p.CheckCatalog(cat); err == nil || !strings.Contains(err.Error(), "tienda-b") {
		t.Fatalf("%v", err)
	}
}

func TestLoginUID(t *testing.T) {
	if _, ok := LoginUID(-1); ok {
		t.Error("pid inválido")
	}
	if _, ok := LoginUID(1 << 30); ok {
		t.Error("pid inexistente")
	}
	// el propio proceso: puede estar definido o no; nunca debe entrar en pánico
	if v, ok := LoginUID(int32(os.Getpid())); ok && v == 4294967295 {
		t.Error("el valor -1 debe tratarse como no definido")
	}
}

// Los ejemplos publicados deben ser siempre válidos y coherentes entre sí.
func TestEjemplosDePoliticaYCatalogoSonValidos(t *testing.T) {
	pb, err := os.ReadFile("../../examples/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := os.ReadFile("../../examples/accounts.example.json")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := Parse(pb)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := config.Parse(cb)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.CheckCatalog(cat); err != nil {
		t.Fatal(err)
	}
	if !pol.Allowed(1500, "principal", OpUpdate) || pol.Allowed(1500, "tienda-b", OpCreate) || !pol.HasApprovers() {
		t.Fatal("permisos inesperados en el ejemplo")
	}
	if strings.Contains(string(pb)+string(cb), "xkeysib") {
		t.Fatal("secretos en ejemplos")
	}
}
