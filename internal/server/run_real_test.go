package server

// Arranque REAL (Run) sobre sockets Unix temporales, con SO_PEERCRED real del kernel.
// Con un solo UID real disponible, el flujo agente→aprobador usa RunOptions.Peer para
// asignar una identidad distinta según el socket de llegada; las pruebas de «UID real
// del agente en canal administrativo» usan el UID verdadero del proceso de prueba.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/brevotest"
	"example.com/secure-executor/internal/ops"
)

type live struct {
	sock, adminSock string
	agent, admin    *http.Client
	logs            *syncBuf
	stop            func() error
	done            chan error
	state           string
	creds           string
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func writeCreds(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func myUID() uint32 { return uint32(os.Getuid()) }

func myGroup(t *testing.T) string {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("no se pudo resolver el grupo propio: %v", err)
	}
	return g.Name
}

// runPolicy: agente y aprobador con UIDs dados.
func runPolicy(agentUID, approverUID uint32) string {
	return `{"version":1,
 "identities":[{"name":"claude-agent","uid":` + strconv.Itoa(int(agentUID)) + `,"role":"agent"},{"name":"op-admin","uid":` + strconv.Itoa(int(approverUID)) + `,"role":"approver"}],
 "grants":[
  {"identity":"claude-agent","account":"tienda-a","operations":["templates.list","templates.get","templates.create","templates.update"]},
  {"identity":"claude-agent","account":"tienda-b","operations":["templates.list","templates.get"]},
  {"identity":"claude-agent","account":"tienda-d","operations":["templates.list"]},
  {"identity":"op-admin","account":"tienda-a","operations":["operations.approve"]}]}`
}

type startOpts struct {
	creds       string
	state       string
	adminGrp    string
	noAdmin     bool
	peer        auth.PeerFunc
	fake        *brevotest.Fake
	strict      bool // sin AllowSharedAdminGroup (como producción)
	noAdminDial bool
}

// start devuelve (nil, err) si Run falla al arrancar.
func start(t *testing.T, creds, sock string, fake *brevotest.Fake) (*live, error) {
	return startWith(t, startOpts{creds: creds, fake: fake}, sock)
}

func startWith(t *testing.T, o startOpts, sock string) (*live, error) {
	t.Helper()
	l := &live{sock: sock, logs: &syncBuf{}, done: make(chan error, 1), state: o.state, creds: o.creds}
	ro := RunOptions{SocketPath: sock, CredentialsDir: o.creds, Brevo: o.fake.Client(), Logger: log.New(l.logs, "", 0), StateDir: o.state, Peer: o.peer}
	if !o.noAdmin && o.state != "" {
		l.adminSock = filepath.Join(filepath.Dir(sock), "adm", "admin.sock") // directorio DEDICADO
		ro.AdminSocketPath, ro.AdminGroup = l.adminSock, o.adminGrp
		ro.AllowSharedAdminGroup = !o.strict
	}
	ready := make(chan struct{})
	ro.Ready = ready
	ctx, cancel := context.WithCancel(context.Background())
	go func() { l.done <- Run(ctx, ro) }()
	select {
	case <-ready:
	case err := <-l.done:
		cancel()
		return nil, err
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Run no arrancó")
	}
	dial := func(path string) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(c, "unix", path)
		}}}
	}
	l.agent = dial(sock)
	if l.adminSock != "" && !o.noAdminDial {
		l.admin = dial(l.adminSock)
	}
	var once sync.Once
	var stopErr error
	l.stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-l.done:
			case <-time.After(6 * time.Second):
				stopErr = errors.New("Run no terminó")
			}
		})
		return stopErr
	}
	t.Cleanup(func() { _ = l.stop() })
	return l, nil
}

func rq2(t *testing.T, c *http.Client, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, "http://unix"+path, rd)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (l *live) get(t *testing.T, path string) (int, string) { return rq2(t, l.agent, "GET", path, nil) }

func fullCreds(extra map[string]string) map[string]string {
	m := map[string]string{"brevo_a": kA + "\n", "brevo_b": kB + "\n", "brevo_e": "basura\n", "accounts.json": catalogJSON("")}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// ---------- SO_PEERCRED real ----------

func TestRunIdentidadRealPorSOPeerCred(t *testing.T) {
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(myUID(), myUID()+1)}))
	fake := brevotest.New(t)
	fake.Store(kA).Add("Solo A", "s", false, "<html>a</html>")
	fake.Store(kB).Add("Solo B", "s", false, "<html>b</html>")
	sock := filepath.Join(shortDir(t), "e.sock")
	l, err := startWith(t, startOpts{creds: creds, fake: fake, state: t.TempDir(), adminGrp: myGroup(t)}, sock)
	if err != nil {
		t.Fatalf("debe arrancar con cuentas mal configuradas: %v", err)
	}
	// el UID real del proceso de prueba es el agente: lee sus cuentas
	c, b := l.get(t, "/v1/accounts")
	if c != 200 || !strings.Contains(b, `"tienda-a"`) || strings.Contains(b, "tienda-c") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b = l.get(t, "/v1/accounts/tienda-a/brevo/templates"); c != 200 || !strings.Contains(b, "Solo A") {
		t.Fatalf("A: %d %s", c, b)
	}
	if c, _ = l.get(t, "/v1/accounts/tienda-c/brevo/templates"); c != 403 { // sin permiso sobre c
		t.Errorf("c: %d", c)
	}
	if c, _ = l.get(t, "/v1/accounts/tienda-d/brevo/templates"); c != 503 {
		t.Errorf("d (sin credencial): %d", c)
	}
	// el mismo UID real conectado al canal ADMINISTRATIVO no es aprobador → 403
	if c, b = rq2(t, l.admin, "GET", "/admin/v1/operations", nil); c != 403 || !strings.Contains(b, "not_an_approver") {
		t.Fatalf("agente en canal administrativo: %d %s", c, b)
	}
	// y no puede aprobar: preparamos una operación y probamos
	c, b = rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>hola</html>"))
	if c != 202 {
		t.Fatalf("%d %s", c, b)
	}
	id, h := jm(t, b)["opId"].(string), jm(t, b)["payloadSHA256"].(string)
	if c, b = rq2(t, l.admin, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": h}); c != 403 {
		t.Fatalf("autoaprobación real: %d %s", c, b)
	}
	if fake.Store(kA).Writes() != 0 {
		t.Fatal("hubo escritura")
	}
	// el archivo de auditoría existe con 0600 y registra el UID real
	ab, err := os.ReadFile(filepath.Join(l.state, "audit.jsonl"))
	if err != nil || !strings.Contains(string(ab), `"requester_uid":`+strconv.Itoa(int(myUID()))) || !strings.Contains(string(ab), "not_an_approver") {
		t.Fatalf("auditoría: %v %s", err, ab)
	}
	if fi, _ := os.Stat(filepath.Join(l.state, "audit.jsonl")); fi.Mode().Perm() != 0600 {
		t.Errorf("audit.jsonl %v", fi.Mode().Perm())
	}
	if strings.Contains(string(ab), kA) || strings.Contains(string(ab), "xkeysib-") || strings.Contains(string(ab), "<html>") {
		t.Error("secretos o HTML en la auditoría")
	}
}

func TestRunUIDRealDesconocidoYAprobadorEnCanalDelAgente(t *testing.T) {
	fake := brevotest.New(t)
	// 1. el UID real no está en la política → ninguna lectura
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(myUID()+10, myUID()+11)}))
	l, err := startWith(t, startOpts{creds: creds, fake: fake, state: t.TempDir(), adminGrp: myGroup(t)}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/v1/accounts", "/v1/accounts/tienda-a/brevo/templates"} {
		if c, b := l.get(t, p); c != 403 || !strings.Contains(b, "identity_unknown") {
			t.Errorf("%s: %d %s", p, c, b)
		}
	}
	if c, _ := rq2(t, l.agent, "GET", "/health", nil); c != 200 {
		t.Errorf("health debe responder: %d", c)
	}
	// 2. el UID real es APROBADOR: no puede usar el canal del agente
	creds2 := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(myUID()+10, myUID())}))
	l2, err := startWith(t, startOpts{creds: creds2, fake: fake, state: t.TempDir(), adminGrp: myGroup(t)}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if c, b := l2.get(t, "/v1/accounts"); c != 403 || !strings.Contains(b, "wrong_channel") {
		t.Errorf("aprobador en canal del agente: %d %s", c, b)
	}
	if c, b := rq2(t, l2.admin, "GET", "/admin/v1/operations", nil); c != 200 {
		t.Errorf("aprobador en su canal: %d %s", c, b)
	}
	if fake.TotalCalls() != 0 {
		t.Fatal("no debe llamar a Brevo")
	}
}

func TestPeerCredRealDevuelveElProcesoQueConecta(t *testing.T) {
	sock := filepath.Join(shortDir(t), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan auth.Cred, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		cr, err := auth.PeerCred(c)
		if err != nil {
			t.Error(err)
		}
		got <- cr
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cr := <-got
	if cr.UID != myUID() || cr.PID != int32(os.Getpid()) || cr.GID != uint32(os.Getgid()) {
		t.Fatalf("%+v (uid=%d pid=%d gid=%d)", cr, os.Getuid(), os.Getpid(), os.Getgid())
	}
	// una conexión TCP no tiene SO_PEERCRED: error (no se autoriza)
	tl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer tl.Close()
	res := make(chan error, 1)
	go func() {
		c, _ := tl.Accept()
		if c == nil {
			res <- errors.New("sin conexión")
			return
		}
		defer c.Close()
		_, err := auth.PeerCred(c)
		res <- err
	}()
	tc, _ := net.Dial("tcp", tl.Addr().String())
	if tc != nil {
		defer tc.Close()
	}
	if err := <-res; err == nil {
		t.Error("TCP no debe tener credenciales")
	}
}

// ---------- flujo completo sobre sockets reales con dos identidades ----------

func TestRunFlujoExtremoAExtremoConDosIdentidades(t *testing.T) {
	const agentUID, approverUID = 41001, 42001
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(agentUID, approverUID)}))
	fake := brevotest.New(t)
	fake.Store(kA) // el simulado solo conoce las claves registradas
	dir := shortDir(t)
	sock := filepath.Join(dir, "e.sock")
	adminSock := filepath.Join(dir, "adm", "admin.sock")
	peer := func(c net.Conn) (auth.Cred, error) {
		if c.LocalAddr().String() == adminSock {
			return auth.Cred{PID: 777, UID: approverUID, GID: 1}, nil
		}
		return auth.Cred{PID: 666, UID: agentUID, GID: 1}, nil
	}
	state := t.TempDir()
	grp := myGroup(t)
	l, err := startWith(t, startOpts{creds: creds, fake: fake, state: state, adminGrp: grp, peer: peer}, sock)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sock, adminSock} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0660 || fi.Mode()&os.ModeSocket == 0 {
			t.Errorf("%s: %v %v", p, err, fi)
		}
	}
	if gid := socketGID(t, adminSock); gid != os.Getgid() {
		t.Errorf("grupo del socket administrativo %d, quería %d", gid, os.Getgid())
	}
	c, b := rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody(secretHTML))
	if c != 202 {
		t.Fatalf("%d %s", c, b)
	}
	id, h := jm(t, b)["opId"].(string), jm(t, b)["payloadSHA256"].(string)
	if fi, err := os.Stat(filepath.Join(state, "operations", id+".json")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("%v %v", err, fi)
	}
	if c, b = rq2(t, l.admin, "GET", "/admin/v1/operations/"+id, nil); c != 200 || jm(t, b)["state"] != "pending" {
		t.Fatalf("el aprobador ve la operación: %d %s", c, b)
	}
	if c, _ = rq2(t, l.admin, "GET", "/admin/v1/operations/"+id+"/content", nil); c != 200 {
		t.Fatal(c)
	}
	// el agente (por su socket) no ve rutas administrativas
	if c, _ = rq2(t, l.agent, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": h}); c != 404 {
		t.Fatalf("approve por el socket del agente: %d", c)
	}
	if c, b = rq2(t, l.admin, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": h}); c != 200 || jm(t, b)["state"] != "executed" {
		t.Fatalf("aprobar: %d %s", c, b)
	}
	if got := fake.Store(kA).Tpl(1).HTML; got != secretHTML || fake.Store(kA).Writes() != 1 {
		t.Fatalf("Brevo: %q escrituras=%d", got, fake.Store(kA).Writes())
	}
	ab, _ := os.ReadFile(filepath.Join(state, "audit.jsonl"))
	for _, w := range []string{`"event":"prepare"`, `"event":"approve"`, `"event":"execute"`, `"requester":"claude-agent"`, `"approver":"op-admin"`, `"approver_uid":42001`, `"state":"executed"`} {
		if !strings.Contains(string(ab), w) {
			t.Errorf("falta %s en la auditoría", w)
		}
	}
	if strings.Contains(string(ab), "SECRETO-HTML") || strings.Contains(string(ab), "xkeysib") {
		t.Error("secretos en la auditoría")
	}
	// reinicio con una operación pendiente: sigue pendiente y aprobable
	_, b = rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>segunda</html>"))
	id2, h2 := jm(t, b)["opId"].(string), jm(t, b)["payloadSHA256"].(string)
	if err := l.stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Error("el socket debe eliminarse al apagar")
	}
	if _, err := os.Lstat(adminSock); err == nil {
		t.Error("el socket administrativo debe eliminarse al apagar")
	}
	l2, err := startWith(t, startOpts{creds: creds, fake: fake, state: state, adminGrp: grp, peer: peer}, sock)
	if err != nil {
		t.Fatal(err)
	}
	if c, b = rq2(t, l2.admin, "GET", "/admin/v1/operations/"+id2, nil); c != 200 || jm(t, b)["state"] != "pending" {
		t.Fatalf("tras reiniciar: %d %s", c, b)
	}
	if c, b = rq2(t, l2.admin, "POST", "/admin/v1/operations/"+id+"/approve", map[string]string{"payloadSHA256": h}); c != 409 {
		t.Fatalf("la ya ejecutada no se repite tras reiniciar: %d %s", c, b)
	}
	if c, b = rq2(t, l2.admin, "POST", "/admin/v1/operations/"+id2+"/approve", map[string]string{"payloadSHA256": h2}); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if fake.Store(kA).Writes() != 2 {
		t.Fatalf("escrituras %d, quería 2", fake.Store(kA).Writes())
	}
}

func socketGID(t *testing.T, p string) int {
	t.Helper()
	var st syscallStat
	return statGID(t, p, &st)
}

// ---------- políticas, catálogo y estado ----------

func TestRunSinPoliticaDenegaTodo(t *testing.T) {
	creds := writeCreds(t, fullCreds(nil))
	l, err := start(t, creds, filepath.Join(shortDir(t), "e.sock"), brevotest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/v1/accounts", "/v1/accounts/tienda-a/brevo/templates", "/v1/operations"} {
		if c, b := l.get(t, p); c != 403 || !strings.Contains(b, "identity_unknown") {
			t.Errorf("%s: %d %s", p, c, b)
		}
	}
	if c, _ := l.get(t, "/health"); c != 200 {
		t.Errorf("health %d", c)
	}
	if !strings.Contains(l.logs.String(), "política vacía, se deniega TODO") {
		t.Errorf("falta advertencia: %s", l.logs.String())
	}
	if l.admin != nil {
		t.Error("sin estado no hay canal administrativo")
	}
	if c, b := rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>hola</html>")); c != 403 {
		t.Errorf("preparar sin política: %d %s", c, b)
	}
}

func TestRunErroresCriticosDePoliticaYCatalogo(t *testing.T) {
	base := fullCreds(nil)
	good := runPolicy(1000, 2000)
	for name, files := range map[string]map[string]string{
		"política JSON inválida":        {"policy.json": `{`},
		"política con campo extra":      {"policy.json": strings.Replace(good, `"version":1`, `"version":1,"extra":true`, 1)},
		"permiso a cuenta inexistente":  {"policy.json": strings.Replace(good, `"account":"tienda-b"`, `"account":"fantasma"`, 1)},
		"agente y aprobador mismo uid":  {"policy.json": runPolicy(1000, 1000)},
		"agente con operations.approve": {"policy.json": strings.Replace(good, `"operations":["templates.list","templates.get"]}`, `"operations":["operations.approve"]}`, 1)},
		"aprobador con templates.get":   {"policy.json": strings.Replace(good, `"operations":["operations.approve"]}]}`, `"operations":["templates.get"]}]}`, 1)},
		"enlace en policy.json":         {"real.json": good},
		"legacy.writes=true":            {"accounts.json": catalogJSON(`,"legacy":{"alias":"tienda-a","writes":true}`), "policy.json": good},
		"alias duplicado":               {"accounts.json": `{"version":1,"accounts":[{"id":"acct-a","alias":"dup","enabled":true,"credential":"brevo_a"},{"id":"acct-b","alias":"dup","enabled":true,"credential":"brevo_b"}]}`},
		"catálogo inválido":             {"accounts.json": `{`},
	} {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range files {
			m[k] = v
		}
		creds := writeCreds(t, m)
		if name == "enlace en policy.json" {
			_ = os.Symlink(filepath.Join(creds, "real.json"), filepath.Join(creds, "policy.json"))
		}
		sock := filepath.Join(shortDir(t), "e.sock")
		_, err := start(t, creds, sock, brevotest.New(t))
		if err == nil {
			t.Errorf("%s: el servicio no debe iniciar", name)
			continue
		}
		if _, e := os.Lstat(sock); e == nil {
			t.Errorf("%s: no debe crear socket", name)
		}
		if strings.Contains(err.Error(), kA) {
			t.Errorf("%s: el error filtra la credencial", name)
		}
	}
}

func TestRunEstadoInseguroEsCritico(t *testing.T) {
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(1000, 2000)}))
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(state, "operations"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(state, "operations"), 0755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortDir(t), "e.sock")
	if _, err := startWith(t, startOpts{creds: creds, fake: brevotest.New(t), state: state}, sock); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("directorio de operaciones con permisos laxos debe impedir el arranque: %v", err)
	}
	if _, e := os.Lstat(sock); e == nil {
		t.Error("no debe abrir el socket")
	}
}

func TestRunGrupoAdministrativoInexistenteDeshabilitaEscrituras(t *testing.T) {
	const agentUID, approverUID = 41001, 42001
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(agentUID, approverUID)}))
	fake := brevotest.New(t)
	peer := func(c net.Conn) (auth.Cred, error) { return auth.Cred{PID: 1, UID: agentUID, GID: 1}, nil }
	l, err := startWith(t, startOpts{creds: creds, fake: fake, state: t.TempDir(), adminGrp: "grupo-que-no-existe-xyz", peer: peer}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatalf("debe arrancar en modo lectura: %v", err)
	}
	if _, e := os.Lstat(l.adminSock); e == nil {
		t.Fatal("no debe existir socket administrativo")
	}
	if c, b := rq2(t, l.agent, "POST", "/v1/accounts/tienda-a/operations", createBody("<html>hola</html>")); c != 503 || !strings.Contains(b, "writes_disabled") {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := l.get(t, "/v1/accounts"); c != 200 {
		t.Fatal(c)
	}
	if !strings.Contains(l.logs.String(), "sin canal de aprobación") {
		t.Errorf("falta advertencia: %s", l.logs.String())
	}
	if fake.TotalCalls() != 0 {
		t.Fatal("llamadas inesperadas")
	}
}

func TestRunModoV01SoloLecturaConPolitica(t *testing.T) {
	pol := `{"version":1,"identities":[{"name":"claude-agent","uid":` + strconv.Itoa(int(myUID())) + `,"role":"agent"}],
	 "grants":[{"identity":"claude-agent","account":"legacy","operations":["templates.list","templates.get","templates.create"]}]}`
	creds := writeCreds(t, map[string]string{"brevo_api_key": kL + "\n", "policy.json": pol})
	fake := brevotest.New(t)
	fake.Store(kL).Add("Legada", "s", false, "<html>legada</html>")
	l, err := start(t, creds, filepath.Join(shortDir(t), "e.sock"), fake)
	if err != nil {
		t.Fatal(err)
	}
	if c, b := l.get(t, "/brevo/templates"); c != 200 || !strings.Contains(b, "Legada") {
		t.Fatalf("%d %s", c, b)
	}
	if c, b := l.get(t, "/v1/accounts/legacy/brevo/templates/1"); c != 200 || jm(t, b)["htmlContent"] != "<html>legada</html>" {
		t.Fatalf("%d %s", c, b)
	}
	for _, rt := range [][2]string{{"POST", "/brevo/templates"}, {"PUT", "/brevo/templates/1"}} {
		if c, b := rq2(t, l.agent, rt[0], rt[1], createBody("<html>nueva</html>")); c != 410 {
			t.Errorf("%v: %d %s", rt, c, b)
		}
	}
	if c, b := rq2(t, l.agent, "POST", "/v1/accounts/legacy/operations", createBody("<html>nueva</html>")); c != 503 || !strings.Contains(b, "writes_disabled") {
		t.Fatalf("%d %s", c, b)
	}
	if fake.Store(kL).Writes() != 0 {
		t.Fatal("hubo escritura")
	}
}

func TestRunModoV01SinCredencialFallaComoV01(t *testing.T) {
	for name, files := range map[string]map[string]string{"ausente": {}, "inválida": {"brevo_api_key": "no-es-clave"}} {
		creds := writeCreds(t, files)
		if _, err := start(t, creds, filepath.Join(shortDir(t), "e.sock"), brevotest.New(t)); err == nil {
			t.Errorf("%s: v0.1 no arrancaba sin credencial válida", name)
		}
	}
}

func TestRunSinCredentialsDirectory(t *testing.T) {
	if _, err := start(t, "", filepath.Join(shortDir(t), "e.sock"), brevotest.New(t)); err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
		t.Fatalf("%v", err)
	}
}

func TestRunSocketOcupadoYObsoleto(t *testing.T) {
	creds := writeCreds(t, map[string]string{"brevo_api_key": kL})
	dir := shortDir(t)
	file := filepath.Join(dir, "no-socket")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(t, creds, file, brevotest.New(t)); err == nil || !strings.Contains(err.Error(), "no es socket") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(file); string(b) != "x" {
		t.Fatal("no debe tocar archivos que no son sockets")
	}
	stale := filepath.Join(dir, "stale.sock")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	l, err := start(t, creds, stale, brevotest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := rq2(t, l.agent, "GET", "/health", nil); c != 200 {
		t.Fatal(c)
	}
}

func TestRunRecuperaOperacionesIndeterminadas(t *testing.T) {
	const agentUID, approverUID = 41001, 42001
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(agentUID, approverUID)}))
	state := t.TempDir()
	st, err := ops.Open(filepath.Join(state, "operations"), ops.Limits{TTL: time.Hour}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.New(ops.Requester{Name: "claude-agent", UID: agentUID}, ops.Payload{V: 1, Kind: ops.Create, AccountID: "acct-a", Alias: "tienda-a", Name: "N", Subject: "S", SenderEmail: "a@b.test", HTML: "<html>hola</html>"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Begin(rec.ID, ops.Approver{Name: "op-admin", UID: approverUID}, rec.PayloadSHA256); err != nil { // «cae» mientras ejecuta
		t.Fatal(err)
	}
	peer := func(c net.Conn) (auth.Cred, error) { return auth.Cred{PID: 1, UID: approverUID, GID: 1}, nil }
	fake := brevotest.New(t)
	l, err := startWith(t, startOpts{creds: creds, fake: fake, state: state, adminGrp: myGroup(t), peer: peer}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if c, b := rq2(t, l.admin, "GET", "/admin/v1/operations/"+rec.ID, nil); c != 200 || jm(t, b)["state"] != "indeterminate" {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := rq2(t, l.admin, "POST", "/admin/v1/operations/"+rec.ID+"/approve", map[string]string{"payloadSHA256": rec.PayloadSHA256}); c != 409 {
		t.Fatalf("no se reintenta: %d", c)
	}
	if fake.TotalCalls() != 0 {
		t.Fatal("no debe tocar Brevo")
	}
}

// El grupo del socket administrativo se aplica de verdad: se usa un grupo SUPLEMENTARIO del
// usuario de prueba (distinto del primario) para comprobar el cambio de propietario de grupo.
func TestRunSocketAdministrativoUsaElGrupoConfigurado(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	gids, err := u.GroupIds()
	if err != nil {
		t.Skip(err)
	}
	var other, otherName string
	for _, g := range gids {
		if g != strconv.Itoa(os.Getgid()) {
			if gr, err := user.LookupGroupId(g); err == nil {
				other, otherName = g, gr.Name
				break
			}
		}
	}
	if other == "" {
		t.Skip("el usuario de prueba no tiene grupos suplementarios")
	}
	creds := writeCreds(t, fullCreds(map[string]string{"policy.json": runPolicy(41001, 42001)}))
	l, err := startWith(t, startOpts{creds: creds, fake: brevotest.New(t), state: t.TempDir(), adminGrp: otherName}, filepath.Join(shortDir(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := strconv.Atoi(other)
	if got := socketGID(t, l.adminSock); got != want {
		t.Fatalf("grupo del socket administrativo %d, quería %d (%s)", got, want, otherName)
	}
	if got := socketGID(t, l.sock); got != os.Getgid() {
		t.Fatalf("el socket del agente conserva el grupo primario: %d", got)
	}
	if fi, _ := os.Stat(l.adminSock); fi.Mode().Perm() != 0660 {
		t.Fatalf("modo %v", fi.Mode().Perm())
	}
}
