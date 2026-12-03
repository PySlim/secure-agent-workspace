// Package pgtest levanta un PostgreSQL de PRUEBA, aislado y efímero, para las pruebas del conector.
// Solo lo importan archivos _test.go: no forma parte de ningún binario.
//
// Aislamiento (todo FICTICIO):
//   - un contenedor propio con nombre único «secex-f3-<pid>-<aleatorio>», publicado SOLO en 127.0.0.1 en un puerto
//     aleatorio (nunca el 5432), con datos en tmpfs, sin volúmenes, límites de memoria/procesos y sin capacidades extra;
//   - no toca, lista ni se conecta a ningún otro contenedor ni base de datos del equipo;
//   - los roles, datos y certificados se crean aquí y se destruyen al terminar;
//   - el usuario administrador (postgres) solo se usa a través de «docker exec» dentro del contenedor (socket local):
//     su contraseña no existe fuera de él y Secure Executor jamás la recibe.
//
// Sin Docker (o con SECEX_PG_TESTS=off) las pruebas que lo usan se omiten; con SECEX_PG_REQUIRE=1 fallan.
package pgtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	DefaultImage = "postgres:16-alpine"
	DB           = "appdb"
	// Roles de prueba (contraseñas FICTICIAS, generadas por ejecución).
	ReadUser   = "secex_ro"
	WriteUser  = "secex_rw_test" // existe solo para comprobar que las lecturas NUNCA lo usan
	DangerUser = "secex_danger"  // rol con privilegios de escritura (debe ser rechazado por el conector)
	WriterUser = "secex_writer"  // rol de ESCRITURA de mínimo privilegio (solo tablas w_*)
)

type Server struct {
	Name       string
	Host       string // 127.0.0.1
	Port       int
	ReadPass   string
	WritePass  string
	DangerPass string
	WriterPass string
	CAPEM      []byte // CA que firmó el certificado del servidor
	OtherCAPEM []byte // otra CA (para probar certificados no confiables)
	SystemID   string // system_identifier del clúster
	Version    string
	baseFP     string
}

var (
	mu      sync.Mutex
	started *Server
	startE  error
	once    sync.Once
	name    string
)

// Run se llama desde TestMain: ejecuta las pruebas y destruye el contenedor.
func Run(m *testing.M) int {
	code := m.Run()
	Stop()
	return code
}

// Stop elimina el contenedor (si existe).
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if name != "" {
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run()
		name = ""
	}
}

func skip(t testing.TB, why string) {
	t.Helper()
	if os.Getenv("SECEX_PG_REQUIRE") == "1" {
		t.Fatalf("PostgreSQL de prueba requerido pero no disponible: %s", why)
	}
	t.Skipf("PostgreSQL de prueba no disponible: %s", why)
}

// Get devuelve el servidor compartido (lo crea la primera vez).
func Get(t testing.TB) *Server {
	t.Helper()
	if os.Getenv("SECEX_PG_TESTS") == "off" {
		skip(t, "SECEX_PG_TESTS=off")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		skip(t, "no hay docker")
	}
	once.Do(func() { started, startE = start() })
	if startE != nil {
		skip(t, startE.Error())
	}
	return started
}

func rnd(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func docker(args ...string) (string, error) {
	cmd := exec.Command("docker", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("docker %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func start() (*Server, error) {
	image := os.Getenv("SECEX_PG_IMAGE")
	if image == "" {
		image = DefaultImage
	}
	if out, err := docker("image", "inspect", "--format", "{{.Id}}", image); err != nil || out == "" {
		return nil, fmt.Errorf("la imagen %s no está disponible localmente (no se descarga nada)", image)
	}
	ca, otherCA, certPEM, keyPEM, err := certs()
	if err != nil {
		return nil, err
	}
	s := &Server{Host: "127.0.0.1", ReadPass: "ro-" + rnd(8), WritePass: "rw-" + rnd(8), DangerPass: "dg-" + rnd(8), WriterPass: "wr-" + rnd(8), CAPEM: ca, OtherCAPEM: otherCA}
	mu.Lock()
	name = fmt.Sprintf("secex-f3-%d-%s", os.Getpid(), rnd(4))
	s.Name = name
	mu.Unlock()
	script := `mkdir -p /tls && printf '%s' "$SECEX_CERT" > /tls/server.crt && printf '%s' "$SECEX_KEY" > /tls/server.key &&
chown postgres:postgres /tls/* && chmod 600 /tls/server.key &&
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c listen_addresses=* -c fsync=off -c max_connections=60`
	args := []string{"run", "-d", "--name", s.Name, "--label", "secex-test=f3",
		"-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data:rw,mode=1777,size=256m",
		"--memory", "768m", "--pids-limit", "300", "--security-opt", "no-new-privileges",
		"--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
		"-e", "POSTGRES_PASSWORD=" + rnd(12), "-e", "SECEX_CERT=" + string(certPEM), "-e", "SECEX_KEY=" + string(keyPEM),
		"--entrypoint", "sh", image, "-c", script}
	if _, err := docker(args...); err != nil {
		return nil, err
	}
	// puerto publicado
	out, err := docker("port", s.Name, "5432/tcp")
	if err != nil {
		return nil, err
	}
	_, p, err := net.SplitHostPort(strings.Split(out, "\n")[0])
	if err != nil {
		return nil, fmt.Errorf("puerto no interpretable: %q", out)
	}
	fmt.Sscanf(p, "%d", &s.Port)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := docker("exec", s.Name, "pg_isready", "-U", "postgres", "-d", "postgres"); err == nil {
			// la imagen reinicia el servidor tras initdb: se exige estabilidad
			time.Sleep(700 * time.Millisecond)
			if _, err := docker("exec", s.Name, "pg_isready", "-U", "postgres", "-d", "postgres"); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := docker("logs", "--tail", "20", s.Name)
			return nil, fmt.Errorf("PostgreSQL no arrancó: %s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err := s.setup(); err != nil {
		return nil, err
	}
	return s, nil
}

// Admin ejecuta SQL como administrador DENTRO del contenedor (socket local). Devuelve la salida (-At).
func (s *Server) Admin(sql string) (string, error) { return s.AdminDB(DB, sql) }

func (s *Server) AdminDB(db, sql string) (string, error) {
	cmd := exec.Command("docker", "exec", "-i", s.Name, "psql", "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1", "-At", "-q")
	cmd.Stdin = strings.NewReader(sql)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("psql: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// MustAdmin falla la prueba si el SQL administrativo falla.
func (s *Server) MustAdmin(t testing.TB, sql string) string {
	t.Helper()
	o, err := s.Admin(sql)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (s *Server) setup() error {
	if _, err := s.AdminDB("postgres", "CREATE DATABASE "+DB+";"); err != nil {
		return err
	}
	sql := fmt.Sprintf(`
CREATE ROLE %[1]s LOGIN PASSWORD '%[2]s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE %[3]s LOGIN PASSWORD '%[4]s' NOSUPERUSER;
CREATE ROLE %[5]s LOGIN PASSWORD '%[6]s' NOSUPERUSER;
REVOKE ALL ON DATABASE %[7]s FROM PUBLIC;
GRANT CONNECT ON DATABASE %[7]s TO %[1]s, %[3]s, %[5]s;
CREATE SCHEMA app; CREATE SCHEMA secreto; CREATE SCHEMA otro;
CREATE TABLE public.clientes (
  id integer PRIMARY KEY, nombre text NOT NULL, email text, saldo numeric, activo boolean,
  creado timestamptz, nacimiento date, notas text, foto bytea, meta jsonb, tags text[]);
INSERT INTO public.clientes VALUES
 (1,'Ana','ana@example.invalid',1234.50,true,'2026-01-02 03:04:05+00','1990-05-06','nota larga ñ 日本','\xdeadbeef','{"a":1,"b":[1,2]}','{x,y}'),
 (2,'Beto',NULL,NULL,false,NULL,NULL,NULL,NULL,NULL,NULL),
 (3,'Carla','carla@example.invalid',0.10,true,'2026-02-03 00:00:00+00','1985-12-31',repeat('z',2000),'\x00ff','{}','{}'),
 (4,'Dani','dani@example.invalid',12345678901234567890.12,NULL,'2026-03-04 12:00:00+05','2000-02-29','','\x','null','{}');
CREATE TABLE public.pedidos (id serial PRIMARY KEY, cliente_id integer REFERENCES public.clientes(id), total numeric(10,2), estado text);
INSERT INTO public.pedidos(cliente_id,total,estado) VALUES (1,100.00,'nuevo'),(1,250.75,'pagado'),(3,10.00,'nuevo');
CREATE TABLE public.grande AS SELECT g AS id, repeat('x', 200) AS relleno FROM generate_series(1, 5000) g;
CREATE TABLE public.bitacora (id serial PRIMARY KEY, msg text);
CREATE VIEW public.clientes_activos AS SELECT id, nombre FROM public.clientes WHERE activo;
CREATE TABLE app.productos (id integer PRIMARY KEY, nombre text, precio numeric(8,2));
INSERT INTO app.productos VALUES (1,'Lápiz',1.25),(2,'Cuaderno',3.50);
CREATE TABLE secreto.credenciales (usuario text, hash text);
INSERT INTO secreto.credenciales VALUES ('admin','HASH-FICTICIO-NO-DEBE-VERSE');
CREATE TABLE otro.datos (id int, v text); INSERT INTO otro.datos VALUES (1,'otro esquema');
CREATE SEQUENCE public.seq_prueba;
-- función con EFECTOS: escribe en la bitácora (VOLATILE)
CREATE FUNCTION public.f_efecto() RETURNS int LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.bitacora(msg) VALUES ('efecto'); RETURN 1; END $f$;
-- función SECURITY DEFINER (se ejecuta con los privilegios de su dueño, el administrador): solo la transacción de SOLO LECTURA la contiene
CREATE TABLE public.bitacora_prueba (id serial PRIMARY KEY, msg text);
CREATE FUNCTION public.f_definer() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS $f$ BEGIN INSERT INTO public.bitacora_prueba(msg) VALUES ('definer'); RETURN 1; END $f$;
GRANT USAGE ON SCHEMA public, app TO %[1]s;
GRANT SELECT ON public.clientes, public.pedidos, public.grande, public.clientes_activos, public.bitacora, app.productos TO %[1]s;
GRANT USAGE ON SCHEMA public, app, secreto TO %[5]s;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.clientes TO %[5]s;
GRANT USAGE ON SCHEMA public, app TO %[3]s;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %[3]s;
ALTER ROLE %[1]s SET statement_timeout = 0;
-- ===== F4: escrituras estructuradas (todo ficticio) =====
CREATE ROLE %[8]s LOGIN PASSWORD '%[9]s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE %[7]s TO %[8]s;
GRANT USAGE ON SCHEMA public, app TO %[8]s;
CREATE TABLE public.w_items (id integer PRIMARY KEY, nombre text, cantidad integer, version integer NOT NULL DEFAULT 0, notas text, secreto_token text, creado timestamptz DEFAULT now());
INSERT INTO public.w_items (id, nombre, cantidad, notas, secreto_token) VALUES (1,'uno',10,'n1','tok-1'),(2,'dos',20,NULL,'tok-2'),(3,'tres',30,'n3','tok-3'),(4,'cuatro',40,'n4','tok-4'),(5,'cinco',50,'n5','tok-5');
CREATE TABLE public.w_log (id serial PRIMARY KEY, msg text);
CREATE TABLE public.w_trig (id integer PRIMARY KEY, v text);
CREATE FUNCTION public.w_trig_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN INSERT INTO public.w_log(msg) VALUES (TG_OP); RETURN COALESCE(NEW, OLD); END $f$;
CREATE TRIGGER w_trig_t AFTER INSERT OR UPDATE OR DELETE ON public.w_trig FOR EACH ROW EXECUTE FUNCTION public.w_trig_fn();
INSERT INTO public.w_trig VALUES (1,'a'),(2,'b');
DELETE FROM public.w_log;
CREATE TABLE public.w_nopk (a integer, b text);
CREATE TABLE public.w_rules (id integer PRIMARY KEY, v text);
CREATE RULE w_rules_r AS ON UPDATE TO public.w_rules DO ALSO INSERT INTO public.w_log(msg) VALUES ('rule');
INSERT INTO public.w_rules VALUES (1,'x');
CREATE VIEW public.w_view AS SELECT id, nombre FROM public.w_items;
CREATE TABLE public.w_gen (id integer PRIMARY KEY, a integer, b integer GENERATED ALWAYS AS (a * 2) STORED, ident integer GENERATED ALWAYS AS IDENTITY);
CREATE TABLE public.w_compuesta (a integer, b integer, v text, PRIMARY KEY (a, b));
INSERT INTO public.w_compuesta VALUES (1,1,'x'),(1,2,'y'),(2,1,'z');
CREATE TABLE public.w_denegada (id integer PRIMARY KEY, v text);
INSERT INTO public.w_denegada VALUES (1,'protegida');
CREATE TABLE app.w_app (id integer PRIMARY KEY, v text);
INSERT INTO app.w_app VALUES (1,'app');
CREATE TABLE otro.w_otro (id integer PRIMARY KEY, v text);
INSERT INTO otro.w_otro VALUES (1,'otro');
GRANT SELECT, INSERT, UPDATE, DELETE ON public.w_items, public.w_log, public.w_trig, public.w_nopk, public.w_rules, public.w_gen, public.w_compuesta, app.w_app TO %[8]s;
GRANT USAGE ON SEQUENCE public.w_log_id_seq TO %[8]s;
GRANT SELECT ON public.w_denegada, public.w_view TO %[8]s;
GRANT USAGE ON SCHEMA otro TO %[8]s;
GRANT SELECT, INSERT, UPDATE, DELETE ON otro.w_otro TO %[8]s;
`, ReadUser, s.ReadPass, WriteUser, s.WritePass, DangerUser, s.DangerPass, DB, WriterUser, s.WriterPass)
	if _, err := s.Admin(sql); err != nil {
		return err
	}
	var err error
	if s.SystemID, err = s.Admin("SELECT system_identifier FROM pg_control_system();"); err != nil {
		return err
	}
	if s.Version, err = s.Admin("SHOW server_version_num;"); err != nil {
		return err
	}
	time.Sleep(1500 * time.Millisecond) // deja que las estadísticas de la preparación se vuelquen
	fp, err := s.fingerprint()
	if err != nil {
		return err
	}
	s.baseFP = fp
	return nil
}

// fingerprint resume el CONTENIDO de todas las tablas de usuario, el estado de las secuencias y los contadores
// de inserciones/actualizaciones/borrados: cualquier escritura (incluso revertida no cuenta; una confirmada sí) lo cambia.
func (s *Server) fingerprint() (string, error) {
	return s.Admin(`SELECT md5(
  (SELECT string_agg(md5(t::text), '' ORDER BY t::text) FROM public.clientes t) || '|' ||
  (SELECT string_agg(md5(t::text), '' ORDER BY t::text) FROM public.pedidos t) || '|' ||
  (SELECT md5(string_agg(t::text, '' ORDER BY t.id)) FROM public.grande t) || '|' ||
  coalesce((SELECT string_agg(md5(t::text), '' ORDER BY t::text) FROM public.bitacora t), '') || '|' ||
  (SELECT string_agg(md5(t::text), '' ORDER BY t::text) FROM app.productos t) || '|' ||
  (SELECT string_agg(md5(t::text), '' ORDER BY t::text) FROM secreto.credenciales t) || '|' ||
  (SELECT last_value::text || is_called::text FROM public.seq_prueba) || '|' ||
  (SELECT last_value::text || is_called::text FROM public.pedidos_id_seq) || '|' ||
  (SELECT coalesce(sum(n_tup_ins+n_tup_upd+n_tup_del),0)::text FROM pg_stat_user_tables WHERE relname <> 'bitacora_prueba' AND relname !~ '^w_')
 );`)
}

// BaseFingerprint es la huella al terminar la preparación (antes de cualquier prueba).
func (s *Server) BaseFingerprint() string { return s.baseFP }

// Fingerprint calcula la huella actual (espera a que se vuelquen las estadísticas pendientes).
func (s *Server) Fingerprint(t testing.TB) string {
	t.Helper()
	time.Sleep(1500 * time.Millisecond)
	fp, err := s.fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// ---------- certificados ----------

func certs() (caPEM, otherCAPEM, certPEM, keyPEM []byte, err error) {
	newCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, nil, err
		}
		t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if err != nil {
			return nil, nil, nil, err
		}
		c, _ := x509.ParseCertificate(der)
		return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
	}
	ca, caKey, caPEM, err := newCA("secex-test-ca-ficticia")
	if err != nil {
		return
	}
	_, _, otherCAPEM, err = newCA("secex-test-otra-ca-ficticia")
	if err != nil {
		return
	}
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	st := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano() + 1), Subject: pkix.Name{CommonName: "secex-test-pg"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"db.example.invalid"}} // sin «localhost»: permite probar el nombre equivocado
	der, err := x509.CreateCertificate(rand.Reader, st, ca, &sk.PublicKey, caKey)
	if err != nil {
		return
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalECPrivateKey(sk)
	if err != nil {
		return
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	return
}

// ---------- proxy TCP para simular fallos de red en puntos concretos (solo con TLS deshabilitado en la conexión de prueba) ----------

// Action es lo que el proxy hace con un fragmento cliente→servidor.
type Action int

const (
	Forward Action = iota
	// DropAndClose descarta el fragmento y corta AMBOS lados (el servidor nunca lo recibe: la transacción se revierte).
	DropAndClose
	// ForwardThenCut reenvía el fragmento al servidor, deja que lo procese y corta al CLIENTE sin entregarle la respuesta
	// (el servidor SÍ lo aplicó; el cliente solo ve una conexión rota: resultado incierto).
	ForwardThenCut
)

// Proxy reenvía TCP a 127.0.0.1:<puerto del PostgreSQL de prueba> y aplica Rule a cada fragmento cliente→servidor.
type Proxy struct {
	Port int
	ln   net.Listener
	Rule func(chunk []byte) Action
	mu   sync.Mutex
	Seen []string // primeros bytes imprimibles de los fragmentos vistos (para diagnóstico)
}

// NewProxy abre un proxy en un puerto aleatorio de 127.0.0.1. Se cierra con Close.
func (s *Server) NewProxy(rule func([]byte) Action) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{Port: ln.Addr().(*net.TCPAddr).Port, ln: ln, Rule: rule}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c, fmt.Sprintf("127.0.0.1:%d", s.Port))
		}
	}()
	return p, nil
}

func (p *Proxy) Close() { _ = p.ln.Close() }

func (p *Proxy) handle(cli net.Conn, target string) {
	srv, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		cli.Close()
		return
	}
	var muted atomic.Bool
	go func() { // servidor → cliente
		buf := make([]byte, 32<<10)
		for {
			n, err := srv.Read(buf)
			if n > 0 && !muted.Load() { // tras ForwardThenCut el cliente NO recibe la respuesta
				if _, werr := cli.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				cli.Close()
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for { // cliente → servidor
		n, err := cli.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			a := Forward
			if p.Rule != nil {
				a = p.Rule(chunk)
			}
			switch a {
			case DropAndClose:
				cli.Close()
				srv.Close()
				return
			case ForwardThenCut:
				muted.Store(true)
				_, _ = srv.Write(chunk)
				time.Sleep(400 * time.Millisecond) // el servidor procesa antes de que se corte
				cli.Close()
				srv.Close()
				return
			}
			if _, werr := srv.Write(chunk); werr != nil {
				cli.Close()
				return
			}
		}
		if err != nil {
			srv.Close()
			return
		}
	}
}

// ContainsQuery informa si el fragmento contiene un mensaje de consulta simple/extendida con ese texto (sin distinguir mayúsculas).
func ContainsQuery(chunk []byte, text string) bool {
	return bytes.Contains(bytes.ToLower(chunk), []byte(strings.ToLower(text)))
}

// IsCommit informa si el fragmento es EXACTAMENTE el mensaje de consulta simple «commit» (como lo envía pgx).
func IsCommit(chunk []byte) bool {
	return bytes.Equal(bytes.ToLower(chunk), []byte("q\x00\x00\x00\x0bcommit\x00"))
}
