package oracle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/secrets"
)

type pkiCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newPKICA(t *testing.T, cn string) pkiCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return pkiCA{c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf emite un certificado hoja (servidor o cliente) firmado por la CA; devuelve cert PEM, clave PEM y el certificado.
func (ca pkiCA) leaf(t *testing.T, dns string, client bool) (crt, key []byte, c *x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: dns}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour),
		DNSNames: []string{dns}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature}
	if client {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	c, _ = x509.ParseCertificate(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), c
}

func catFor(t *testing.T, dir, tlsBlock string) (*connections.Catalog, *connections.Store, connections.Connection) {
	t.Helper()
	cat, err := connections.Parse([]byte(`{"version":1,"connections":[{"id":"ora-0001","alias":"ora-x","engine":"oracle","project":"prueba","environment":"dev","enabled":true,"host":"db.example.com","port":2484,"service_name":"S",` +
		tlsBlock + `"credentials":{"read":{"user":"APP_RO","secret":"pw-x"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cat.ByAlias("ora-x")
	return cat, connections.NewStore(dir, secrets.Default()), c
}

func TestTLSConfigDelAdaptador(t *testing.T) {
	dir := t.TempDir()
	put := func(n string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caA, caB := newPKICA(t, "CA A"), newPKICA(t, "CA B")
	srvA, _, srvAc := caA.leaf(t, "db.example.com", false)
	_, _, srvBc := caB.leaf(t, "db.example.com", false)
	_, _, srvOther := caA.leaf(t, "otro.example.com", false)
	_ = srvA
	cliCrt, cliKey, _ := caA.leaf(t, "cliente", true)
	put("ca-a", caA.pem)
	put("ca-mala", []byte("no es un pem"))
	put("cli-crt", cliCrt)
	put("cli-key", cliKey)
	put("pw-x", []byte("Ficticia-12345\n"))

	cat, st, conn := catFor(t, dir, `"tls":{"ca_credential":"ca-a"},`)
	c := New(Options{Catalog: cat, Store: st})
	cfg, f := c.tlsConfig(conn)
	if f != nil {
		t.Fatal(f.Text())
	}
	if cfg.InsecureSkipVerify || cfg.MinVersion < tls.VersionTLS12 || cfg.ServerName != "db.example.com" || cfg.VerifyConnection != nil || cfg.VerifyPeerCertificate != nil || cfg.RootCAs == nil {
		t.Fatalf("tls.Config inseguro: %+v", cfg)
	}
	verify := func(leaf *x509.Certificate, name string) error {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: cfg.RootCAs, DNSName: name})
		return err
	}
	if err := verify(srvAc, cfg.ServerName); err != nil {
		t.Errorf("un certificado de la CA configurada con el nombre correcto debe validar: %v", err)
	}
	if verify(srvBc, cfg.ServerName) == nil {
		t.Error("un certificado de OTRA CA no debe validar con las RootCAs del adaptador")
	}
	if verify(srvOther, cfg.ServerName) == nil {
		t.Error("un certificado para otro nombre no debe validar")
	}
	if len(cfg.Certificates) != 0 {
		t.Error("sin mTLS no hay certificado de cliente")
	}
	// mTLS
	_, st2, conn2 := catFor(t, dir, `"tls":{"ca_credential":"ca-a","client_cert_credential":"cli-crt","client_key_credential":"cli-key"},`)
	c2 := New(Options{Catalog: cat, Store: st2})
	cfg2, f := c2.tlsConfig(conn2)
	if f != nil || len(cfg2.Certificates) != 1 {
		t.Fatalf("mTLS: %v", f)
	}
	// CA no válida / ausente / clave que no corresponde
	for name, tb := range map[string]string{"ca inválida": `"tls":{"ca_credential":"ca-mala"},`, "ca ausente": `"tls":{"ca_credential":"ca-no-existe"},`,
		"certificado ausente": `"tls":{"ca_credential":"ca-a","client_cert_credential":"nada","client_key_credential":"cli-key"},`,
		"clave cruzada":       `"tls":{"ca_credential":"ca-a","client_cert_credential":"cli-crt","client_key_credential":"ca-a"},`} {
		_, stx, connx := catFor(t, dir, tb)
		if _, f := New(Options{Catalog: cat, Store: stx}).tlsConfig(connx); f == nil {
			t.Errorf("%s: debía rechazarse", name)
		} else if strings.Contains(f.Text(), "PRIVATE") || strings.Contains(f.Text(), dir) {
			t.Errorf("%s: el error revela material o rutas: %s", name, f.Text())
		}
	}
	// el reloj inyectado llega al tls.Config (certificados caducados en pruebas)
	future := time.Now().Add(400 * 24 * time.Hour)
	c3 := New(Options{Catalog: cat, Store: st, Now: func() time.Time { return future }})
	cfg3, _ := c3.tlsConfig(conn)
	if cfg3.Time == nil || !cfg3.Time().Equal(future) {
		t.Error("el reloj no llega a la configuración TLS")
	}
}

func TestOpenNoConectaConPlanInseguro(t *testing.T) {
	c := New(Options{})
	good := dialPlan{host: "db.example.com", port: 2484, service: "S", user: "u", pass: "p", timeoutSec: 15}
	mkCfg := func(mod func(*tls.Config)) *tls.Config {
		c := &tls.Config{ServerName: "db.example.com", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
		if mod != nil {
			mod(c)
		}
		return c
	}
	okCfg := mkCfg(nil)
	if db, f := c.open(good, okCfg); f != nil || db == nil {
		t.Fatalf("plan correcto rechazado: %v", f)
	} else {
		db.Close()
	}
	for name, mk := range map[string]func() (dialPlan, *tls.Config){
		"InsecureSkipVerify": func() (dialPlan, *tls.Config) {
			return good, mkCfg(func(c *tls.Config) { c.InsecureSkipVerify = true })
		},
		"sin tls.Config": func() (dialPlan, *tls.Config) { return good, nil },
		"TLS 1.0": func() (dialPlan, *tls.Config) {
			return good, mkCfg(func(c *tls.Config) { c.MinVersion = tls.VersionTLS10 })
		},
		"plano con TLS": func() (dialPlan, *tls.Config) { p := good; p.plain = true; return p, okCfg },
	} {
		p, cfg := mk()
		if db, f := c.open(p, cfg); f == nil || f.Tag != "insecure_config" {
			if db != nil {
				db.Close()
			}
			t.Errorf("%s: debía rechazarse con insecure_config (%v)", name, f)
		}
	}
}

func TestReadRechazaSQLSinConectarNiPedirCredencial(t *testing.T) {
	dir := t.TempDir() // SIN credenciales: si llegara a pedirlas, fallaría con credential_unavailable
	cat, st, conn := catFor(t, dir, ``)
	c := New(Options{Catalog: cat, Store: st})
	read := func(sql, args string) *connector.Failure {
		_, f := c.Read(context.Background(), connector.Target{ID: conn.ID}, func() (string, error) { return "", os.ErrNotExist }, connector.ReadRequest{Op: OpQuery, Params: map[string]string{"sql": sql, "args": args}})
		return f
	}
	for sql, tag := range map[string]string{"DELETE FROM t": ErrQueryRejected, "SELECT 1 FROM dual; DROP TABLE t": ErrQueryRejected, "SELECT f(1) FROM dual": ErrQueryRejected, "SELECT a@l FROM t": ErrQueryRejected} {
		if f := read(sql, "[]"); f == nil || f.Tag != tag {
			t.Errorf("%q: %v", sql, f)
		}
	}
	if f := read("SELECT 1 FROM dual WHERE 1 = :1", "[]"); f == nil || f.Tag != ErrBadRequest {
		t.Errorf("parámetros: %v", f)
	}
	if f := read("SELECT 1 FROM dual WHERE 1 = :1", `["a","b"]`); f == nil || f.Tag != ErrBadRequest {
		t.Errorf("sobran parámetros: %v", f)
	}
	if f := read("SELECT 1 FROM dual", `{"x":1}`); f == nil || f.Tag != ErrBadRequest {
		t.Errorf("args no es un arreglo: %v", f)
	}
	// una consulta válida llega a pedir la credencial (que aquí no existe): no hay filtración ni conexión
	if f := read("SELECT 1 FROM dual", "[]"); f == nil || f.Tag != ErrCredential {
		t.Errorf("consulta válida sin credencial: %v", f)
	}
	// max_rows inválido y mayor que el tope
	_, f := c.Read(context.Background(), connector.Target{ID: conn.ID}, func() (string, error) { return "", os.ErrNotExist }, connector.ReadRequest{Op: OpQuery, Params: map[string]string{"sql": "SELECT 1 FROM dual", "args": "[]", "max_rows": "0"}})
	if f == nil || f.Tag != ErrBadRequest {
		t.Errorf("max_rows=0: %v", f)
	}
	for _, op := range []connector.Op{OpTables, OpColumns} {
		_, f := c.Read(context.Background(), connector.Target{ID: conn.ID}, func() (string, error) { return "", os.ErrNotExist }, connector.ReadRequest{Op: op, Params: map[string]string{"schema": "SYS", "table": "SYS.X"}})
		if f == nil || f.Tag != ErrScopeDenied {
			t.Errorf("%s fuera de alcance: %v", op, f)
		}
	}
}
