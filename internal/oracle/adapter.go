package oracle

// ADAPTADOR DE SEGURIDAD DE go-ora (F5-D). Todo lo que la validación real de F5-B/F5-C demostró necesario vive aquí:
//
//   - FAST LOGIN=false siempre: con el valor por defecto del controlador la 2.ª conexión de un proceso falla (EOF).
//   - TLS: con TCPS el adaptador construye SU PROPIO tls.Config (RootCAs fijas, ServerName = host del catálogo,
//     MinVersion TLS 1.2, sin InsecureSkipVerify) y el DSN lleva SSL=true y SSL VERIFY=true. El controlador por sí solo
//     con «SSL VERIFY=false» acepta cualquier CA (hallazgo F5-C): por eso hay una COMPROBACIÓN FINAL (assertSecure)
//     que se niega a conectar si lo que se va a entregar al controlador degrada las garantías.
//   - Wallet: solo por referencia protegida; permisos validados antes (el controlador no los valida); contraseña del
//     wallet solo en el DSN interno.
//   - El DSN contiene secretos: vive únicamente en esta pila, nunca se registra ni se devuelve y ningún error que sale de
//     este paquete reproduce texto del controlador (se clasifica y se sustituye por texto fijo).
//   - Prohibido: TRACE FILE/DIR, DBA PRIVILEGE, AUTH TYPE, OS USER/PASS, ENCRYPTION/DATA INTEGRITY fuera de lo previsto.
//
// El objeto de conexión NO es una frontera de seguridad frente a procesos privilegiados del mismo host: quien pueda leer
// la memoria del servicio o el directorio de credenciales puede obtener la contraseña.

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	go_ora "github.com/sijms/go-ora/v3"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

// ErrInsecureConfig lo devuelve assertSecure: la configuración final degradaría TCPS o la verificación del servidor.
var ErrInsecureConfig = errors.New("insecure_oracle_config")

// dialPlan es todo lo necesario para abrir una conexión; contiene secretos (no se imprime ni se serializa).
type dialPlan struct {
	host       string
	port       int
	service    string
	sid        string
	user       string
	pass       string
	plain      bool // TCP sin TLS (solo bucle local + dev, validado por el catálogo)
	tlsCfg     *tls.Config
	wallet     string // ruta del directorio de wallet ya validado
	release    func() // elimina el directorio temporal del wallet (nil si no hay)
	walletPass string
	timeoutSec int // lectura del socket (cota para que ninguna espera interna sea infinita)
}

func (d dialPlan) String() string   { return "[plan de conexión Oracle]" }
func (d dialPlan) GoString() string { return "[plan de conexión Oracle]" }

// dsn construye la URL del controlador. Se construye a mano (no con BuildUrl) para que una contraseña de wallet con comas no se
// parta en varios valores.
func (d dialPlan) dsn() string {
	q := url.Values{}
	q.Set("FAST LOGIN", "false") // OBLIGATORIO (F5-B)
	// CONNECT TIMEOUT solo acota el dial TCP; la apertura completa la acota exec con connectTimeout
	q.Set("CONNECT TIMEOUT", strconv.Itoa(int(connectTimeout/time.Second)))
	// Las fechas DATE/TIMESTAMP no llevan zona: sin esto el controlador las etiqueta con la zona del SERVIDOR (deducida de SYSTIMESTAMP) y
	// la representación dependería del reloj del servidor. Con UTC fijo, «zona distinta de UTC» identifica sin ambigüedad un TIMESTAMP WITH TIME ZONE.
	q.Set("SERVER LOCATION", "UTC")
	q.Set("PROGRAM", "secure-executor") // no se envía la ruta del ejecutable al servidor
	q.Set("TIMEOUT", strconv.Itoa(d.timeoutSec))
	if d.sid != "" {
		q.Set("SID", d.sid)
	}
	if !d.plain {
		q.Set("SSL", "true")
		q.Set("SSL VERIFY", "true")
	}
	if d.wallet != "" {
		q.Set("WALLET", d.wallet)
		if d.walletPass != "" {
			q.Set("WALLET PASSWORD", d.walletPass)
		}
	}
	u := url.URL{Scheme: "oracle", User: url.UserPassword(d.user, d.pass), Host: net.JoinHostPort(d.host, strconv.Itoa(d.port)), Path: "/" + d.service, RawQuery: q.Encode()}
	return u.String()
}

// assertSecure es la COMPROBACIÓN FINAL: analiza lo que se va a entregar al controlador y se niega a conectar si degrada garantías.
// Defiende frente a ediciones accidentales de dsn()/tlsConfig (una mutación que introduzca SSL VERIFY=false, FAST LOGIN=true,
// InsecureSkipVerify, un TLS < 1.2 o claves prohibidas es rechazada aquí y por las pruebas).
func assertSecure(dsn string, cfg *tls.Config, plain bool) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return ErrInsecureConfig
	}
	q := u.Query()
	get := func(k string) string { return strings.ToLower(q.Get(k)) }
	if get("FAST LOGIN") != "false" {
		return ErrInsecureConfig
	}
	for k := range q {
		switch strings.ToUpper(k) {
		case "TRACE FILE", "TRACE DIR", "TRACE FOLDER", "TRACE DIRECTORY", "DBA PRIVILEGE", "AUTH TYPE", "OS USER", "OS PASS", "OS PASSWORD", "OS HASH", "OS PASSHASH",
			"OS PASSWORD HASH", "PROXY USER", "ENCRYPTION", "DATA INTEGRITY", "AUTH SERV", "DOMAIN", "SERVER":
			return ErrInsecureConfig
		}
	}
	if plain {
		if cfg != nil || q.Has("SSL") || q.Has("SSL VERIFY") || q.Has("WALLET") {
			return ErrInsecureConfig
		}
		return nil
	}
	if get("SSL") != "true" || get("SSL VERIFY") != "true" {
		return ErrInsecureConfig
	}
	if q.Has("WALLET") {
		if cfg != nil { // una sola fuente de confianza: o wallet o tls.Config propio
			return ErrInsecureConfig
		}
		return nil
	}
	if cfg == nil || cfg.InsecureSkipVerify || cfg.MinVersion < tls.VersionTLS12 || cfg.VerifyConnection != nil || cfg.VerifyPeerCertificate != nil || cfg.RootCAs == nil || cfg.ServerName == "" {
		return ErrInsecureConfig
	}
	return nil
}

// tlsConfig construye el tls.Config del adaptador para una conexión TCPS (sin wallet).
func (c *Connector) tlsConfig(conn connections.Connection) (*tls.Config, *connector.Failure) {
	var pool *x509.CertPool
	ca, err := c.st.LoadCA(conn)
	switch {
	case err != nil:
		return nil, fail(503, ErrCredential, "la CA de la conexión no está disponible")
	case ca != nil:
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fail(503, ErrCredential, "la CA de la conexión no es un PEM válido")
		}
	default:
		if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
			return nil, fail(503, ErrCredential, "no se pudieron cargar las raíces del sistema")
		}
	}
	cfg := &tls.Config{ServerName: conn.Host, RootCAs: pool, MinVersion: tls.VersionTLS12, Time: c.now}
	if conn.TLS.ClientCertRef != "" { // mTLS
		cp, e1 := c.st.LoadPEM(conn.TLS.ClientCertRef)
		kp, e2 := c.st.LoadPEM(conn.TLS.ClientKeyRef)
		if e1 != nil || e2 != nil {
			return nil, fail(503, ErrCredential, "el certificado de cliente de la conexión no está disponible")
		}
		pair, e := tls.X509KeyPair(cp, kp)
		for i := range kp {
			kp[i] = 0
		}
		if e != nil {
			return nil, fail(503, ErrCredential, "el certificado o la clave de cliente no son válidos")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// plan reúne y valida todo lo necesario para conectar con la credencial de LECTURA.
func (c *Connector) plan(conn connections.Connection, key connector.Secret, lim connections.Limits) (dialPlan, *tls.Config, *connector.Failure) {
	pw, err := key()
	if err != nil || pw == "" {
		return dialPlan{}, nil, fail(503, ErrCredential, "la credencial de la conexión no está disponible")
	}
	c.red.Add(pw)
	p := dialPlan{host: conn.Host, port: conn.Port, service: conn.ServiceName, user: conn.Read.User, pass: pw,
		timeoutSec: (lim.StatementTimeoutMs+999)/1000 + 5}
	if conn.SID != "" {
		p.sid = conn.SID
		p.service = ""
	}
	switch conn.TLS.Mode {
	case connections.TLSDisable:
		// solo bucle local + dev (lo impone el catálogo); se vuelve a comprobar aquí
		ip := net.ParseIP(conn.Host)
		if !(strings.EqualFold(conn.Host, "localhost") || ip != nil && ip.IsLoopback()) || conn.Environment != connections.EnvDev {
			return dialPlan{}, nil, fail(500, "internal_error", "configuración TLS no válida")
		}
		p.plain = true
		return p, nil, nil
	case connections.TLSTCPS:
	default:
		return dialPlan{}, nil, fail(500, "internal_error", "configuración TLS no válida")
	}
	if conn.TLS.WalletRef != "" {
		dir, rel, err := c.st.WalletPath(conn.TLS.WalletRef)
		switch {
		case errors.Is(err, connections.ErrWalletInsecure):
			return dialPlan{}, nil, fail(503, ErrWalletInsecure, "el wallet de la conexión tiene permisos o contenido no seguros")
		case err != nil:
			return dialPlan{}, nil, fail(503, ErrCredential, "el wallet de la conexión no está disponible")
		}
		p.wallet, p.release = dir, rel
		if conn.TLS.WalletPassRef != "" {
			s, err := c.st.LoadNamed(conn.TLS.WalletPassRef)
			if err != nil {
				rel()
				return dialPlan{}, nil, fail(503, ErrCredential, "la contraseña del wallet no está disponible")
			}
			p.walletPass = string(s.Bytes())
			s.Zero()
		}
		return p, nil, nil
	}
	cfg, f := c.tlsConfig(conn)
	if f != nil {
		return dialPlan{}, nil, f
	}
	p.tlsCfg = cfg
	return p, cfg, nil
}

// open abre un *sql.DB de UNA conexión (cada petición abre la suya: nada de estado de sesión compartido).
func (c *Connector) open(p dialPlan, cfg *tls.Config) (*sql.DB, *connector.Failure) {
	dsn := p.dsn()
	if err := assertSecure(dsn, cfg, p.plain); err != nil {
		return nil, fail(500, "insecure_config", "la configuración de la conexión degradaría las garantías de seguridad; no se conecta")
	}
	oc, ok := go_ora.NewConnector(dsn).(*go_ora.OracleConnector)
	if !ok {
		return nil, fail(500, "internal_error", "controlador Oracle no disponible")
	}
	if cfg != nil {
		oc.WithTLSConfig(cfg)
	}
	db := sql.OpenDB(oc)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	db.SetConnMaxLifetime(time.Minute)
	return db, nil
}
