// Package connections define el CATÁLOGO MULTICONEXIÓN (connections.json) de Secure Executor v0.3:
// destinos de bases de datos (PostgreSQL y Oracle) que el servicio podrá usar en fases posteriores.
//
// F2 solo INTERPRETA y VALIDA configuración: no abre sockets, no incluye drivers y no entrega
// credenciales a nadie. El catálogo es independiente de accounts.json (que no cambia) para que un
// binario v0.2.0 siga cargando su configuración sin tocarla (rollback seguro).
//
// Principios (decisiones D3, D6, D7, D11, D16 del PO):
//   - SIN SECRETOS: solo contiene usuarios técnicos y NOMBRES de credencial; las contraseñas
//     viven fuera (LoadCredential), nunca en este archivo, en repositorios ni en variables de entorno.
//   - Alias explícito: no existe conexión «por defecto».
//   - Producción deshabilitada por defecto; habilitarla exige un reconocimiento explícito.
//   - Sin credencial de escritura no existe capacidad de escritura.
//   - Lectura y escritura usan credenciales (y usuarios) distintos.
//   - Dos conexiones no pueden apuntar al mismo destino físico.
//   - Los límites solo pueden ser más estrictos que los topes duros del código.
//   - Los errores nunca repiten valores del archivo (salvo alias/id truncados), para no filtrar
//     un secreto escrito por error en cualquier campo.
package connections

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"regexp"
	"strings"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/config"
)

const (
	CatalogCredential = "connections.json"
	SchemaVersion     = 1
	MaxCatalogBytes   = 128 << 10
	MaxConnections    = 64
)

// Motores y ambientes admitidos.
const (
	Postgres = "postgresql"
	Oracle   = "oracle"
	// AWS: llamadas a la AWS CLI con un rol IAM asumido (internal/awscli). No es una base de datos: sin host,
	// puerto, TLS ni esquemas; la credencial es la clave de acceso de un usuario IAM que solo asume roles.
	AWS = "aws"

	EnvDev     = "dev"
	EnvQA      = "qa"
	EnvStaging = "staging"
	EnvProd    = "prod"
)

// Limits son los límites operativos de una conexión.
type Limits struct {
	MaxRows            int // filas devueltas por una lectura
	MaxBytes           int // tamaño del resultado
	StatementTimeoutMs int // tiempo máximo de ejecución
	LockTimeoutMs      int // espera máxima por bloqueos
	MaxRowsChanged     int // filas modificadas por operación (escritura futura)
}

// Caps son los TOPES DUROS (límites iniciales aprobados para diseño y pruebas; no son una garantía
// de seguridad ni una autorización de escrituras). La configuración ordinaria solo puede reducirlos.
var Caps = Limits{MaxRows: 500, MaxBytes: 1 << 20, StatementTimeoutMs: 10000, LockTimeoutMs: 2000, MaxRowsChanged: 100}

// AWSCallTimeoutCapMs is the hard cap of statement_timeout_ms on an aws connection, and AWSCallTimeoutMs its default.
// One AWS call starts the AWS CLI, assumes the connection's role and makes the call, all through the egress proxy:
// the 10 s that bound an SQL statement left legitimate calls (ssm send-command) timed out and their result unknown.
const (
	AWSCallTimeoutCapMs = 60000
	AWSCallTimeoutMs    = 30000
)

// Credential es la referencia a un acceso técnico: el usuario y el NOMBRE de la credencial protegida
// (no su valor).
type Credential struct {
	User   string
	Secret string
}

// TLS es la política de transporte de una conexión.
//
// PostgreSQL: Mode TLSVerifyFull (por defecto) o TLSDisable. Oracle: Mode TLSTCPS (por defecto) o TLSDisable;
// la confianza viene de EXACTAMENTE una fuente: CARef (PEM) o Wallet (directorio protegido); sin ninguna se
// usan las raíces del sistema. ClientCertRef/ClientKeyRef (PEM) son el certificado de cliente para mTLS.
type TLS struct {
	Mode          string // TLSVerifyFull | TLSTCPS (por defecto según motor) o TLSDisable (solo bucle local, desarrollo)
	CARef         string // nombre de la credencial con la CA (PEM); vacío = raíces del sistema
	ClientCertRef string // Oracle: certificado de cliente (PEM) para mTLS
	ClientKeyRef  string // Oracle: clave privada del certificado de cliente (PEM)
	WalletRef     string // Oracle: NOMBRE de un directorio protegido (cwallet.sso / ewallet.p12) dentro del directorio de credenciales
	WalletPassRef string // Oracle: credencial con la contraseña del wallet .p12
}

const (
	TLSVerifyFull = "verify-full"
	// TLSTCPS: Oracle sobre TLS con verificación de CA y de nombre (por defecto en Oracle).
	TLSTCPS = "tcps"
	// TLSDisable: SIN cifrado. Solo se admite para un host de bucle local en un ambiente dev, con
	// declaración explícita; nunca se aplica implícitamente ni a conexiones remotas o de producción.
	TLSDisable = "disable"
)

// Connection es una conexión validada.
type Connection struct {
	ID, Alias, Engine, Project, Environment string
	Enabled                                 bool
	Host                                    string
	Port                                    int
	Database                                string // PostgreSQL
	ServiceName, SID                        string // Oracle (exactamente uno)
	Read                                    Credential
	Write                                   *Credential // nil: la conexión es de solo lectura por construcción
	Limits                                  Limits      // efectivos (≤ Caps)
	TLS                                     TLS
	SystemIdentifier                        string      // huella fuerte opcional del servidor (pg_control_system), solo dígitos
	Schemas                                 []string    // esquemas visibles; PostgreSQL: por defecto ["public"]; Oracle: por defecto vacío = solo el esquema del usuario
	PDB, Instance                           string      // Oracle: identidad esperada del destino (CON_NAME / INSTANCE_NAME), opcional
	AWS                                     *AWSConfig  // solo motor aws
	Mail                                    *MailConfig // solo motor mail
}

// AWSConfig es el destino de una conexión aws: cuenta, región y roles. La credencial (Read) es la clave del
// usuario IAM del ejecutor: Read.User = id de la clave de acceso, Read.Secret = nombre de la clave secreta.
type AWSConfig struct {
	Region        string
	AccountID     string
	ReadRoleARN   string
	WriteRoleARN  string   // vacío: sin escrituras; nunca en producción
	AllowedWrites []string // «servicio operación», ordenadas
	// DeployRoleARN: rol con el que se APLICAN los cambios de Terraform aprobados (nivel 2); el plan usa ReadRoleARN.
	// Vacío: sin Terraform. Nunca en producción.
	DeployRoleARN string
}

// AllowsTerraform informa si la conexión admite cambios de Terraform.
func (a *AWSConfig) AllowsTerraform() bool { return a != nil && a.DeployRoleARN != "" }

// AllowsWrite informa si la lista de escrituras permitidas admite la llamada (por nombre o con «*»).
func (a *AWSConfig) AllowsWrite(c awscli.Command) bool {
	return a != nil && a.WriteRoleARN != "" && awscli.WriteAllowed(a.AllowedWrites, c)
}

// CanWrite informa si la conexión puede llegar a escribir (existe credencial de escritura).
// No autoriza nada por sí sola: además hacen falta política, aprobación y ambiente no productivo.
func (c Connection) CanWrite() bool {
	return c.Write != nil || c.AWS != nil && (c.AWS.WriteRoleARN != "" && len(c.AWS.AllowedWrites) > 0 || c.AWS.DeployRoleARN != "")
}

// Target devuelve la identidad física del destino (motor, host, puerto y base/servicio).
func (c Connection) Target() string {
	name := c.Database
	switch {
	case c.ServiceName != "":
		name = "service:" + c.ServiceName
	case c.SID != "":
		name = "sid:" + c.SID
	}
	return fmt.Sprintf("%s|%s|%d|%s", c.Engine, strings.ToLower(c.Host), c.Port, strings.ToLower(name))
}

// Catalog es el conjunto validado de conexiones.
type Catalog struct {
	Version     int
	Present     bool // false: no existe connections.json (comportamiento idéntico a v0.2.x)
	Connections []Connection
}

var (
	schemaRe    = regexp.MustCompile(`^[a-z_][a-z0-9_$]{0,62}$`)
	sysIDRe     = regexp.MustCompile(`^[0-9]{1,20}$`)
	idRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)
	projectRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	secretRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	oraSchemaRe = regexp.MustCompile(`^[A-Z][A-Z0-9_$#]{0,127}$`)
	oraIdentRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_$#]{0,127}$`)
	userRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$#.-]{0,62}$`)
	dbNameRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,62}$`)
	svcNameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,127}$`)
	hostRe      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// reservedSecrets no pueden usarse como referencia de credencial de una conexión.
var fieldNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

var reservedSecrets = map[string]bool{"accounts": true, "policy": true, "connections": true}

type rawCred struct {
	User   string `json:"user"`
	Secret string `json:"secret"`
}

type rawCreds struct {
	Read  *rawCred `json:"read"`
	Write *rawCred `json:"write"`
}

type rawLimits struct {
	MaxRows            *int `json:"max_rows"`
	MaxBytes           *int `json:"max_bytes"`
	StatementTimeoutMs *int `json:"statement_timeout_ms"`
	LockTimeoutMs      *int `json:"lock_timeout_ms"`
	MaxRowsChanged     *int `json:"max_rows_changed"`
}

type rawTLS struct {
	Mode          string `json:"mode"`
	CACredential  string `json:"ca_credential"`
	ClientCert    string `json:"client_cert_credential"`
	ClientKey     string `json:"client_key_credential"`
	Wallet        string `json:"wallet"`
	WalletPassCrd string `json:"wallet_password_credential"`
}

type rawPin struct {
	SystemIdentifier string `json:"system_identifier"`
	PDB              string `json:"pdb"`
	Instance         string `json:"instance"`
}

type rawConn struct {
	TLS         *rawTLS    `json:"tls"`
	Pin         *rawPin    `json:"identity_pin"`
	Schemas     []string   `json:"schemas"`
	ID          string     `json:"id"`
	Alias       string     `json:"alias"`
	Engine      string     `json:"engine"`
	Project     string     `json:"project"`
	Environment string     `json:"environment"`
	Enabled     *bool      `json:"enabled"`
	ProdAck     bool       `json:"prod_acknowledged"`
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	Database    string     `json:"database"`
	ServiceName string     `json:"service_name"`
	SID         string     `json:"sid"`
	Credentials *rawCreds  `json:"credentials"`
	Limits      *rawLimits `json:"limits"`
	AWS         *rawAWS    `json:"aws"`
	Mail        *rawMail   `json:"mail"`
}

type rawAWS struct {
	Region        string   `json:"region"`
	AccountID     string   `json:"account_id"`
	ReadRoleARN   string   `json:"read_role_arn"`
	WriteRoleARN  string   `json:"write_role_arn"`
	AllowedWrites []string `json:"allowed_writes"`
	DeployRoleARN string   `json:"deploy_role_arn"`
}

type rawCatalog struct {
	Version     int       `json:"version"`
	Connections []rawConn `json:"connections"`
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// Parse interpreta y valida un connections.json. No echa los valores de campos sensibles en los errores.
func Parse(data []byte) (*Catalog, error) {
	if len(data) > MaxCatalogBytes {
		return nil, fmt.Errorf("catálogo de conexiones supera %d bytes", MaxCatalogBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawCatalog
	if err := dec.Decode(&raw); err != nil {
		// el error de encoding/json puede citar un valor en tipos erróneos: se reduce a la categoría
		return nil, fmt.Errorf("catálogo de conexiones JSON inválido: %s", jsonErrKind(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("catálogo de conexiones JSON inválido: datos tras el documento")
	}
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if raw.Version != SchemaVersion {
		bad("version %d no soportada (se espera %d)", raw.Version, SchemaVersion)
	}
	if len(raw.Connections) == 0 {
		bad("el catálogo de conexiones no define conexiones")
	}
	if len(raw.Connections) > MaxConnections {
		bad("más de %d conexiones", MaxConnections)
	}
	cat := &Catalog{Version: raw.Version, Present: true}
	ids, aliases, targets, secrets := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	awsKeys := map[string]string{} // referencia de credencial → id de clave (conexiones aws que comparten el usuario IAM)
	for i, r := range raw.Connections {
		w := fmt.Sprintf("conexiones[%d]", i)
		c := Connection{ID: r.ID, Alias: r.Alias, Engine: r.Engine, Project: r.Project, Environment: r.Environment, Host: r.Host, Port: r.Port,
			Database: r.Database, ServiceName: r.ServiceName, SID: r.SID}
		// identificación
		if !idRe.MatchString(r.ID) {
			bad("%s: id %q no válido (formato %s)", w, trunc(r.ID), idRe.String())
		} else if j, dup := ids[r.ID]; dup {
			bad("%s: id %q duplicado (conexiones[%d])", w, r.ID, j)
		}
		ids[r.ID] = i
		if err := config.ValidateAlias(r.Alias); err != nil {
			bad("%s: %v", w, err)
		} else if j, dup := aliases[r.Alias]; dup {
			bad("%s: alias %q duplicado (conexiones[%d])", w, r.Alias, j)
		}
		aliases[r.Alias] = i
		switch r.Engine {
		case Postgres, Oracle, AWS, Mail:
		default:
			bad("%s: motor no válido (postgresql|oracle|aws|mail)", w)
		}
		if !projectRe.MatchString(r.Project) {
			bad("%s: proyecto no válido (formato %s)", w, projectRe.String())
		}
		switch r.Environment {
		case EnvDev, EnvQA, EnvStaging, EnvProd:
		default:
			bad("%s: ambiente no válido (dev|qa|staging|prod)", w)
		}
		// estado: explícito; producción nace deshabilitada y solo se habilita con reconocimiento explícito
		switch {
		case r.Environment == EnvProd:
			c.Enabled = r.Enabled != nil && *r.Enabled
			if c.Enabled && !r.ProdAck {
				bad("%s: una conexión de producción está deshabilitada por defecto; habilitarla exige «prod_acknowledged»: true", w)
			}
		case r.Enabled == nil:
			bad("%s: falta «enabled» (true o false)", w)
		default:
			c.Enabled = *r.Enabled
			if r.ProdAck {
				bad("%s: «prod_acknowledged» solo es válido en conexiones de producción", w)
			}
		}
		// destino
		if r.Mail != nil && r.Engine != Mail {
			bad("%s: el bloque «mail» solo es válido con el motor mail", w)
		}
		if r.Engine == AWS {
			parseAWS(bad, w, r, &c)
		} else {
			if r.AWS != nil {
				bad("%s: el bloque «aws» solo es válido con el motor aws", w)
			}
			if !validHost(r.Host) {
				bad("%s: host no válido (nombre DNS o IP, sin esquema, credenciales ni rutas)", w)
			}
			if r.Port < 1 || r.Port > 65535 {
				bad("%s: puerto fuera de rango (1-65535)", w)
			}
		}
		switch r.Engine {
		case Postgres:
			if !dbNameRe.MatchString(r.Database) {
				bad("%s: «database» obligatoria y con formato válido para postgresql", w)
			}
			if r.ServiceName != "" || r.SID != "" {
				bad("%s: «service_name» y «sid» solo son válidos en oracle", w)
			}
		case Oracle:
			if r.Database != "" {
				bad("%s: oracle usa «service_name» o «sid», no «database»", w)
			}
			if (r.ServiceName == "") == (r.SID == "") {
				bad("%s: oracle exige exactamente uno de «service_name» o «sid»", w)
			}
			if r.ServiceName != "" && !svcNameRe.MatchString(r.ServiceName) || r.SID != "" && !dbNameRe.MatchString(r.SID) {
				bad("%s: «service_name»/«sid» con formato no válido", w)
			}
		}
		if c.Engine == Postgres || c.Engine == Oracle {
			if t := c.Target(); validHost(r.Host) {
				if j, dup := targets[t]; dup {
					bad("%s: apunta al mismo destino físico que conexiones[%d] (motor, host, puerto y base/servicio); cada conexión necesita un destino distinto", w, j)
				}
				targets[t] = i
			}
		}
		if c.Engine == Mail && r.Credentials != nil && r.Credentials.Read != nil && validHost(r.Host) { // varios buzones comparten servidor
			t := c.Target() + strings.ToLower(r.Credentials.Read.User)
			if j, dup := targets[t]; dup {
				bad("%s: apunta al mismo buzón que conexiones[%d]", w, j)
			}
			targets[t] = i
		}
		// credenciales
		if r.Credentials == nil || r.Credentials.Read == nil {
			bad("%s: falta «credentials.read» (usuario y referencia de credencial)", w)
		} else {
			c.Read = Credential{r.Credentials.Read.User, r.Credentials.Read.Secret}
			switch r.Engine {
			case AWS:
				awsCredCheck(bad, w+" credentials.read", c.Read, secrets, awsKeys, i)
			case Mail:
				if !ValidMailUser(c.Read.User) {
					bad("%s credentials.read: el usuario debe ser la dirección de correo del buzón", w)
				}
				secretCheck(bad, w+" credentials.read", c.Read, secrets, i)
			default:
				credCheck(bad, w+" credentials.read", c.Read, secrets, i)
			}
		}
		if r.Credentials != nil && r.Credentials.Write != nil && r.Engine == AWS {
			bad("%s: una conexión aws no usa «credentials.write»: las escrituras usan aws.write_role_arn con la misma clave", w)
		}
		if r.Credentials != nil && r.Credentials.Write != nil && r.Engine == Mail {
			bad("%s: una conexión mail es de solo lectura: no admite «credentials.write»", w)
		}
		if r.Credentials != nil && r.Credentials.Write != nil && r.Engine == Oracle {
			bad("%s: v0.3.0 no admite credencial de escritura en conexiones Oracle (el conector Oracle es de solo lectura)", w)
		}
		if r.Credentials != nil && r.Credentials.Write != nil {
			wc := Credential{r.Credentials.Write.User, r.Credentials.Write.Secret}
			c.Write = &wc
			credCheck(bad, w+" credentials.write", wc, secrets, i)
			if r.Credentials.Read != nil {
				if wc.User == c.Read.User {
					bad("%s: lectura y escritura deben usar usuarios técnicos distintos", w)
				}
			}
			if r.Environment == EnvProd {
				bad("%s: v0.3.0 no admite credencial de escritura en conexiones de producción", w)
			}
		}
		// transporte, huella del destino y esquemas visibles
		c.TLS = TLS{Mode: TLSVerifyFull}
		c.Schemas = []string{"public"}
		if r.Engine == AWS {
			c.TLS, c.Schemas = TLS{}, nil
			if r.TLS != nil || r.Pin != nil || r.Schemas != nil {
				bad("%s: tls, identity_pin y schemas no se aplican al motor aws", w)
			}
		}
		switch r.Engine {
		case Postgres:
			if r.TLS != nil {
				switch r.TLS.Mode {
				case "", TLSVerifyFull:
					c.TLS.CARef = r.TLS.CACredential
					if r.TLS.CACredential != "" && !secretRe.MatchString(r.TLS.CACredential) {
						bad("%s: tls.ca_credential no válida (formato %s; es un NOMBRE de credencial)", w, secretRe.String())
					}
				case TLSDisable:
					c.TLS.Mode = TLSDisable
					if r.TLS.CACredential != "" {
						bad("%s: tls.ca_credential no tiene sentido con tls.mode=disable", w)
					}
					if !loopbackHost(r.Host) {
						bad("%s: tls.mode=disable solo se admite para un host de bucle local (localhost, 127.0.0.0/8, ::1)", w)
					}
					if r.Environment != EnvDev {
						bad("%s: tls.mode=disable solo se admite en el ambiente dev", w)
					}
				default:
					bad("%s: tls.mode no válido (verify-full|disable)", w)
				}
				if r.TLS.ClientCert != "" || r.TLS.ClientKey != "" || r.TLS.Wallet != "" || r.TLS.WalletPassCrd != "" {
					bad("%s: client_cert_credential, client_key_credential, wallet y wallet_password_credential solo se admiten en oracle", w)
				}
			}
			if r.Pin != nil {
				if !sysIDRe.MatchString(r.Pin.SystemIdentifier) {
					bad("%s: identity_pin.system_identifier debe ser numérico", w)
				}
				if r.Pin.PDB != "" || r.Pin.Instance != "" {
					bad("%s: identity_pin.pdb e instance solo se admiten en oracle", w)
				}
				c.SystemIdentifier = r.Pin.SystemIdentifier
			}
			if r.Schemas != nil {
				c.Schemas = nil
				seenSchema := map[string]bool{}
				if len(r.Schemas) == 0 || len(r.Schemas) > 16 {
					bad("%s: schemas debe tener de 1 a 16 esquemas", w)
				}
				for _, sc := range r.Schemas {
					switch {
					case !schemaRe.MatchString(sc) || strings.HasPrefix(sc, "pg_") || sc == "information_schema":
						bad("%s: esquema no válido (minúsculas simples; no se admiten pg_* ni information_schema)", w)
					case seenSchema[sc]:
						bad("%s: esquema repetido", w)
					}
					seenSchema[sc] = true
					c.Schemas = append(c.Schemas, sc)
				}
			}
		case Oracle:
			parseOracleTransport(bad, w, r, &c)
		case Mail:
			parseMail(bad, w, r, &c)
		}
		// límites: solo más estrictos que los topes
		lim, timeoutCap := Caps, Caps.StatementTimeoutMs
		if r.Engine == AWS {
			lim.StatementTimeoutMs, timeoutCap = AWSCallTimeoutMs, AWSCallTimeoutCapMs
		}
		if r.Engine == Mail {
			lim.StatementTimeoutMs, timeoutCap, lim.MaxBytes = MailTimeoutMs, MailTimeoutCapMs, MailMaxBytes
		}
		if r.Limits != nil {
			for _, f := range []struct {
				name string
				in   *int
				cap  int
				dst  *int
			}{
				{"max_rows", r.Limits.MaxRows, Caps.MaxRows, &lim.MaxRows},
				{"max_bytes", r.Limits.MaxBytes, Caps.MaxBytes, &lim.MaxBytes},
				{"statement_timeout_ms", r.Limits.StatementTimeoutMs, timeoutCap, &lim.StatementTimeoutMs},
				{"lock_timeout_ms", r.Limits.LockTimeoutMs, Caps.LockTimeoutMs, &lim.LockTimeoutMs},
				{"max_rows_changed", r.Limits.MaxRowsChanged, Caps.MaxRowsChanged, &lim.MaxRowsChanged},
			} {
				switch {
				case f.in == nil:
				case *f.in < 1:
					bad("%s: límite %s debe ser ≥ 1", w, f.name)
				case *f.in > f.cap:
					bad("%s: límite %s supera el tope duro (%d); la configuración solo puede reducirlo", w, f.name, f.cap)
				default:
					*f.dst = *f.in
				}
			}
		}
		if r.Engine == AWS && r.Limits != nil && (r.Limits.MaxRows != nil || r.Limits.LockTimeoutMs != nil || r.Limits.MaxRowsChanged != nil) {
			bad("%s: el motor aws solo admite los límites max_bytes y statement_timeout_ms", w)
		}
		if r.Engine == Mail && r.Limits != nil && (r.Limits.LockTimeoutMs != nil || r.Limits.MaxRowsChanged != nil) {
			bad("%s: el motor mail solo admite los límites max_rows, max_bytes y statement_timeout_ms", w)
		}
		c.Limits = lim
		cat.Connections = append(cat.Connections, c)
	}
	// una CA, un certificado o un wallet no son credenciales de usuario: pueden compartirse entre conexiones, pero
	// nunca coincidir con una credencial de usuario
	for i, c := range cat.Connections {
		for _, ref := range []string{c.TLS.CARef, c.TLS.ClientCertRef, c.TLS.ClientKeyRef, c.TLS.WalletRef, c.TLS.WalletPassRef} {
			if ref == "" {
				continue
			}
			if j, used := secrets[ref]; used {
				errs = append(errs, fmt.Errorf("conexiones[%d]: una referencia TLS (CA, certificado, clave o wallet) coincide con una credencial de usuario de conexiones[%d]", i, j))
			}
			if reservedSecrets[ref] {
				errs = append(errs, fmt.Errorf("conexiones[%d]: referencia TLS reservada", i))
			}
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("catálogo de conexiones inválido: %w", errors.Join(errs...))
	}
	return cat, nil
}

// parseAWS valida el destino de una conexión aws.
func parseAWS(bad func(string, ...any), w string, r rawConn, c *Connection) {
	if r.Host != "" || r.Port != 0 || r.Database != "" || r.ServiceName != "" || r.SID != "" {
		bad("%s: una conexión aws no usa host, port, database, service_name ni sid", w)
	}
	if r.Credentials != nil && r.Credentials.Read != nil {
		if u := r.Credentials.Read.User; !strings.HasPrefix(u, "AKIA") || !awscli.KeyIDRe.MatchString(u) {
			bad("%s: credentials.read.user debe ser el id de una clave de acceso de largo plazo (AKIA…)", w)
		}
	}
	a := r.AWS
	if a == nil {
		bad("%s: falta el bloque «aws» (region, account_id, read_role_arn)", w)
		return
	}
	cfg := &AWSConfig{Region: a.Region, AccountID: a.AccountID, ReadRoleARN: a.ReadRoleARN, WriteRoleARN: a.WriteRoleARN, DeployRoleARN: a.DeployRoleARN}
	if !awscli.RegionRe.MatchString(a.Region) {
		bad("%s: aws.region no válida (p. ej. us-east-1)", w)
	}
	if !awscli.AccountRe.MatchString(a.AccountID) {
		bad("%s: aws.account_id debe tener 12 dígitos", w)
	}
	role := func(name, arn string) {
		if !awscli.RoleARNRe.MatchString(arn) {
			bad("%s: aws.%s no es el ARN de un rol IAM (arn:aws:iam::CUENTA:role/NOMBRE)", w, name)
		} else if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 && parts[4] != a.AccountID {
			bad("%s: aws.%s pertenece a otra cuenta distinta de account_id", w, name)
		}
	}
	role("read_role_arn", a.ReadRoleARN)
	if a.WriteRoleARN != "" {
		role("write_role_arn", a.WriteRoleARN)
		if a.WriteRoleARN == a.ReadRoleARN {
			bad("%s: lectura y escritura deben usar roles distintos", w)
		}
		if r.Environment == EnvProd {
			bad("%s: una conexión de producción no admite aws.write_role_arn", w)
		}
		if len(a.AllowedWrites) == 0 {
			bad("%s: aws.write_role_arn exige aws.allowed_writes (las operaciones permitidas)", w)
		}
	}
	if a.DeployRoleARN != "" {
		role("deploy_role_arn", a.DeployRoleARN)
		if a.DeployRoleARN == a.ReadRoleARN {
			bad("%s: el rol de despliegue debe ser distinto del de lectura", w)
		}
		if r.Environment == EnvProd {
			bad("%s: una conexión de producción no admite aws.deploy_role_arn (los despliegues a producción van por CI)", w)
		}
	}
	if len(a.AllowedWrites) > 0 && a.WriteRoleARN == "" {
		bad("%s: aws.allowed_writes exige aws.write_role_arn", w)
	}
	if len(a.AllowedWrites) > 64 {
		bad("%s: aws.allowed_writes admite como máximo 64 operaciones", w)
	}
	for _, x := range a.AllowedWrites {
		if err := awscli.ValidWriteName(x); err != nil {
			bad("%s: %v", w, err)
		}
	}
	cfg.AllowedWrites = awscli.SortedWrites(a.AllowedWrites)
	c.AWS = cfg
}

// loopbackHost: localhost, 127.0.0.0/8 o ::1 (literales; sin resolver nombres).
func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func credCheck(bad func(string, ...any), where string, c Credential, seen map[string]int, idx int) {
	if !userRe.MatchString(c.User) {
		bad("%s: usuario técnico no válido (formato %s)", where, userRe.String())
	}
	secretCheck(bad, where, c, seen, idx)
}

// secretCheck valida la REFERENCIA de la credencial: formato, nombres reservados y una sola conexión por credencial.
func secretCheck(bad func(string, ...any), where string, c Credential, seen map[string]int, idx int) {
	switch {
	case !secretRe.MatchString(c.Secret):
		bad("%s: referencia de credencial no válida (formato %s; es un NOMBRE, nunca el valor)", where, secretRe.String())
	case reservedSecrets[c.Secret]:
		bad("%s: referencia de credencial reservada", where)
	default:
		if j, dup := seen[c.Secret]; dup {
			bad("%s: la referencia de credencial ya la usa conexiones[%d]; cada credencial es de una sola conexión y rol (lectura y escritura nunca comparten)", where, j)
		}
		seen[c.Secret] = idx
	}
}

// awsCredCheck: varias conexiones aws pueden compartir la clave del usuario IAM del ejecutor (un rol por proyecto y
// ambiente), siempre con el mismo id de clave; ninguna conexión de otro motor puede usarla.
func awsCredCheck(bad func(string, ...any), where string, c Credential, seen map[string]int, awsKeys map[string]string, idx int) {
	if key, shared := awsKeys[c.Secret]; shared {
		if key != c.User {
			bad("%s: la referencia de credencial la usa otra conexión aws con otro id de clave", where)
		}
		return
	}
	credCheck(bad, where, c, seen, idx)
	awsKeys[c.Secret] = c.User
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n/@\\:?#%") && net.ParseIP(h) == nil {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	return hostRe.MatchString(h)
}

// jsonErrKind resume un error de encoding/json sin citar valores del documento.
func jsonErrKind(err error) string {
	var ute *json.UnmarshalTypeError
	var se *json.SyntaxError
	switch {
	case errors.As(err, &ute):
		return "tipo de dato incorrecto en el campo «" + ute.Field + "»"
	case errors.As(err, &se):
		return fmt.Sprintf("sintaxis incorrecta (posición %d)", se.Offset)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "documento incompleto"
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		// solo se cita el NOMBRE del campo si tiene forma de identificador; si no, podría ser un valor sensible
		name := strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`)
		if !fieldNameRe.MatchString(name) {
			return "campo desconocido"
		}
		return `campo desconocido "` + name + `"`
	}
	return "formato no válido"
}

// ---------- consulta ----------

var (
	ErrUnknown  = errors.New("unknown_connection")
	ErrDisabled = errors.New("connection_disabled")
	ErrBadAlias = errors.New("invalid_alias")
)

// ByAlias busca una conexión por alias EXACTO. No existe conexión «por defecto» ni búsqueda aproximada.
func (c *Catalog) ByAlias(alias string) (Connection, bool) {
	for _, x := range c.Connections {
		if x.Alias == alias {
			return x, true
		}
	}
	return Connection{}, false
}

// Resolve exige alias válido, existente y habilitado.
func (c *Catalog) Resolve(alias string) (Connection, error) {
	if config.ValidateAlias(alias) != nil {
		return Connection{}, ErrBadAlias
	}
	x, ok := c.ByAlias(alias)
	if !ok {
		return Connection{}, ErrUnknown
	}
	if !x.Enabled {
		return x, ErrDisabled
	}
	return x, nil
}

// ByID busca por identificador estable (el que viaja dentro de las operaciones).
func (c *Catalog) ByID(id string) (Connection, bool) {
	for _, x := range c.Connections {
		if x.ID == id {
			return x, true
		}
	}
	return Connection{}, false
}

// CheckAccounts comprueba la coherencia con el catálogo de cuentas Brevo (accounts.json, que no cambia):
// alias disjuntos (un permiso nombra un alias sin ambigüedad) y credenciales no compartidas.
func (c *Catalog) CheckAccounts(accts *config.Catalog) error {
	if c == nil || accts == nil {
		return nil
	}
	var errs []error
	creds := map[string]bool{}
	for _, a := range accts.Accounts {
		creds[a.Credential] = true
	}
	for _, x := range c.Connections {
		if _, ok := accts.ByAlias(x.Alias); ok {
			errs = append(errs, fmt.Errorf("conexión %q: el alias ya pertenece a una cuenta Brevo; los alias de cuentas y conexiones no pueden coincidir", trunc(x.Alias)))
		}
		for _, s := range []string{x.Read.Secret, secretOf(x.Write), x.TLS.CARef, x.TLS.ClientCertRef, x.TLS.ClientKeyRef, x.TLS.WalletRef, x.TLS.WalletPassRef} {
			if s != "" && creds[s] {
				errs = append(errs, fmt.Errorf("conexión %q: una referencia de credencial coincide con la de una cuenta Brevo", trunc(x.Alias)))
			}
		}
	}
	return errors.Join(errs...)
}

func secretOf(c *Credential) string {
	if c == nil {
		return ""
	}
	return c.Secret
}

// Load lee connections.json del directorio de credenciales. Si no existe, devuelve un catálogo vacío
// con Present=false: el servicio se comporta exactamente como v0.2.x.
func Load(dir string) (*Catalog, error) {
	b, err := config.ReadCredentialFile(dir, CatalogCredential, MaxCatalogBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return &Catalog{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer el catálogo de conexiones: %w", err)
	}
	return Parse(b)
}

// parseOracleTransport valida el bloque TLS, la identidad esperada y los esquemas de una conexión Oracle.
//
// Reglas (F5-D): el transporte es TCPS con verificación de CA y de nombre; «disable» solo para bucle local en dev, con
// declaración explícita. La confianza viene de UNA sola fuente (CA en PEM o wallet), nunca de ambas. mTLS exige
// certificado y clave a la vez. La contraseña del wallet solo tiene sentido con wallet.
func parseOracleTransport(bad func(string, ...any), w string, r rawConn, c *Connection) {
	c.TLS = TLS{Mode: TLSTCPS}
	c.Schemas = nil // vacío: solo el esquema del usuario técnico
	if t := r.TLS; t != nil {
		switch t.Mode {
		case "", TLSTCPS:
		case TLSDisable:
			c.TLS.Mode = TLSDisable
			if !loopbackHost(r.Host) {
				bad("%s: tls.mode=disable solo se admite para un host de bucle local (localhost, 127.0.0.0/8, ::1)", w)
			}
			if r.Environment != EnvDev {
				bad("%s: tls.mode=disable solo se admite en el ambiente dev", w)
			}
			if t.CACredential != "" || t.ClientCert != "" || t.ClientKey != "" || t.Wallet != "" || t.WalletPassCrd != "" {
				bad("%s: con tls.mode=disable no puede haber CA, certificados ni wallet", w)
			}
		default:
			bad("%s: tls.mode no válido (tcps|disable)", w)
		}
		for _, f := range []struct{ name, v string }{{"ca_credential", t.CACredential}, {"client_cert_credential", t.ClientCert}, {"client_key_credential", t.ClientKey}, {"wallet", t.Wallet}, {"wallet_password_credential", t.WalletPassCrd}} {
			if f.v != "" && !secretRe.MatchString(f.v) {
				bad("%s: tls.%s no válida (formato %s; es un NOMBRE, nunca el contenido)", w, f.name, secretRe.String())
			}
		}
		if t.Wallet != "" && (t.CACredential != "" || t.ClientCert != "" || t.ClientKey != "") {
			bad("%s: tls.wallet no se combina con ca_credential ni con certificado de cliente PEM (una sola fuente de confianza)", w)
		}
		if (t.ClientCert == "") != (t.ClientKey == "") {
			bad("%s: client_cert_credential y client_key_credential se declaran juntas", w)
		}
		if t.WalletPassCrd != "" && t.Wallet == "" {
			bad("%s: wallet_password_credential exige tls.wallet", w)
		}
		c.TLS.CARef, c.TLS.ClientCertRef, c.TLS.ClientKeyRef, c.TLS.WalletRef, c.TLS.WalletPassRef = t.CACredential, t.ClientCert, t.ClientKey, t.Wallet, t.WalletPassCrd
	}
	if p := r.Pin; p != nil {
		if p.SystemIdentifier != "" {
			bad("%s: identity_pin.system_identifier es de postgresql; en oracle use pdb e instance", w)
		}
		for _, f := range []struct{ name, v string }{{"pdb", p.PDB}, {"instance", p.Instance}} {
			if f.v != "" && !oraIdentRe.MatchString(f.v) {
				bad("%s: identity_pin.%s con formato no válido", w, f.name)
			}
		}
		if p.PDB == "" && p.Instance == "" {
			bad("%s: identity_pin vacío (declare pdb y/o instance)", w)
		}
		c.PDB, c.Instance = strings.ToUpper(p.PDB), strings.ToUpper(p.Instance)
	}
	if r.Schemas != nil {
		seen := map[string]bool{}
		if len(r.Schemas) == 0 || len(r.Schemas) > 16 {
			bad("%s: schemas debe tener de 1 a 16 esquemas", w)
		}
		for _, sc := range r.Schemas {
			switch {
			case !oraSchemaRe.MatchString(sc):
				bad("%s: esquema Oracle no válido (MAYÚSCULAS simples: A-Z, 0-9, _ $ #)", w)
			case oracleSystemSchema(sc):
				bad("%s: no se admiten esquemas del sistema Oracle (SYS, SYSTEM, etc.)", w)
			case seen[sc]:
				bad("%s: esquema repetido", w)
			}
			seen[sc] = true
			c.Schemas = append(c.Schemas, sc)
		}
	}
}

// oracleSystemSchema: esquemas del sistema que nunca se exponen por catálogo.
func oracleSystemSchema(s string) bool {
	switch s {
	case "SYS", "SYSTEM", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "AUDSYS", "XDB", "CTXSYS", "MDSYS", "ORDSYS", "OUTLN", "DBSNMP", "GSMADMIN_INTERNAL", "LBACSYS", "DVSYS", "WMSYS", "PUBLIC":
		return true
	}
	return false
}
