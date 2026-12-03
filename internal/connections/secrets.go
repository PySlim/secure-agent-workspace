package connections

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/secrets"
)

// MODELO DE REFERENCIAS A CREDENCIALES (F2: preparado, sin uso real).
//
// Cada conexión declara dos referencias (read, write opcional) que son NOMBRES de credencial. El valor
// vive fuera del catálogo: root lo guarda en un archivo 0600 y systemd lo entrega al servicio en
// $CREDENTIALS_DIRECTORY mediante LoadCredential (cambio de unidad/instalador que se DOCUMENTA en
// docs/v0.3.0/10 pero NO se aplica en F2). Este paquete lee ese archivo con las mismas protecciones
// que las claves de Brevo (config.ReadCredentialFile: sin enlaces simbólicos, tamaño acotado, mismo
// archivo durante la apertura).
//
// Garantías de diseño:
//   - No hay ningún método que entregue el valor a un tercero: Load devuelve un *Secret opaco para el
//     conector del servicio (F3) y su String()/GoString()/Format imprimen «[secreto]».
//   - La lectura usa SIEMPRE la credencial de lectura; la de escritura solo se obtiene con Write y
//     únicamente si el catálogo la declara y el ambiente no es producción.
//   - El valor se registra en el depurador (secrets.Redactor): si apareciera en la auditoría, en un
//     registro o en una respuesta, se rechaza/oculta.
//   - Los errores nunca incluyen el valor ni el contenido del archivo.
//   - No se usan variables de entorno ni archivos del proyecto como origen.

// Role distingue la credencial de lectura de la de escritura.
type Role string

const (
	RoleRead  Role = "read"
	RoleWrite Role = "write"
)

const (
	maxSecret = 1024
	maxFile   = 4096

	StatusAvailable         = "available"
	StatusDisabled          = "disabled"
	StatusCredentialMissing = "credential_missing"
	StatusCredentialInvalid = "credential_invalid"
	StatusNoWrite           = "write_not_configured"
)

var (
	ErrCredentialMissing  = errors.New("credential_missing")
	ErrCredentialInvalid  = errors.New("credential_invalid")
	ErrWriteNotConfigured = errors.New("write_not_configured: la conexión no tiene credencial de escritura; no existe capacidad de escritura")
	ErrWriteInProd        = errors.New("write_forbidden_in_prod")
	ErrConnDisabled       = errors.New("connection_disabled")
)

// Secret es un valor secreto opaco. No se imprime ni se serializa.
type Secret struct{ b []byte }

func (s *Secret) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.b
}

// Zero sobrescribe el valor en memoria.
func (s *Secret) Zero() {
	if s == nil {
		return
	}
	for i := range s.b {
		s.b[i] = 0
	}
	s.b = nil
}

func (s *Secret) String() string               { return "[secreto]" }
func (s *Secret) GoString() string             { return "[secreto]" }
func (s *Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte("[secreto]")) }
func (s *Secret) MarshalJSON() ([]byte, error) { return []byte(`"[secreto]"`), nil }
func (s *Secret) MarshalText() ([]byte, error) { return []byte("[secreto]"), nil }

// Store lee las credenciales de las conexiones del directorio de credenciales del servicio.
type Store struct {
	dir string
	red *secrets.Redactor
}

// NewStore crea el lector. red (opcional) registra cada valor leído en el depurador.
func NewStore(credDir string, red *secrets.Redactor) *Store { return &Store{dir: credDir, red: red} }

// Load devuelve el secreto del rol pedido. Aplica las reglas de capacidad:
// conexión deshabilitada → error; escritura sin credencial declarada o en producción → error.
func (s *Store) Load(c Connection, role Role) (*Secret, error) {
	if !c.Enabled {
		return nil, fmt.Errorf("%w", ErrConnDisabled)
	}
	var ref string
	switch role {
	case RoleRead:
		ref = c.Read.Secret
	case RoleWrite:
		if !c.CanWrite() {
			return nil, ErrWriteNotConfigured
		}
		if c.Environment == EnvProd {
			return nil, fmt.Errorf("%w", ErrWriteInProd)
		}
		if c.Engine == AWS {
			ref = c.Read.Secret // misma clave; la escritura la distingue el rol (aws.write_role_arn)
		} else {
			ref = c.Write.Secret
		}
	default:
		return nil, fmt.Errorf("rol de credencial desconocido")
	}
	return s.read(ref)
}

func (s *Store) read(ref string) (*Secret, error) {
	if !secretRe.MatchString(ref) {
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	b, err := config.ReadCredentialFile(s.dir, ref, maxFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w", ErrCredentialMissing)
		}
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	v := strings.TrimRight(string(b), "\r\n")
	for i := range b { // el contenido leído no se conserva
		b[i] = 0
	}
	if v == "" || len(v) > maxSecret || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	s.red.Add(v)
	return &Secret{b: []byte(v)}, nil
}

// maxCA: tamaño máximo de un archivo de CA (PEM).
const maxCA = 64 << 10

// LoadCA devuelve el PEM de la CA configurada para la conexión (no es un secreto). Si la conexión no
// declara CA, devuelve nil (se usarán las raíces del sistema).
func (s *Store) LoadCA(c Connection) ([]byte, error) {
	if !c.Enabled {
		return nil, fmt.Errorf("%w", ErrConnDisabled)
	}
	if c.TLS.CARef == "" {
		return nil, nil
	}
	if !secretRe.MatchString(c.TLS.CARef) {
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	b, err := config.ReadCredentialFile(s.dir, c.TLS.CARef, maxCA)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w", ErrCredentialMissing)
		}
		return nil, fmt.Errorf("%w", ErrCredentialInvalid)
	}
	return b, nil
}

// Status informa el estado de las credenciales de una conexión SIN revelar nada más.
func (s *Store) Status(c Connection) (read, write string) {
	st := func(ref string) string {
		sec, err := s.read(ref)
		switch {
		case err == nil:
			sec.Zero()
			return StatusAvailable
		case errors.Is(err, ErrCredentialMissing):
			return StatusCredentialMissing
		}
		return StatusCredentialInvalid
	}
	if !c.Enabled {
		return StatusDisabled, StatusDisabled
	}
	read = st(c.Read.Secret)
	switch {
	case !c.CanWrite() || c.Environment == EnvProd:
		write = StatusNoWrite
	case c.Engine == AWS:
		write = read
	default:
		write = st(c.Write.Secret)
	}
	return
}
