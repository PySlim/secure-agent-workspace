// Package connector define el CONTRATO MÍNIMO entre el núcleo de Secure Executor y las
// integraciones con servicios externos (Brevo hoy; PostgreSQL y Oracle después).
//
// Reparto de responsabilidades (invariante de diseño, ver docs/v0.3.0/02):
//
//	NÚCLEO  : identidad (SO_PEERCRED), permisos (identidad × cuenta/conexión × operación),
//	          límites, almacén de operaciones (estados, hash, expiración, uso único),
//	          aprobación humana, auditoría fail-closed, depurador de secretos, resolución de
//	          credenciales y serialización de escrituras.
//	CONECTOR: validar solicitudes de su dominio, leer, PREPARAR (sin efectos en el destino),
//	          ejecutar EXACTAMENTE lo aprobado, clasificar resultados inciertos, verificar el
//	          estado remoto para conciliar.
//
// El conector NO decide permisos, NO aprueba, NO escribe auditoría, NO resuelve el destino por
// alias en la ejecución (recibe un Target ya resuelto por el núcleo) y NO obtiene credenciales
// por su cuenta (recibe una función que las entrega).
//
// No es un framework de plugins: no hay carga dinámica de código; los conectores se
// construyen en el binario y se registran explícitamente.
package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"time"
)

// Op es el nombre de una operación de política («templates.list», «pg.query»…).
type Op string

var opRe = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$`)
var engineRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)

// Descriptor es lo que un conector declara: su motor, una etiqueta legible y sus operaciones.
// Reads son lecturas acotadas (se ejecutan al instante); Writes solo se PREPARAN y exigen
// aprobación humana antes de ejecutarse.
type Descriptor struct {
	Engine string // identificador estable: «brevo»
	Label  string // nombre para mensajes: «Brevo»
	Reads  []Op
	Writes []Op
}

// Validate comprueba la forma del descriptor (nombres válidos, sin duplicados ni solapes).
func (d Descriptor) Validate() error {
	if !engineRe.MatchString(d.Engine) {
		return fmt.Errorf("motor %q no válido", d.Engine)
	}
	if d.Label == "" {
		return fmt.Errorf("conector %q sin etiqueta", d.Engine)
	}
	seen := map[Op]string{}
	for kind, list := range map[string][]Op{"lectura": d.Reads, "escritura": d.Writes} {
		for _, o := range list {
			if !opRe.MatchString(string(o)) {
				return fmt.Errorf("conector %q: operación %q no válida", d.Engine, o)
			}
			if prev, dup := seen[o]; dup {
				return fmt.Errorf("conector %q: operación %q repetida (%s/%s)", d.Engine, o, prev, kind)
			}
			seen[o] = kind
		}
	}
	if len(seen) == 0 {
		return fmt.Errorf("conector %q sin operaciones", d.Engine)
	}
	return nil
}

// Ops devuelve todas las operaciones declaradas, ordenadas.
func (d Descriptor) Ops() []Op {
	out := append(append([]Op(nil), d.Reads...), d.Writes...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// IsWrite informa si la operación es de escritura (se prepara y requiere aprobación).
func (d Descriptor) IsWrite(o Op) bool {
	for _, w := range d.Writes {
		if w == o {
			return true
		}
	}
	return false
}

// Target es el destino YA resuelto por el núcleo (cuenta o conexión). ID es estable e inmutable;
// Alias puede cambiar y solo sirve para mostrar.
type Target struct {
	ID    string
	Alias string
}

// Secret entrega la credencial del destino bajo demanda (el núcleo la registra en el depurador).
// El conector no la guarda, no la registra y no la incluye en errores.
type Secret func() (string, error)

// Failure describe un rechazo con el que el núcleo responde al agente. El conector decide el
// texto público; el núcleo decide si queda en la auditoría.
type Failure struct {
	Status int    // código HTTP
	Tag    string // código público («stale_base»); vacío si Msg ya es el texto completo
	Msg    string
	Audit  bool  // true: el núcleo registra una denegación auditada con Tag
	Cause  error // causa interna (no se muestra)
}

// Text es el texto exacto que recibe el agente.
func (f *Failure) Text() string {
	if f.Tag == "" {
		return f.Msg
	}
	return f.Tag + ": " + f.Msg
}

func (f *Failure) Error() string { return f.Text() }

// ReadRequest: una lectura acotada. Params son los parámetros ya extraídos de la ruta o consulta.
type ReadRequest struct {
	Op     Op
	Params map[string]string
	Legacy bool // rutas heredadas v0.1 (conservan sus códigos de error)
}

// ReadResult es el cuerpo JSON de la respuesta 200.
type ReadResult struct{ Body any }

// Measured lo implementa el cuerpo de una lectura que puede informar métricas para la auditoría
// (filas, bytes, duración, truncado): solo metadatos, nunca contenido.
type Measured interface {
	Metrics() (rows, bytes int, durationMs int64, truncated bool)
}

// TargetVerified lo implementa el cuerpo de una lectura que informa cómo se verificó el destino (p. ej. «strong (service, pdb)»):
// el núcleo lo registra en la auditoría (metadatos operativos, nunca datos).
type TargetVerified interface{ VerifiedTarget() string }

// AuditResource lo implementa el cuerpo de una lectura sobre un recurso con nombre de la configuración (la carpeta de un
// buzón): el núcleo lo registra en la auditoría.
type AuditResource interface{ AuditResource() string }

// Prepared es lo que se almacena y se hashea. Body es canónico (mismos bytes siempre) y
// específico del conector; el núcleo solo lo trata como bytes. El hash de aprobación es el
// SHA-256 de Body.
type Prepared struct {
	Kind string // «create», «update»… (lo que se muestra en el registro)
	Body json.RawMessage
	// Datos para que el núcleo bloquee operaciones equivalentes con resultado incierto sin
	// conciliar: misma clase de cambio sobre el mismo recurso.
	EquivName string
	EquivID   int
}

// Approved es lo que el núcleo entrega para ejecutar: SOLO bytes cuyo hash fue aprobado.
type Approved struct {
	OpID       string // identificador de la operación (trazabilidad en registros)
	Kind       string
	Body       json.RawMessage
	ResourceID int // recurso destino registrado en la operación (0 si no aplica)
}

// Result es el estado al que llega una ejecución.
type Result int

const (
	Executed      Result = iota // escritura aplicada
	Failed                      // fallo CONFIRMADO: no se aplicó nada
	Stale                       // el estado remoto cambió desde la preparación
	Indeterminate               // no se puede afirmar si se aplicó: NUNCA se reintenta
)

// Outcome es el resultado de ejecutar una operación aprobada.
type Outcome struct {
	Result     Result
	Code       string // código público/auditable («brevo_http_400»…)
	ResultID   int    // identificador resultante en el destino
	RemoteHTTP int    // estado HTTP remoto observado (evidencia), 0 si no hubo
	// Output es la respuesta del destino que puede ver el solicitante (ya sin secretos conocidos); vacía si no hay.
	Output string
	// OutputNote explica por qué Output falta o está incompleta («withheld», «truncated»); vacía si está entera.
	OutputNote string
}

// Evidence es lo que el conector necesita para comprobar en el destino qué ocurrió con una
// operación indeterminada (solo lectura).
type Evidence struct {
	Kind          string
	ResourceID    int
	ContentSHA256 string // hash del contenido aprobado
	BaseSHA256    string // hash de la base sobre la que se preparó
	TargetName    string // nombre del destino declarado (creación)
	// Body es el payload canónico aprobado: lo necesitan los conectores que verifican contra el estado remoto
	// (PostgreSQL). Brevo no lo usa (nil).
	Body json.RawMessage
	// OpID and the window in which the operation ran (From: approved or created; To: finished): connectors that
	// check an audit trail (AWS CloudTrail) look for the operation's own session there.
	OpID     string
	From, To time.Time
}

// Proof es el resultado de la comprobación remota.
type Proof struct {
	State string // "applied" | "not_applied" | "inconclusive"
	IDs   []int
	Note  string
}

const (
	ProofApplied      = "applied"
	ProofNotApplied   = "not_applied"
	ProofInconclusive = "inconclusive"
)

// Connector es la interfaz que implementa cada servicio externo.
type Connector interface {
	Descriptor() Descriptor

	// Read ejecuta una lectura acotada. El núcleo ya comprobó identidad, permiso y cuenta.
	Read(ctx context.Context, t Target, key Secret, req ReadRequest) (ReadResult, *Failure)

	// Classify interpreta el cuerpo de una solicitud de escritura y devuelve la operación de
	// política que le corresponde. No tiene efectos. El núcleo comprueba después el permiso.
	Classify(raw []byte) (Op, *Failure)

	// Prepare valida la solicitud y produce lo que se almacenará. PUEDE LEER del destino
	// (p. ej. comprobar la base de una actualización) pero NUNCA lo modifica.
	Prepare(ctx context.Context, t Target, key Secret, raw []byte) (Prepared, *Failure)

	// Execute realiza la escritura ya aprobada: exactamente a.Body. Debe distinguir un fallo
	// confirmado de un resultado incierto (Indeterminate) y no reintentar.
	Execute(ctx context.Context, t Target, key Secret, a Approved) Outcome

	// Verify comprueba (solo lectura) qué ocurrió con una operación indeterminada.
	Verify(ctx context.Context, t Target, key Secret, e Evidence) (Proof, error)
}

// Registry reúne los conectores del binario. Se construye explícitamente; no hay carga dinámica.
type Registry struct{ byEngine map[string]Connector }

func NewRegistry() *Registry { return &Registry{byEngine: map[string]Connector{}} }

// Register añade un conector tras validar su descriptor; rechaza motores y operaciones repetidos.
func (r *Registry) Register(c Connector) error {
	d := c.Descriptor()
	if err := d.Validate(); err != nil {
		return err
	}
	if _, dup := r.byEngine[d.Engine]; dup {
		return fmt.Errorf("el motor %q ya está registrado", d.Engine)
	}
	for _, o := range d.Ops() {
		if other, ok := r.OwnerOf(o); ok {
			return fmt.Errorf("la operación %q ya pertenece al motor %q", o, other)
		}
	}
	r.byEngine[d.Engine] = c
	return nil
}

// Get devuelve el conector de un motor.
func (r *Registry) Get(engine string) (Connector, bool) { c, ok := r.byEngine[engine]; return c, ok }

// OwnerOf devuelve el motor que declara una operación.
func (r *Registry) OwnerOf(o Op) (string, bool) {
	for e, c := range r.byEngine {
		for _, x := range c.Descriptor().Ops() {
			if x == o {
				return e, true
			}
		}
	}
	return "", false
}

// Engines devuelve los motores registrados, ordenados.
func (r *Registry) Engines() []string {
	out := make([]string, 0, len(r.byEngine))
	for e := range r.byEngine {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}
