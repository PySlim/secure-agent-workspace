// Package awscli valida y ejecuta llamadas a la AWS CLI en nombre del agente, con un rol IAM asumido
// para cada llamada y sin que el agente vea nunca una credencial.
//
// Modelo (nivel 1 del hito M5):
//
//   - El agente pide «SERVICIO OPERACIÓN [--param valor]…». Nunca un comando libre: no hay shell, ni
//     opciones globales (perfil, región, endpoint, salida, depuración, CA), ni valores que la CLI
//     interpretaría como archivos (file://, fileb://), que leerían archivos del ejecutor. Las URL sí se admiten
//     como valor (--queue-url de SQS…): la AWS CLI v2 no descarga su contenido (solo lo hacía la v1).
//   - Lecturas: operaciones cuyo nombre es de consulta (describe-, list-, get-…) menos una lista de las que
//     devuelven secretos o credenciales. Escrituras: SOLO las operaciones que la conexión declara, y se
//     preparan y aprueban como los cambios de bases de datos.
//   - Cada ejecución asume el rol de la conexión (lectura o escritura) con sesión corta y nombre
//     «secex-<operación>», así CloudTrail enlaza con la auditoría del ejecutor. La CLI corre sin archivos de
//     configuración ni credenciales del sistema, con HOME temporal y sin metadatos de instancia.
//
// La política IAM de cada rol es el control real; esto añade aprobación, auditoría y límites encima.
package awscli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Command es una llamada validada: servicio, operación y parámetros (pares «--nombre» [valor]).
type Command struct {
	Service   string   `json:"service"`
	Operation string   `json:"operation"`
	Args      []string `json:"args,omitempty"`
}

// Name devuelve «servicio operación» (la forma en que se declaran las escrituras permitidas).
func (c Command) Name() string { return c.Service + " " + c.Operation }

const (
	MaxArgs     = 64
	MaxArgBytes = 8 << 10
	MaxAllBytes = 32 << 10
)

var (
	serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	opRe      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	flagRe    = regexp.MustCompile(`^--[a-z][a-z0-9-]{0,63}$`)
	// RegionRe y los ARN se validan también en el catálogo de conexiones.
	RegionRe  = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-[0-9]$`)
	AccountRe = regexp.MustCompile(`^[0-9]{12}$`)
	RoleARNRe = regexp.MustCompile(`^arn:aws(-cn|-us-gov)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	KeyIDRe   = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)
)

// forbiddenFlags: opciones globales de la CLI o que leen/escriben archivos locales. La región, la salida y la
// paginación las fija el ejecutor.
var forbiddenFlags = map[string]bool{
	"--endpoint-url": true, "--profile": true, "--region": true, "--output": true, "--debug": true,
	"--no-verify-ssl": true, "--ca-bundle": true, "--no-sign-request": true, "--color": true,
	"--cli-input-json": true, "--cli-input-yaml": true, "--generate-cli-skeleton": true,
	"--cli-read-timeout": true, "--cli-connect-timeout": true, "--cli-binary-format": true,
	"--cli-auto-prompt": true, "--no-cli-auto-prompt": true, "--no-cli-pager": true, "--paginate": true,
	"--outfile": true, "--with-decryption": true,
}

// forbiddenServices: comandos locales de la CLI o de credenciales e inicio de sesión.
var forbiddenServices = map[string]bool{
	"configure": true, "history": true, "help": true, "sso": true, "sso-oidc": true, "login": true,
	"logout": true, "cloudshell": true,
}

// forbiddenReads: operaciones con nombre de lectura que devuelven secretos, credenciales o tokens.
var forbiddenReads = map[string]bool{
	"secretsmanager get-secret-value": true, "secretsmanager batch-get-secret-value": true,
	"ssm get-parameter": true, "ssm get-parameters": true, "ssm get-parameters-by-path": true,
	"ssm get-parameter-history":   true,
	"ecr get-authorization-token": true, "ecr get-login-password": true, "ecr get-login": true,
	"ecr-public get-authorization-token": true, "ecr-public get-login-password": true,
	"codeartifact get-authorization-token": true, "eks get-token": true,
	"ec2 get-password-data": true, "redshift get-cluster-credentials": true,
	"redshift get-cluster-credentials-with-iam": true, "redshift-serverless get-credentials": true,
	"cognito-identity get-credentials-for-identity": true, "cognito-identity get-open-id-token": true,
	"iam get-credential-report": true, "lightsail get-instance-access-details": true,
	"sts get-session-token": true, "sts get-federation-token": true, "sts get-access-key-info": true,
	"kms get-parameters-for-import": true, "lambda get-function": true, "s3api get-object": true,
	"s3api get-object-torrent": true, "glacier get-job-output": true,
}

// readPrefixes: operaciones de consulta.
var readPrefixes = []string{"describe-", "list-", "get-", "search-", "lookup-", "filter-", "batch-get-", "batch-describe-"}

// readExtra: operaciones de lectura que no siguen el patrón.
var readExtra = map[string]bool{"sts get-caller-identity": true, "s3 ls": true, "logs start-query": true, "logs stop-query": true}

// Parse valida la forma de una llamada (no si está permitida para una conexión).
func Parse(service, operation string, args []string) (Command, error) {
	c := Command{Service: service, Operation: operation, Args: args}
	if !serviceRe.MatchString(service) {
		return c, errors.New("servicio no válido (minúsculas, dígitos y guiones, como en «aws SERVICIO»)")
	}
	if !opRe.MatchString(operation) {
		return c, errors.New("operación no válida (minúsculas, dígitos y guiones, como en «aws SERVICIO OPERACIÓN»)")
	}
	if forbiddenServices[service] {
		return c, fmt.Errorf("«aws %s» no está disponible: es un comando local o de credenciales", service)
	}
	if service == "sts" && operation != "get-caller-identity" {
		return c, errors.New("de sts solo está disponible get-caller-identity")
	}
	if service == "s3" && operation != "ls" {
		return c, errors.New("de los comandos de alto nivel de s3 solo está disponible «ls» (cp, sync, mv y rm leen o escriben archivos locales); use s3api")
	}
	if len(args) > MaxArgs {
		return c, fmt.Errorf("demasiados parámetros (máximo %d)", MaxArgs)
	}
	total := 0
	seenFlag := service == "s3" // «s3 ls s3://bucket/prefijo» usa un argumento posicional
	for i, a := range args {
		total += len(a)
		if len(a) > MaxArgBytes || total > MaxAllBytes {
			return c, errors.New("parámetros demasiado largos")
		}
		if strings.ContainsRune(a, 0) {
			return c, errors.New("parámetro con un byte nulo")
		}
		low := strings.ToLower(a)
		for _, p := range []string{"file://", "fileb://"} {
			if strings.Contains(low, p) {
				return c, fmt.Errorf("parámetro %d: los valores con %s no se admiten (la CLI leería un archivo del ejecutor); escriba el contenido en línea", i+1, p)
			}
		}
		if strings.HasPrefix(a, "--") {
			name, _, _ := strings.Cut(a, "=")
			if !flagRe.MatchString(name) {
				return c, fmt.Errorf("parámetro %d: nombre de opción no válido", i+1)
			}
			if forbiddenFlags[name] || strings.HasPrefix(name, "--cli-") {
				return c, fmt.Errorf("la opción %s no se admite (la fija el ejecutor o lee archivos locales)", name)
			}
			seenFlag = true
			continue
		}
		if !seenFlag {
			// los valores siguen siempre a una opción (una lista: «--ids a b c»)
			return c, errors.New("los parámetros van como «--nombre valor»")
		}
	}
	return c, nil
}

// IsRead informa si la operación es de lectura y no está en la lista de las que exponen secretos.
func IsRead(c Command) bool {
	n := c.Name()
	if forbiddenReads[n] {
		return false
	}
	if readExtra[n] {
		return true
	}
	for _, p := range readPrefixes {
		if strings.HasPrefix(c.Operation, p) {
			return true
		}
	}
	return false
}

// ForbiddenRead informa si la operación es una lectura vetada (devuelve secretos o credenciales).
func ForbiddenRead(c Command) bool { return forbiddenReads[c.Name()] }

// AnyWrite, como única entrada de la lista de escrituras permitidas, admite cualquier operación que no sea de
// lectura, salvo las de los servicios de noWriteServices. Pensado para entornos no productivos con un rol de escritura
// amplio: la política IAM del rol sigue siendo el límite real.
const AnyWrite = "*"

// noWriteServices: servicios en los que el agente nunca escribe, ni con AnyWrite: identidades y permisos (podría darse
// más), credenciales y secretos, la organización y la cuenta, y los comandos de alto nivel de s3 (archivos locales).
var noWriteServices = map[string]bool{
	"sts": true, "iam": true, "s3": true, "kms": true, "secretsmanager": true, "organizations": true,
	"account": true, "sso-admin": true, "identitystore": true, "ram": true,
}

func noWrites(svc string) bool { return forbiddenServices[svc] || noWriteServices[svc] }

// ValidWriteName valida una entrada de la lista de escrituras permitidas («servicio operación» o AnyWrite).
func ValidWriteName(s string) error {
	if s == AnyWrite {
		return nil
	}
	svc, op, ok := strings.Cut(s, " ")
	if !ok || !serviceRe.MatchString(svc) || !opRe.MatchString(op) {
		return fmt.Errorf("escritura permitida %q no válida (formato «servicio operación», p. ej. «ecs update-service», o %q para cualquiera)", s, AnyWrite)
	}
	c := Command{Service: svc, Operation: op}
	if noWrites(svc) {
		return fmt.Errorf("escritura permitida %q: el servicio %s no admite escrituras desde el agente", s, svc)
	}
	if IsRead(c) || ForbiddenRead(c) {
		return fmt.Errorf("escritura permitida %q: es una lectura", s)
	}
	return nil
}

// WriteAllowed informa si la lista de escrituras permitidas (normalizada con SortedWrites) admite la llamada.
func WriteAllowed(allowed []string, c Command) bool {
	if IsRead(c) || ForbiddenRead(c) || noWrites(c.Service) {
		return false
	}
	n := c.Name()
	for _, w := range allowed {
		if w == AnyWrite || w == n {
			return true
		}
	}
	return false
}

// ---------- ejecución ----------

// Creds son credenciales de AWS (base o de sesión).
type Creds struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Expiration                                 time.Time
}

// Target es el destino resuelto de una llamada.
type Target struct {
	Region  string
	RoleARN string
	Session string // nombre de sesión del rol (CloudTrail): «secex-<id>»
}

// Result es la salida de una ejecución, ya limitada.
type Result struct {
	ExitCode   int
	Stdout     []byte
	Stderr     string
	Truncated  bool
	DurationMs int64
	TimedOut   bool
}

// Runner ejecuta la CLI. Bin vacío = «aws» del PATH. Run es sustituible en pruebas.
type Runner struct {
	Bin      string
	MaxBytes int
	Timeout  time.Duration
	// Register recibe cada secreto de sesión para el depurador de secretos (nunca debe aparecer en salidas).
	Register func(string)
	run      func(ctx context.Context, bin string, argv, env []string) (stdout, stderr []byte, code int, err error)

	mu    sync.Mutex
	cache map[string]Creds // credenciales de rol por (clave base, rol)
}

// NewRunner crea un ejecutor con la función de ejecución real.
func NewRunner(bin string, maxBytes int, timeout time.Duration, register func(string)) *Runner {
	return &Runner{Bin: bin, MaxBytes: maxBytes, Timeout: timeout, Register: register, run: execRun}
}

// WithExec sustituye la ejecución (pruebas).
func (r *Runner) WithExec(f func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error)) *Runner {
	r.run = f
	return r
}

// ErrAssume indica que no se pudo asumir el rol (la llamada no llegó a ejecutarse).
var ErrAssume = errors.New("assume_role_failed")

// Call asume el rol del destino con las credenciales base y ejecuta la llamada con los límites del ejecutor.
func (r *Runner) Call(ctx context.Context, base Creds, t Target, c Command) (Result, error) {
	return r.CallWithLimits(ctx, base, t, c, 0, 0)
}

// CallWithLimits es Call con límites de salida y de tiempo propios de la conexión (0 = los del ejecutor; nunca más altos).
func (r *Runner) CallWithLimits(ctx context.Context, base Creds, t Target, c Command, maxBytes int, timeout time.Duration) (Result, error) {
	if timeout > 0 {
		if r.Timeout > 0 && timeout > r.Timeout {
			timeout = r.Timeout
		}
		// one deadline for the whole call: assuming the role and the operation together
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	rc, err := r.roleCreds(ctx, base, t)
	if err != nil {
		return Result{}, err
	}
	argv := []string{c.Service, c.Operation}
	argv = append(argv, c.Args...)
	argv = append(argv, "--region", t.Region, "--output", "json")
	if !(c.Service == "s3" && c.Operation == "ls") && !hasAny(c.Args, "--max-items", "--starting-token", "--page-size", "--no-paginate") {
		argv = append(argv, "--no-paginate")
	}
	max := r.MaxBytes
	if max <= 0 {
		max = 1 << 20
	}
	if maxBytes > 0 && maxBytes < max {
		max = maxBytes
	}
	return r.exec(ctx, rc, argv, max)
}

func hasAny(args []string, names ...string) bool {
	for _, a := range args {
		n, _, _ := strings.Cut(a, "=")
		for _, x := range names {
			if n == x {
				return true
			}
		}
	}
	return false
}

func (r *Runner) roleCreds(ctx context.Context, base Creds, t Target) (Creds, error) {
	if base.AccessKeyID == "" || base.SecretAccessKey == "" {
		return Creds{}, fmt.Errorf("%w: credencial base incompleta", ErrAssume)
	}
	key := base.AccessKeyID + "|" + t.RoleARN
	r.mu.Lock()
	if c, ok := r.cache[key]; ok && time.Until(c.Expiration) > 2*time.Minute {
		r.mu.Unlock()
		return c, nil
	}
	r.mu.Unlock()
	session := t.Session
	if session == "" {
		session = "secex"
	}
	res, err := r.exec(ctx, base, []string{"sts", "assume-role", "--role-arn", t.RoleARN, "--role-session-name", session,
		"--duration-seconds", "900", "--region", t.Region, "--output", "json"}, 64<<10)
	if err != nil {
		return Creds{}, fmt.Errorf("%w: %v", ErrAssume, err)
	}
	if res.ExitCode != 0 {
		return Creds{}, fmt.Errorf("%w: %s", ErrAssume, firstLine(res.Stderr))
	}
	var out struct {
		Credentials struct {
			AccessKeyId, SecretAccessKey, SessionToken string
			Expiration                                 time.Time
		}
	}
	if json.Unmarshal(res.Stdout, &out) != nil || out.Credentials.SecretAccessKey == "" {
		return Creds{}, fmt.Errorf("%w: respuesta de sts no válida", ErrAssume)
	}
	c := Creds{out.Credentials.AccessKeyId, out.Credentials.SecretAccessKey, out.Credentials.SessionToken, out.Credentials.Expiration}
	if r.Register != nil {
		r.Register(c.SecretAccessKey)
		r.Register(c.SessionToken)
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]Creds{}
	}
	r.cache[key] = c
	r.mu.Unlock()
	return c, nil
}

// AssumeRole asume un rol con una sesión NUEVA (sin caché) y la devuelve: para quien ejecuta fuera del demonio (el plan y el
// apply de Terraform en un contenedor desechable). duration en segundos (900-3600).
func (r *Runner) AssumeRole(ctx context.Context, base Creds, t Target, duration int) (Creds, error) {
	if base.AccessKeyID == "" || base.SecretAccessKey == "" {
		return Creds{}, fmt.Errorf("%w: credencial base incompleta", ErrAssume)
	}
	if duration < 900 || duration > 3600 {
		duration = 900
	}
	res, err := r.exec(ctx, base, []string{"sts", "assume-role", "--role-arn", t.RoleARN, "--role-session-name", t.Session,
		"--duration-seconds", fmt.Sprint(duration), "--region", t.Region, "--output", "json"}, 64<<10)
	if err != nil {
		return Creds{}, fmt.Errorf("%w: %v", ErrAssume, err)
	}
	if res.ExitCode != 0 {
		return Creds{}, fmt.Errorf("%w: %s", ErrAssume, firstLine(res.Stderr))
	}
	var out struct {
		Credentials struct {
			AccessKeyId, SecretAccessKey, SessionToken string
			Expiration                                 time.Time
		}
	}
	if json.Unmarshal(res.Stdout, &out) != nil || out.Credentials.SecretAccessKey == "" {
		return Creds{}, fmt.Errorf("%w: respuesta de sts no válida", ErrAssume)
	}
	c := Creds{out.Credentials.AccessKeyId, out.Credentials.SecretAccessKey, out.Credentials.SessionToken, out.Credentials.Expiration}
	if r.Register != nil {
		r.Register(c.SecretAccessKey)
		r.Register(c.SessionToken)
	}
	return c, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func (r *Runner) exec(ctx context.Context, c Creds, argv []string, max int) (Result, error) {
	home, err := os.MkdirTemp("", "secex-aws-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(home)
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "LANG=C.UTF-8",
		"AWS_ACCESS_KEY_ID=" + c.AccessKeyID, "AWS_SECRET_ACCESS_KEY=" + c.SecretAccessKey,
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "AWS_MAX_ATTEMPTS=2",
		"AWS_RETRY_MODE=standard",
	}
	if c.SessionToken != "" {
		env = append(env, "AWS_SESSION_TOKEN="+c.SessionToken)
	}
	to := r.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	bin := r.Bin
	if bin == "" {
		bin = "aws"
	}
	start := time.Now()
	out, errb, code, err := r.run(cctx, bin, argv, env)
	res := Result{ExitCode: code, DurationMs: time.Since(start).Milliseconds(), Stderr: firstLines(string(errb), 20)}
	if cctx.Err() == context.DeadlineExceeded || ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
	}
	if len(out) > max {
		out, res.Truncated = out[:max], true
	}
	res.Stdout = out
	if err != nil && !res.TimedOut {
		return res, err
	}
	return res, nil
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(strings.TrimSpace(s), "\n", n+1)
	if len(lines) > n {
		lines = append(lines[:n], "…")
	}
	s = strings.Join(lines, "\n")
	if len(s) > 4000 {
		s = s[:4000] + "…"
	}
	return s
}

// execRun ejecuta el binario sin shell. Un código de salida distinto de 0 no es error (se devuelve en code).
func execRun(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.Env = env
	cmd.Dir = os.TempDir()
	var out, errb limitedBuffer
	out.max, errb.max = 8<<20, 64<<10
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), errb.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.Bytes(), errb.Bytes(), -1, err
	}
	return out.Bytes(), errb.Bytes(), 0, nil
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// ---------- clasificación del resultado de una escritura ----------

// Outcome de una escritura según el código de salida de la CLI v2: 0 aplicada; 252 (parámetros), 253
// (configuración) y 254 (el servicio rechazó la petición) no aplicada; cualquier otra cosa (255, red,
// tiempo agotado) no permite afirmar nada.
type Outcome int

const (
	Applied Outcome = iota
	NotApplied
	Uncertain
)

func Classify(res Result, err error) Outcome {
	if err != nil || res.TimedOut {
		return Uncertain
	}
	switch res.ExitCode {
	case 0:
		return Applied
	case 252, 253, 254:
		return NotApplied
	}
	return Uncertain
}

// SortedWrites devuelve una lista de escrituras permitidas normalizada (ordenada y sin duplicados; con AnyWrite,
// solo AnyWrite, que ya las incluye todas).
func SortedWrites(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == AnyWrite {
			return []string{AnyWrite}
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
