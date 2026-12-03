package ws

// «ws tf apply ID»: el operador planifica y aplica un cambio de Terraform que el agente preparó (M5, nivel 2).
//
//  1. Lee la operación del ejecutor (canal administrativo) y RECALCULA su hash: lo que se planifica es lo que se aprueba.
//  2. Pide al ejecutor una sesión temporal del rol de LECTURA y ejecuta `tofu plan` en un contenedor DESECHABLE nuevo
//     (sin capacidades, raíz de solo lectura, uid sin privilegios, solo los proveedores del espejo de la imagen).
//  3. Muestra el plan completo y pide la frase de confirmación (más fuerte si destruye o reemplaza recursos).
//  4. Aprueba en el ejecutor (uso único: la operación pasa a «executing») y recibe una sesión del rol de DESPLIEGUE.
//  5. Aplica EXACTAMENTE ese plan en otro contenedor desechable nuevo y registra el resultado en el ejecutor
//     (aplicado, no aplicado o indeterminado si falló después de empezar a cambiar recursos).
//
// Las credenciales temporales viajan del ejecutor al contenedor por un archivo de entorno 0600 que se borra al terminar;
// nunca por argumentos (visibles en la lista de procesos) ni por el directorio de trabajo.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.com/secure-executor/internal/awsconn"
	"example.com/secure-executor/internal/awstf"
	"example.com/secure-executor/internal/dbops"
)

// TF reúne lo que necesita «ws tf apply».
type TF struct {
	X  *Executor
	In *bufio.Reader
	// TempDir crea el directorio de trabajo (os.MkdirTemp por omisión).
	TempDir func() (string, error)
}

// RunnerImage es la imagen de los contenedores de plan y apply.
func (c *Config) RunnerImage() string { return "localhost/" + c.Name + "-runner:latest" }

type tfOp struct {
	OpID          string          `json:"opId"`
	State         string          `json:"state"`
	Connection    string          `json:"connection"`
	ConnectionID  string          `json:"connectionId"`
	Connector     string          `json:"connector"`
	Operation     string          `json:"operation"`
	Kind          string          `json:"kind"`
	PayloadSHA256 string          `json:"payloadSHA256"`
	Environment   string          `json:"environment"`
	Payload       json.RawMessage `json:"payload"`
	Requester     struct {
		Name string `json:"name"`
	} `json:"requester"`
}

type tfSession struct {
	Session struct {
		AccessKeyID     string    `json:"accessKeyId"`
		SecretAccessKey string    `json:"secretAccessKey"`
		SessionToken    string    `json:"sessionToken"`
		Expiration      time.Time `json:"expiration"`
		Region          string    `json:"region"`
	} `json:"session"`
	State string `json:"state"`
}

func (t *TF) admin(args ...string) (string, error) {
	return t.X.RT.Output(append([]string{"exec", t.X.Cfg.ExecutorContainer(), "secure-exec-admin", "db-operations"}, args...)...)
}

func (t *TF) ask(prompt string) string {
	fmt.Fprint(t.X.Out, prompt)
	line, _ := t.In.ReadString('\n')
	return strings.TrimSpace(line)
}

// yes asks a [y/N] question; y/yes (and the former s/si/sí) mean yes, anything else no.
func (t *TF) yes(prompt string) bool {
	switch strings.ToLower(t.ask(prompt)) {
	case "y", "yes", "s", "si", "sí":
		return true
	}
	return false
}

// Apply ejecuta el flujo completo para la operación id.
func (t *TF) Apply(id string) error {
	if !dbops.ValidID(id) {
		return errors.New("give the operation ID (32 hexadecimal characters, ws pending)")
	}
	out := t.X.Out
	raw, err := t.admin("get", id)
	if err != nil {
		return fmt.Errorf("could not read the operation: %v", err)
	}
	var op tfOp
	if err := json.Unmarshal([]byte(raw), &op); err != nil {
		return fmt.Errorf("unreadable executor response: %v", err)
	}
	if op.Kind != awstf.Kind {
		return fmt.Errorf("operation %s is not a Terraform change (%s): use «ws approve %s»", id, op.Kind, id)
	}
	if op.State != "pending" {
		return fmt.Errorf("the operation is not pending (state %s)", op.State)
	}
	env := dbops.Envelope{V: 1, Connector: op.Connector, ConnectionID: op.ConnectionID, Alias: op.Connection, Operation: op.Operation, Kind: op.Kind, Body: op.Payload}
	if len(op.Payload) == 0 || env.Hash() != op.PayloadSHA256 {
		return errors.New("VERIFICATION FAILED: the content does not match the operation hash; not planned")
	}
	p, err := awsconn.ParseTFPayload(op.Payload)
	if err != nil {
		return fmt.Errorf("unreadable content: %v", err)
	}
	if err := (awstf.Change{Name: p.Name, Files: p.Files}).Validate(); err != nil {
		return fmt.Errorf("the code does not pass the checks: %v", err)
	}
	fmt.Fprintf(out, "Terraform change %q from %s on %s (%s) · account %s · region %s\n", p.Name, op.Requester.Name, op.Connection, op.Environment, p.AccountID, p.Region)
	fmt.Fprintf(out, "  %d file(s), fingerprint %s; operation hash checked locally\n", len(p.Files), p.FilesSHA256[:16])

	work, err := t.workDir(p.Files)
	if err != nil {
		return err
	}
	defer t.cleanup(work)

	// ---------- plan ----------
	fmt.Fprintf(out, "\n== plan (role %s, throwaway container)\n", p.ReadRoleARN)
	sraw, err := t.admin("tf-session", id)
	if err != nil {
		return fmt.Errorf("the executor did not hand over the plan session: %v", err)
	}
	if err := t.run(work, "plan", sraw); err != nil {
		fmt.Fprintf(out, "%s\n✗ the plan failed: %v\n", tailFile(filepath.Join(work, "out", "plan.log"), 40), err)
		if t.yes("Reject the operation (the agent will see tf_plan_failed)? [y/N] ") {
			if _, err := t.admin("reject", id, "--code", "tf_plan_failed"); err != nil {
				return err
			}
			return errors.New("plan failed: operation rejected")
		}
		return errors.New("plan failed: the operation is still pending")
	}
	planTxt, _ := os.ReadFile(filepath.Join(work, "out", "plan.txt"))
	planJSON, _ := os.ReadFile(filepath.Join(work, "out", "plan.json"))
	planBin, err := os.ReadFile(filepath.Join(work, "out", "plan.bin"))
	if err != nil {
		return fmt.Errorf("the container left no plan: %v", err)
	}
	counts, err := awstf.CountPlan(planJSON)
	if err != nil {
		return err
	}
	h := sha256.Sum256(planBin)
	planSHA := hex.EncodeToString(h[:])
	fmt.Fprintf(out, "%s\n", visible(string(planTxt)))
	fmt.Fprintf(out, "Summary: %s (create ~change ±replace -destroy) · plan %s\n", counts, planSHA[:16])
	if counts.Empty() {
		if t.yes("The plan changes nothing. Close the operation as rejected? [y/N] ") {
			_, err := t.admin("reject", id, "--code", "tf_plan_declined")
			return err
		}
		return nil
	}
	want := "APPLY " + id[:8]
	if counts.Destroy+counts.Replace > 0 {
		want = "DESTROY " + id[:8]
		fmt.Fprintf(out, "WARNING: the plan DESTROYS or REPLACES %d resource(s).\n", counts.Destroy+counts.Replace)
	}
	if t.ask(fmt.Sprintf("\nTo apply EXACTLY this plan with role %s, type: %s\n(empty Enter = do not apply) > ", p.DeployRoleARN, want)) != want {
		if t.yes("Not applied. Reject the operation (the agent will see tf_plan_declined)? [y/N] ") {
			_, err := t.admin("reject", id, "--code", "tf_plan_declined")
			return err
		}
		return errors.New("not applied: the operation is still pending")
	}

	// ---------- apply ----------
	araw, err := t.admin("tf-approve", id, "--sha", op.PayloadSHA256)
	if err != nil {
		return fmt.Errorf("the executor did not approve the operation: %v", err)
	}
	fmt.Fprintf(out, "\n== apply (role %s, new throwaway container)\n", p.DeployRoleARN)
	start := time.Now()
	rerr := t.run(work, "apply", araw)
	log := readFile(filepath.Join(work, "out", "apply.log"))
	fmt.Fprintln(out, visible(lastLines(log, 60)))
	exit := 0
	if rerr != nil {
		exit = 1
	}
	result, code := "executed", ""
	switch awstf.ClassifyApply(exit, log) {
	case awstf.NotApplied:
		result, code = "failed", "tf_apply_failed"
	case awstf.Uncertain:
		result, code = "indeterminate", "tf_apply_uncertain"
	}
	detail := counts.String()
	if result != "executed" {
		detail += " " + lastLines(log, 1)
	}
	if _, err := t.admin("tf-finish", id, "--result", result, "--code", code, "--detail", clip(detail, 180), "--plan-sha", planSHA,
		"--duration-ms", fmt.Sprint(time.Since(start).Milliseconds())); err != nil {
		return fmt.Errorf("applied with result %s, but it could not be recorded in the executor: %v (after a restart it will be indeterminate)", result, err)
	}
	switch result {
	case "executed":
		fmt.Fprintf(out, "✓ applied (%s) and recorded\n", counts)
		return nil
	case "failed":
		return errors.New("the apply failed before changing anything; recorded as not applied")
	}
	return fmt.Errorf("the apply failed AFTER it started changing resources: recorded as INDETERMINATE. Check the state in AWS (CloudTrail: session secex-%s) and reconcile it with «ws admin db-operations reconcile %s …»", id, id)
}

// workDir escribe el código en DIR/src y crea DIR/out, y los entrega al uid del contenedor (1000 con --uidmap 0:1:65536).
func (t *TF) workDir(files map[string]string) (string, error) {
	mk := t.TempDir
	if mk == nil {
		mk = func() (string, error) { return os.MkdirTemp("", "ws-tf-") }
	}
	dir, err := mk()
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			t.cleanup(dir)
		}
	}()
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", err
	}
	for _, p := range awstf.SortedPaths(files) {
		full := filepath.Join(dir, "src", filepath.FromSlash(p))
		if !strings.HasPrefix(full, filepath.Join(dir, "src")+string(os.PathSeparator)) { // ya validado: defensa en profundidad
			return "", fmt.Errorf("invalid path: %s", p)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(full, []byte(files[p]), 0o644); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o755); err != nil {
		return "", err
	}
	if _, err := t.X.RT.Output("image", "exists", t.X.Cfg.RunnerImage()); err != nil {
		return "", fmt.Errorf("image %s is missing: ws build runner", t.X.Cfg.RunnerImage())
	}
	// uid 1000 del contenedor (--uidmap 0:1:65536) = uid 1001 del espacio de usuarios de podman («podman unshare»)
	if _, err := t.X.RT.Output("unshare", "chown", "-R", "1001:1001", filepath.Join(dir, "out")); err != nil {
		return "", fmt.Errorf("could not prepare the working directory: %v", err)
	}
	ok = true
	return dir, nil
}

func (t *TF) cleanup(dir string) {
	_ = os.Remove(dir + ".env")
	if _, err := t.X.RT.Output("unshare", "rm", "-rf", dir); err != nil {
		fmt.Fprintf(t.X.Out, "⚠ could not delete %s: %v\n", dir, err)
	}
}

// run lanza un contenedor desechable de la fase con la sesión que entregó el ejecutor.
func (t *TF) run(dir, phase, sessionJSON string) error {
	var s tfSession
	if err := json.Unmarshal([]byte(sessionJSON), &s); err != nil || s.Session.SecretAccessKey == "" {
		return errors.New("unreadable executor session")
	}
	envFile := dir + ".env"
	envs := fmt.Sprintf("AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_SESSION_TOKEN=%s\nAWS_REGION=%s\nAWS_DEFAULT_REGION=%s\nAWS_EC2_METADATA_DISABLED=true\n",
		s.Session.AccessKeyID, s.Session.SecretAccessKey, s.Session.SessionToken, s.Session.Region, s.Session.Region)
	if err := os.WriteFile(envFile, []byte(envs), 0o600); err != nil {
		return err
	}
	defer os.Remove(envFile)
	_, err := t.X.RT.Output("run", "--rm", "--name", t.X.Cfg.Name+"-tf-"+phase+"-"+filepath.Base(dir),
		"--uidmap", "0:1:65536", "--gidmap", "0:1:65536", "--user", "1000:1000",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=2g",
		"--pids-limit", "1024", "--memory", "4g", "--network", t.X.Cfg.Name+"-ext", "--env-file", envFile,
		"-v", filepath.Join(dir, "src")+":/work/src:ro", "-v", filepath.Join(dir, "out")+":/work/out",
		t.X.Cfg.RunnerImage(), phase)
	return err
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func tailFile(p string, n int) string { return visible(lastLines(readFile(p), n)) }

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// visible neutraliza secuencias de control (el plan muestra valores escritos por el agente).
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069:
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

var _ io.Reader = (*bufio.Reader)(nil)
