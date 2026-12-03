// Package awstf valida los cambios de infraestructura con Terraform/OpenTofu que el agente PREPARA sobre una conexión aws
// (hito M5, nivel 2) y clasifica el resultado de aplicarlos.
//
// El agente envía el código (archivos de texto); el ejecutor lo guarda como operación pendiente. El plan y el apply los
// ejecuta el operador desde el host con «ws tf apply ID», cada uno en un contenedor DESECHABLE que solo recibe las
// credenciales temporales de esa fase (rol de lectura para el plan, rol de despliegue para el apply) y solo tiene los
// proveedores de su espejo. Estas comprobaciones son defensa en profundidad: el límite real es la política IAM de los
// roles; aun así se rechaza lo que ejecutaría programas o descargaría código (provisioners, data "external", módulos
// remotos, proveedores fuera de la lista) y un estado que no sea remoto (el contenedor desaparece).
package awstf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Kind es la clase de la operación preparada.
	Kind      = "tf_apply"
	MaxFiles  = 200
	MaxBytes  = 600 << 10 // el payload JSON (con escapes) debe caber en el almacén (1 MiB)
	MaxName   = 64
	maxPathSz = 200
	// PendingTTL: un cambio de Terraform espera hasta 24 h a que el operador lo planifique y revise (mientras espera no
	// existe ninguna credencial: la sesión del plan solo se entrega al operador y la de despliegue tras aprobar).
	PendingTTL = 24 * time.Hour
)

// AllowedProviders son los proveedores del espejo del contenedor de ejecución (workspace/images/runner).
var AllowedProviders = []string{"hashicorp/aws", "hashicorp/random"}

// Change es lo que envía el agente.
type Change struct {
	Name  string            `json:"name"`
	Files map[string]string `json:"files"`
}

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	segRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	provRe     = regexp.MustCompile(`\bprovisioner\s+"`)
	extDataRe  = regexp.MustCompile(`(?m)\bdata\s+"external"`)
	sourceRe   = regexp.MustCompile(`\bsource\s*=\s*"([^"]*)"`)
	backendRe  = regexp.MustCompile(`\bbackend\s+"([^"]*)"`)
	lineCmtRe  = regexp.MustCompile(`(?m)^\s*(#|//).*$`) // solo líneas enteras: «//» también aparece en URL
	blockCmtRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	allowedSrc = regexp.MustCompile(`^(\.\.?/[A-Za-z0-9._/-]*|(registry\.opentofu\.org/)?hashicorp/(aws|random))$`)
)

// allowed extensions: código (.tf), variables (.tfvars) y datos que el código lee con file()/templatefile().
// No se admiten .tf.json ni .tofu (también son código y escaparían a estas comprobaciones).
var dataExt = map[string]bool{".tf": true, ".tfvars": true, ".tftpl": true, ".json": true, ".yaml": true, ".yml": true, ".tpl": true}

// Validate comprueba forma, tamaño y contenido. Devuelve el primer problema en un texto apto para el agente.
func (c Change) Validate() error {
	if !nameRe.MatchString(c.Name) {
		return errors.New("name: minúsculas, dígitos, punto, guion y guion bajo (1-64)")
	}
	if len(c.Files) == 0 {
		return errors.New("no hay archivos: envíe el directorio con el código de Terraform (*.tf)")
	}
	if len(c.Files) > MaxFiles {
		return fmt.Errorf("demasiados archivos (máximo %d)", MaxFiles)
	}
	total, tf, backends := 0, 0, 0
	for _, p := range SortedPaths(c.Files) {
		body := c.Files[p]
		total += len(p) + len(body)
		if total > MaxBytes {
			return fmt.Errorf("el cambio supera %d KiB", MaxBytes>>10)
		}
		if err := validPath(p); err != nil {
			return err
		}
		if !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
			return fmt.Errorf("%s: solo se admiten archivos de texto UTF-8", p)
		}
		if !strings.HasSuffix(p, ".tf") {
			continue
		}
		tf++
		code := blockCmtRe.ReplaceAllString(body, "")
		code = lineCmtRe.ReplaceAllString(code, "")
		if provRe.MatchString(code) {
			return fmt.Errorf("%s: los provisioners (local-exec, remote-exec, file) no se admiten: ejecutarían programas", p)
		}
		if extDataRe.MatchString(code) {
			return fmt.Errorf("%s: data \"external\" no se admite: ejecutaría un programa", p)
		}
		for _, m := range sourceRe.FindAllStringSubmatch(code, -1) {
			if !allowedSrc.MatchString(m[1]) {
				return fmt.Errorf("%s: source %q no se admite: solo módulos locales (./…) y los proveedores %s", p, m[1], strings.Join(AllowedProviders, ", "))
			}
		}
		for _, m := range backendRe.FindAllStringSubmatch(code, -1) {
			if m[1] != "s3" {
				return fmt.Errorf("%s: backend %q no se admite: el estado debe ser remoto (backend \"s3\")", p, m[1])
			}
			backends++
		}
	}
	if tf == 0 {
		return errors.New("no hay ningún archivo .tf")
	}
	if backends != 1 {
		return errors.New(`el código debe declarar exactamente un backend "s3" (terraform { backend "s3" { … } }): el contenedor de ejecución es desechable`)
	}
	return nil
}

func validPath(p string) error {
	if len(p) > maxPathSz || p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return fmt.Errorf("ruta %q no válida (relativa, sin «..» ni barras repetidas)", trunc(p))
	}
	segs := strings.Split(p, "/")
	if len(segs) > 6 {
		return fmt.Errorf("ruta %q: demasiados niveles", trunc(p))
	}
	for _, s := range segs {
		if !segRe.MatchString(s) || s == ".terraform" {
			return fmt.Errorf("ruta %q no válida (sin archivos ocultos ni .terraform)", trunc(p))
		}
	}
	base := segs[len(segs)-1]
	if strings.HasSuffix(base, ".tf.json") || strings.HasSuffix(base, ".tofu") || strings.HasSuffix(base, ".tofu.json") {
		return fmt.Errorf("%s: solo se admite código en archivos .tf", p)
	}
	if !dataExt[path.Ext(base)] {
		return fmt.Errorf("%s: extensión no admitida (.tf, .tfvars, .tftpl, .tpl, .json, .yaml)", p)
	}
	return nil
}

func trunc(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// SortedPaths devuelve las rutas en orden estable.
func SortedPaths(files map[string]string) []string {
	out := make([]string, 0, len(files))
	for p := range files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// FilesSHA256 es la huella del conjunto de archivos (ruta y contenido), para mostrar y registrar.
func FilesSHA256(files map[string]string) string {
	h := sha256.New()
	for _, p := range SortedPaths(files) {
		fmt.Fprintf(h, "%d:%s%d:%s", len(p), p, len(files[p]), files[p])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---------- resultado del apply ----------

// Outcome del apply según su salida: 0 aplicado; con error y sin ningún cambio empezado, no aplicado; con error tras
// empezar a cambiar recursos, indeterminado (pudo aplicarse una parte).
type Outcome int

const (
	Applied Outcome = iota
	NotApplied
	Uncertain
)

var changeMarks = []string{": Creating...", ": Modifying...", ": Destroying...", ": Still creating", ": Still modifying",
	": Still destroying", ": Creation complete", ": Modifications complete", ": Destruction complete", "Apply complete!"}

// ClassifyApply clasifica el apply por su código de salida y su salida (-no-color).
func ClassifyApply(exit int, output string) Outcome {
	if exit == 0 {
		return Applied
	}
	for _, m := range changeMarks {
		if strings.Contains(output, m) {
			return Uncertain
		}
	}
	return NotApplied
}

// PlanCounts resume `tofu show -json PLAN`: recursos a crear, cambiar, reemplazar y destruir.
type PlanCounts struct {
	Add, Change, Replace, Destroy int
}

func (p PlanCounts) String() string {
	return fmt.Sprintf("+%d ~%d ±%d -%d", p.Add, p.Change, p.Replace, p.Destroy)
}

// Empty informa si el plan no cambia nada.
func (p PlanCounts) Empty() bool { return p == PlanCounts{} }

// CountPlan lee `tofu show -json PLAN` y cuenta las acciones por recurso.
func CountPlan(planJSON []byte) (PlanCounts, error) {
	var p struct {
		ResourceChanges []struct {
			Change struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(planJSON, &p); err != nil {
		return PlanCounts{}, fmt.Errorf("plan JSON ilegible: %v", err)
	}
	var c PlanCounts
	for _, rc := range p.ResourceChanges {
		switch strings.Join(rc.Change.Actions, ",") {
		case "create":
			c.Add++
		case "update":
			c.Change++
		case "delete":
			c.Destroy++
		case "delete,create", "create,delete":
			c.Replace++
		}
	}
	return c, nil
}
