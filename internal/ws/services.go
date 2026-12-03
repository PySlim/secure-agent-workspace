package ws

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Services are throwaway containers a project's tests need (a database, a cache, a queue), declared in the manifest
// and started by ws next to the workspace, like the «services:» of a CI job. The agent reaches them by name over a
// network of their own; it never gets a container runtime. They have no internet (their network is internal), no
// volumes of the host and no credentials, and their data goes away when they are recreated.
//
//	services:
//	  db:
//	    image: postgres:16                 # short names are Docker Hub images (docker.io/library/postgres:16)
//	    env: {POSTGRES_PASSWORD: test}     # test values only: the manifest is in the repository
//	    command: [postgres, -c, fsync=off] # optional
//	    memory: 1g                         # optional (default 1g)

// MaxServices limits how many services a project may declare.
const MaxServices = 8

const defaultServiceMemory = "1g"

// ManifestService is one entry of the manifest's «services:».
type ManifestService struct {
	Image   string            `yaml:"image"`
	Env     map[string]string `yaml:"env"`
	Command []string          `yaml:"command"`
	Memory  string            `yaml:"memory"`
}

// Service is a validated service, as the project registry keeps it (image normalized, defaults filled).
type Service struct {
	Name    string            `json:"name"`
	Image   string            `json:"image"`
	Env     map[string]string `json:"env,omitempty"`
	Command []string          `json:"command,omitempty"`
	Memory  string            `json:"memory"`
}

var (
	serviceNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	imageRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[a-f0-9]{64})?$`)
	envKeyRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	svcMemoryRe   = regexp.MustCompile(`^[1-9][0-9]{0,5}[mg]$`)
)

// NormalizeImage writes a Docker-Hub short name in full (postgres:16 → docker.io/library/postgres:16), so Podman never
// has to ask which registry a short name means (it cannot ask without a terminal).
func NormalizeImage(img string) string {
	first, _, hasSlash := strings.Cut(img, "/")
	switch {
	case !hasSlash:
		return "docker.io/library/" + img
	case !strings.ContainsAny(first, ".:") && first != "localhost":
		return "docker.io/" + img
	}
	return img
}

func resolveServices(ms map[string]ManifestService) ([]Service, error) {
	if len(ms) > MaxServices {
		return nil, fmt.Errorf("services: at most %d", MaxServices)
	}
	var out []Service
	for name, m := range ms {
		if !serviceNameRe.MatchString(name) {
			return nil, fmt.Errorf("services.%s: names are lowercase letters, digits and dashes (up to 31 chars): the agent reaches the service by this name", name)
		}
		if m.Image == "" {
			return nil, fmt.Errorf("services.%s: image is required (e.g. postgres:16)", name)
		}
		if !imageRe.MatchString(m.Image) {
			return nil, fmt.Errorf("services.%s: image %q is not an image reference (e.g. postgres:16, ghcr.io/org/app:1.2)", name, m.Image)
		}
		for k, v := range m.Env {
			if !envKeyRe.MatchString(k) {
				return nil, fmt.Errorf("services.%s.env: %q is not a variable name", name, k)
			}
			if strings.ContainsAny(v, "\n\r\x00") {
				return nil, fmt.Errorf("services.%s.env.%s: one line only", name, k)
			}
		}
		if len(m.Command) > 32 {
			return nil, fmt.Errorf("services.%s.command: at most 32 arguments", name)
		}
		for _, a := range m.Command {
			if strings.ContainsRune(a, '\x00') {
				return nil, fmt.Errorf("services.%s.command: invalid argument", name)
			}
		}
		s := Service{Name: name, Image: NormalizeImage(m.Image), Env: m.Env, Command: m.Command, Memory: def(m.Memory, defaultServiceMemory)}
		if !svcMemoryRe.MatchString(s.Memory) {
			return nil, fmt.Errorf("services.%s.memory %q: a size like 512m or 2g", name, s.Memory)
		}
		if len(s.Env) == 0 {
			s.Env = nil
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Spec is a short hash of everything a service is created from; a container whose label differs is recreated.
func (s Service) Spec() string {
	b, _ := json.Marshal(s) // map keys are sorted by encoding/json
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:6])
}

func (s Service) String() string {
	t := s.Name + " (" + s.Image
	if len(s.Env) > 0 {
		keys := make([]string, 0, len(s.Env))
		for k := range s.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t += "; env " + strings.Join(keys, ", ")
	}
	if len(s.Command) > 0 {
		t += "; command " + strings.Join(s.Command, " ")
	}
	if s.Memory != defaultServiceMemory {
		t += "; memory " + s.Memory
	}
	return t + ")"
}

// ServiceNetwork is the internal network a project's services share with its workspace (and nothing else, so other
// projects cannot reach them). Project names have no «_», so these names cannot clash with a workspace's.
func (p *Project) ServiceNetwork(cfg *Config) string { return cfg.Name + "-" + p.Name + "_svc" }

// ServiceContainer is the container name of one of the project's services.
func (p *Project) ServiceContainer(cfg *Config, name string) string {
	return cfg.Name + "-" + p.Name + "_" + name
}

// ServiceNames lists the names of the services (what the workspace resolves and keeps out of the proxy).
func ServiceNames(ss []Service) []string {
	var n []string
	for _, s := range ss {
		n = append(n, s.Name)
	}
	return n
}

// ServiceArgs builds «podman run» for a service: no capabilities beyond what database images need to drop to their
// own user, no new privileges, limits, only the project's service network, and labels that tie it to the project
// (so «ws stop» and «ws recreate» include it) and to its spec.
func ServiceArgs(cfg *Config, p *Project, s Service) []string {
	a := []string{"run", "-d", "--pull", "missing", "--name", p.ServiceContainer(cfg, s.Name), "--hostname", s.Name,
		"--uidmap", "0:1:65536", "--gidmap", "0:1:65536",
		"--cap-drop", "ALL", "--cap-add", "CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "1024", "--memory", s.Memory, "--stop-timeout", "5",
		"--network", p.ServiceNetwork(cfg), "--network-alias", s.Name,
		"--label", "claude-ws.project=" + p.Name, "--label", "claude-ws.service=" + s.Name,
		"--label", "claude-ws.service-spec=" + s.Spec(),
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a = append(a, "-e", k+"="+s.Env[k])
	}
	return append(append(a, s.Image), s.Command...)
}

// EnsureServices creates the project's service network and services, recreates those whose spec changed (their data
// goes) and starts stopped ones. A service that fails is reported and does not stop the others or the workspace.
func (x *Executor) EnsureServices(p *Project) error {
	if len(p.Services) == 0 {
		return nil
	}
	net := p.ServiceNetwork(x.Cfg)
	if _, err := x.RT.Output("network", "exists", net); err != nil {
		if _, err := x.RT.Output("network", "create", "--internal", net); err != nil {
			return fmt.Errorf("network %s for the services: %v", net, networkHint(err))
		}
	}
	var failed []string
	for _, s := range p.Services {
		if err := x.ensureService(p, s); err != nil {
			fmt.Fprintf(x.Out, "⚠ service %s: %v\n", s.Name, err)
			failed = append(failed, s.Name)
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(x.Out, "  the workspace works without them; see «podman logs %s», fix the manifest and run «ws project add» again\n",
			p.ServiceContainer(x.Cfg, failed[0]))
	}
	return nil
}

func (x *Executor) ensureService(p *Project, s Service) error {
	name := p.ServiceContainer(x.Cfg, s.Name)
	state := ContainerState(x.RT, name)
	if state != "absent" {
		spec, _ := x.RT.Output("container", "inspect", "--format", `{{index .Config.Labels "claude-ws.service-spec"}}`, name)
		if strings.TrimSpace(spec) == s.Spec() {
			if state == "running" {
				return nil
			}
			_, err := x.RT.Output("start", name)
			return networkHint(err)
		}
		if _, err := x.RT.Output("rm", "-f", "-v", "-t", "2", name); err != nil {
			return err
		}
		fmt.Fprintf(x.Out, "· service %s changed: recreated (its data starts empty)\n", s.Name)
	}
	if _, err := x.RT.Output(ServiceArgs(x.Cfg, p, s)...); err != nil {
		return networkHint(err)
	}
	fmt.Fprintf(x.Out, "✓ service %s started (%s), reachable from the workspace as «%s»\n", s.Name, s.Image, s.Name)
	return nil
}

// projectServiceContainers lists the service containers of a project that exist, declared or not.
func (x *Executor) projectServiceContainers(p *Project) []string {
	out, err := x.RT.Output("ps", "-a", "--format", "{{.Names}}", "--filter", "label=claude-ws.project="+p.Name, "--filter", "label=claude-ws.service")
	if err != nil {
		return nil
	}
	return strings.Fields(out)
}

// RemoveStaleServices removes service containers of the project that are no longer declared, and the service network
// when no service is left.
func (x *Executor) RemoveStaleServices(p *Project) {
	keep := map[string]bool{}
	for _, s := range p.Services {
		keep[p.ServiceContainer(x.Cfg, s.Name)] = true
	}
	for _, c := range x.projectServiceContainers(p) {
		if keep[c] {
			continue
		}
		if _, err := x.RT.Output("rm", "-f", "-v", "-t", "2", c); err != nil {
			fmt.Fprintf(x.Out, "⚠ %s not removed: %v\n", c, err)
			continue
		}
		fmt.Fprintf(x.Out, "· %s removed (no longer in the manifest)\n", c)
	}
	if len(p.Services) == 0 {
		if _, err := x.RT.Output("network", "exists", p.ServiceNetwork(x.Cfg)); err == nil {
			_, _ = x.RT.Output("network", "rm", p.ServiceNetwork(x.Cfg))
		}
	}
}

// StopServices stops the project's running services.
func (x *Executor) StopServices(p *Project) {
	for _, c := range x.projectServiceContainers(p) {
		if ContainerState(x.RT, c) == "running" {
			if _, err := x.RT.Output("stop", "-t", "5", c); err != nil {
				fmt.Fprintf(x.Out, "⚠ %v\n", err)
				continue
			}
			fmt.Fprintf(x.Out, "✓ %s stopped\n", c)
		}
	}
}

// ServiceChange is one line of the difference between the services a project runs and those its manifest declares.
type ServiceChange struct {
	Kind    string // add | change | remove
	Service Service
}

// DiffServices compares the services in use with the declared ones.
func DiffServices(have, want []Service) []ServiceChange {
	var out []ServiceChange
	for _, w := range want {
		i := slices.IndexFunc(have, func(h Service) bool { return h.Name == w.Name })
		switch {
		case i < 0:
			out = append(out, ServiceChange{"add", w})
		case have[i].Spec() != w.Spec():
			out = append(out, ServiceChange{"change", w})
		}
	}
	for _, h := range have {
		if !slices.ContainsFunc(want, func(w Service) bool { return w.Name == h.Name }) {
			out = append(out, ServiceChange{"remove", h})
		}
	}
	return out
}

// RenderServiceChanges prints the difference for a plan.
func RenderServiceChanges(w io.Writer, cs []ServiceChange) {
	if len(cs) == 0 {
		return
	}
	fmt.Fprintln(w, "\nServices (test containers next to the workspace, reachable by name; no internet, no host volumes):")
	for _, c := range cs {
		switch c.Kind {
		case "add":
			fmt.Fprintf(w, "  + %s\n", c.Service)
		case "change":
			fmt.Fprintf(w, "  ~ %s — recreated: its data starts empty\n", c.Service)
		case "remove":
			fmt.Fprintf(w, "  - %s\n", c.Service.Name)
		}
	}
}

// NamesChanged reports whether the set of service names differs (the workspace must then be recreated: it joins the
// service network and keeps those names out of the proxy only when it is created).
func NamesChanged(have, want []Service) bool {
	a, b := ServiceNames(have), ServiceNames(want)
	sort.Strings(a)
	sort.Strings(b)
	return !slices.Equal(a, b)
}
