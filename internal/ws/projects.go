package ws

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A project gets its own workspace container, volumes and agent identity; the executor and the egress proxy are
// shared. The executor tells agents apart by uid (SO_PEERCRED through the shared user-namespace mapping), and the
// workspace runs its agent with that uid and no capabilities, so it cannot pose as another project.

type Project struct {
	Name       string    `json:"name"`
	Identity   string    `json:"identity"`           // executor identity: claude-<name>
	UID        int       `json:"uid"`                // agent uid inside the containers
	Source     string    `json:"source"`             // owner/repo the manifest is read from ("" = local file)
	Repos      []string  `json:"repos,omitempty"`    // repositories of the manifest (scope of the project's GitHub token)
	Domains    []string  `json:"domains,omitempty"`  // allowed_domains of the manifest (what «ws domain ls» checks)
	Services   []Service `json:"services,omitempty"` // services accepted at «ws project add» (services.go)
	HomeVolume string    `json:"home_volume"`
	WorkVolume string    `json:"work_volume"`
	Created    time.Time `json:"created"`
}

type Projects struct {
	path string
	List []Project `json:"projects"`
}

const (
	firstProjectUID = 1001
	serviceUID      = 1100 // «secex», the executor's service user (images/executor/Containerfile)
	socketGID       = 1000 // group of the executor's agent socket
	legacyUID       = 1000 // never given to a project: the single workspace of earlier versions ran as it
)

var projectNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,23}$`)

// ProjectsPath is the registry next to the configuration file.
func ProjectsPath(cfg *Config) string { return filepath.Join(filepath.Dir(cfg.Path), "projects.json") }

func LoadProjects(cfg *Config) (*Projects, error) {
	ps := &Projects{path: ProjectsPath(cfg)}
	b, err := os.ReadFile(ps.path)
	if errors.Is(err, os.ErrNotExist) {
		return ps, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, ps); err != nil {
		return nil, fmt.Errorf("%s: %v", ps.path, err)
	}
	return ps, nil
}

// Save writes the registry sorted by name. It sorts a copy: callers hold pointers into ps.List (Get, New), and
// sorting in place would leave them pointing at another project (a new project named before an existing one then
// registered the existing project's identity).
func (ps *Projects) Save() error {
	sorted := Projects{List: slices.Clone(ps.List)}
	sort.Slice(sorted.List, func(i, j int) bool { return sorted.List[i].Name < sorted.List[j].Name })
	b, err := json.MarshalIndent(sorted, "", "  ")
	if err != nil {
		return err
	}
	tmp := ps.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, ps.path)
}

func (ps *Projects) Get(name string) *Project {
	for i := range ps.List {
		if ps.List[i].Name == name {
			return &ps.List[i]
		}
	}
	return nil
}

// New registers a project with the next free uid (skipping the service user and any uid the executor already
// knows). It does not touch containers or the executor.
func (ps *Projects) New(cfg *Config, name, source string, taken map[int]bool, now time.Time) (*Project, error) {
	if !projectNameRe.MatchString(name) {
		return nil, fmt.Errorf("project name %q: lowercase letters, digits and dashes (2-24 chars)", name)
	}
	if ps.Get(name) != nil {
		return nil, fmt.Errorf("project %q already exists", name)
	}
	used := map[int]bool{serviceUID: true, legacyUID: true}
	for k := range taken {
		used[k] = true
	}
	for _, p := range ps.List {
		used[p.UID] = true
	}
	uid := firstProjectUID
	for used[uid] {
		uid++
	}
	p := Project{Name: name, Identity: "claude-" + name, UID: uid, Source: source,
		HomeVolume: cfg.Name + "-" + name + "-home", WorkVolume: cfg.Name + "-" + name + "-work", Created: now.UTC()}
	ps.List = append(ps.List, p)
	return ps.Get(name), nil
}

func (ps *Projects) Remove(name string) {
	var keep []Project
	for _, p := range ps.List {
		if p.Name != name {
			keep = append(keep, p)
		}
	}
	ps.List = keep
}

// Container is the project's workspace container name.
func (p *Project) Container(cfg *Config) string { return cfg.Name + "-" + p.Name }

// User is the --user value for the project's agent.
// User is the uid:gid the workspace container is created with (with --group-add for the executor's socket).
// Commands run in it with «podman exec» and no --user: they get that user and its groups. Passing --user to exec
// drops the --group-add groups on Podman 4.9 (Ubuntu 24.04), and with them the agent's access to the executor.
func (p *Project) User() string { return strconv.Itoa(p.UID) + ":" + strconv.Itoa(p.UID) }

// volumeMarker keeps a project volume non-empty, so Podman stops resetting its owner (see EnsureWorkspace).
const volumeMarker = ".claude-ws-volume"

// BuiltinSkills are shipped in the workspace image from the repository's skill/ directory
// (workspace/images/workspace/Containerfile), so WS_SKILLS entries with these names are not mounted.
var BuiltinSkills = map[string]bool{"db": true, "logbook": true, "aws": true, "mail": true}

// WorkspaceArgs builds «podman run» for a project's workspace: no capabilities, no new privileges, read-only root,
// internal network behind the egress proxy, executor socket and CLI read-only, with the project's own uid, volumes
// and name.
func WorkspaceArgs(cfg *Config, p *Project, skills []string, ghSecret string) []string {
	proxy := "http://" + cfg.EgressContainer() + ":8888"
	name := p.Container(cfg)
	// The services' names stay out of the proxy, so HTTP clients reach them directly.
	noProxy := strings.Join(append([]string{"localhost", "127.0.0.1"}, ServiceNames(p.Services)...), ",")
	a := []string{"run", "-d", "--name", name, "--hostname", name,
		"--uidmap", "0:1:65536", "--gidmap", "0:1:65536",
		"--user", p.User(), "--group-add", strconv.Itoa(socketGID),
		"--passwd-entry", fmt.Sprintf("%s:*:%d:%d:Claude Code (%s):/home/claude:/bin/bash", p.Identity, p.UID, p.UID, p.Name),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--read-only-tmpfs", "--tmpfs", "/tmp:rw,nosuid,nodev,size=4g",
		"--pids-limit", cfg.Pids, "--memory", cfg.Memory, "--init", "--stop-timeout", "2",
		"--network", cfg.Name + "-int",
		"--label", "claude-ws.project=" + p.Name,
		"-e", "HOME=/home/claude",
		"-e", "WS_PROJECT=" + p.Name, "-e", "WS_REPOS=" + strings.Join(p.Repos, " "), // read by the agent (CLAUDE.md)
		"-e", "HTTPS_PROXY=" + proxy, "-e", "HTTP_PROXY=" + proxy, "-e", "https_proxy=" + proxy, "-e", "http_proxy=" + proxy,
		"-e", "NO_PROXY=" + noProxy, "-e", "no_proxy=" + noProxy,
		"-v", p.HomeVolume + ":/home/claude", "-v", p.WorkVolume + ":/workspace",
		"-v", cfg.Name + "-agent-sock:/run/secure-executor:ro", "-v", cfg.Name + "-secex-bin:/opt/secex-bin:ro",
		// ~/.local/bin last: Claude Code, installed by EnsureClaude (NPM_CONFIG_PREFIX), never shadows the system.
		"-e", "PATH=/opt/secex-bin:/usr/local/sbin:/usr/local/bin:/usr/bin:/home/claude/.local/bin",
		"-e", "NPM_CONFIG_PREFIX=/home/claude/.local",
	}
	if ClaudePinned(cfg.ClaudeVersion) {
		a = append(a, "-e", "DISABLE_AUTOUPDATER=1") // WS_CLAUDE_VERSION fixes the version
	}
	if cfg.GitName != "" {
		a = append(a, "-e", "GIT_AUTHOR_NAME="+cfg.GitName, "-e", "GIT_COMMITTER_NAME="+cfg.GitName)
	}
	if cfg.GitEmail != "" {
		a = append(a, "-e", "GIT_AUTHOR_EMAIL="+cfg.GitEmail, "-e", "GIT_COMMITTER_EMAIL="+cfg.GitEmail)
	}
	if ghSecret != "" {
		a = append(a, "--secret", ghSecret+",type=env,target=GH_TOKEN")
	}
	if len(p.Services) > 0 {
		// The services' network (internal, only this project's); WS_SERVICES tells the agent what is there (CLAUDE.md).
		var desc []string
		for _, s := range p.Services {
			desc = append(desc, s.Name+"="+s.Image)
		}
		a = append(a, "--network", p.ServiceNetwork(cfg), "-e", "WS_SERVICES="+strings.Join(desc, " "))
	}
	for _, s := range skills {
		a = append(a, "-v", filepath.Join(cfg.SkillsDir, s)+":/home/claude/.claude/skills/"+s+":ro")
	}
	return append(a, cfg.Image)
}

// EnsureWorkspace creates the project's volumes (owned by its uid) and container if missing, and starts it.
func (x *Executor) EnsureWorkspace(p *Project) error {
	name := p.Container(x.Cfg)
	if err := x.EnsureServices(p); err != nil { // first: the workspace joins their network when it is created
		return err
	}
	switch ContainerState(x.RT, name) {
	case "running":
		return nil
	case "absent":
	default:
		_, err := x.RT.Output("start", name)
		return networkHint(err)
	}
	if _, err := x.RT.Output("image", "exists", x.Cfg.Image); err != nil {
		return fmt.Errorf("image %s is missing: run «ws build»", x.Cfg.Image)
	}
	for _, v := range []string{p.HomeVolume, p.WorkVolume} {
		if _, err := x.RT.Output("volume", "exists", v); err != nil {
			if _, err := x.RT.Output("volume", "create", v); err != nil {
				return err
			}
		}
	}
	// Hand the volumes to the project's uid (they start owned by root, or by the previous owner when adopted).
	// While a volume is empty, Podman gives its mount point the owner of the image directory (uid 1000) on every
	// mount, which would undo the chown on the workspace's start. So the volumes are mounted at their real paths
	// (the copy-up of the image's /home/claude happens here) and get a marker file, then the chown.
	// Before idmapped mounts (Podman < 5, e.g. Ubuntu 24.04's 4.9), the first container with this uid map makes a
	// chowned copy of the whole image: minutes of silence that look like a hang (seen on a clean Ubuntu 24.04).
	if x.Out != nil {
		fmt.Fprintln(x.Out, "preparing the project's volumes (after a new image, older Podman versions copy it first: this can take a few minutes)…")
	}
	if _, err := x.RT.Output("run", "--rm", "--uidmap", "0:1:65536", "--gidmap", "0:1:65536", "--user", "0:0",
		"--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN,DAC_OVERRIDE,FOWNER",
		"-v", p.HomeVolume+":/home/claude", "-v", p.WorkVolume+":/workspace", x.Cfg.Image,
		"sh", "-c", "touch /home/claude/"+volumeMarker+" /workspace/"+volumeMarker+
			" && chown -R "+p.User()+" /home/claude /workspace"); err != nil {
		return fmt.Errorf("preparing volumes: %v", err)
	}
	var skills []string
	for _, s := range x.Cfg.Skills {
		if BuiltinSkills[s] {
			continue // shipped in the image (/etc/claude-code/.claude/skills): mounting it again would duplicate it
		}
		if fi, err := os.Stat(filepath.Join(x.Cfg.SkillsDir, s)); err == nil && fi.IsDir() {
			skills = append(skills, s)
		} else {
			fmt.Fprintf(x.Out, "⚠ skill %q not found in %s\n", s, x.Cfg.SkillsDir)
		}
	}
	if _, err := x.RT.Output(WorkspaceArgs(x.Cfg, p, skills, x.TokenSecret(p))...); err != nil {
		return networkHint(err)
	}
	fmt.Fprintf(x.Out, "✓ workspace %s created (agent %s, uid %d)\n", name, p.Identity, p.UID)
	return nil
}

// EnsureInfra starts the shared containers (executor, egress) when they exist but are stopped, and checks that the
// proxy works.
func (x *Executor) EnsureInfra() error {
	if err := x.ensureStarted(x.Cfg.ExecutorContainer(), x.Cfg.EgressContainer()); err != nil {
		return err
	}
	return x.waitEgress()
}

// EnsureExecutor starts only the executor, for what needs no internet (removing a project).
func (x *Executor) EnsureExecutor() error { return x.ensureStarted(x.Cfg.ExecutorContainer()) }

func (x *Executor) ensureStarted(containers ...string) error {
	for _, c := range containers {
		switch ContainerState(x.RT, c) {
		case "running":
		case "absent":
			return fmt.Errorf("%s does not exist: run «ws start» once to create the shared containers", c)
		default:
			if _, err := x.RT.Output("start", c); err != nil {
				return networkHint(err)
			}
		}
	}
	return nil
}

// Identities reads the identities the executor knows.
func (x *Executor) Identities() (map[string]int, error) {
	if err := x.requireExecutor(); err != nil {
		return nil, err
	}
	out, err := x.RT.Output("exec", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "list", "--json")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Identities []struct {
			Name string `json:"name"`
			UID  int    `json:"uid"`
		} `json:"identities"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err
	}
	if doc.Identities == nil {
		return nil, errors.New("the executor is too old to list identities: rebuild it with «ws build executor»")
	}
	ids := map[string]int{}
	for _, i := range doc.Identities {
		ids[i.Name] = i.UID
	}
	return ids, nil
}

// RegisterIdentity registers the project's agent in the executor (reviewed and confirmed in its terminal).
func (x *Executor) RegisterIdentity(p *Project) error {
	return x.change("identity-"+p.Name, "register-container", "--identity", p.Identity, "--uid", strconv.Itoa(p.UID))
}

// RevokeIdentity removes an agent identity and all its grants (reviewed and confirmed in the executor's terminal).
func (x *Executor) RevokeIdentity(identity string) error {
	return x.change("revoke-"+identity, "revoke-container", "--identity", identity)
}

// ProjectByArg resolves the project a command acts on: the named one, or the only one there is.
func (ps *Projects) ProjectByArg(arg string) (*Project, error) {
	if arg != "" {
		if p := ps.Get(arg); p != nil {
			return p, nil
		}
		return nil, fmt.Errorf("no project %q (ws project list)", arg)
	}
	switch len(ps.List) {
	case 0:
		return nil, errors.New("no projects yet: ws project add OWNER/REPO")
	case 1:
		return &ps.List[0], nil
	}
	var names []string
	for _, p := range ps.List {
		names = append(names, p.Name)
	}
	return nil, fmt.Errorf("several projects (%s): name one", strings.Join(names, ", "))
}
