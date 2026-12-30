package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"example.com/secure-executor/internal/ws"
)

const projectUsage = "project plan|add OWNER/REPO   read the repo's " + ws.ManifestFile + " from GitHub; show or apply the plan\n" +
	"     project plan|add --file F    same, from a local file (to try a manifest before merging it)\n" +
	"     project list | stop NAME | recreate NAME | rm NAME [--volumes]"

func loadContainerConfig() (*ws.Config, error) {
	path, err := ws.DefaultConfigPath()
	if err != nil {
		return nil, err
	}
	cfg, err := ws.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	if cfg.Executor != ws.ExecutorContainer {
		return nil, fmt.Errorf("projects need the container executor (WS_EXECUTOR=container; now %s)", cfg.Executor)
	}
	return cfg, nil
}

func runProject(args []string, stdout, _ io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage:\n  ws %s", projectUsage)
	}
	switch args[0] {
	case "plan", "add":
		return projectPlanAdd(args, stdout)
	case "list":
		return projectList(stdout)
	case "rm":
		return projectRemove(args[1:], stdout)
	case "recreate":
		return projectRecreate(args[1:], stdout)
	case "stop":
		return projectStop(args[1:], stdout)
	}
	return fmt.Errorf("usage:\n  ws %s", projectUsage)
}

func projectPlanAdd(args []string, stdout io.Writer) error {
	apply := args[0] == "add"
	var src, file string
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--file" && i+1 < len(args):
			file = args[i+1]
			i++
		case src == "" && file == "" && !strings.HasPrefix(args[i], "--"):
			src = args[i]
		default:
			return fmt.Errorf("usage:\n  ws %s", projectUsage)
		}
	}
	if (src == "") == (file == "") {
		return fmt.Errorf("usage:\n  ws %s", projectUsage)
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	var f *ws.Fetched
	if file != "" {
		f, err = ws.ReadLocalManifest(file)
	} else {
		f, err = ws.FetchManifest(ws.Podman{Bin: "gh"}, src)
	}
	if err != nil {
		return err
	}
	m, conns, err := ws.ParseManifest(f.Data)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Project %s — manifest from %s\n", m.Project, f.Origin)
	for _, w := range f.Warnings() {
		fmt.Fprintf(stdout, "⚠ %s\n", w)
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now}
	if apply {
		if err := x.EnsureInfra(); err != nil {
			return err
		}
	}
	existing, err := x.Connections()
	if err != nil {
		return err
	}
	ids, err := x.Identities()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	p := ps.Get(m.Project)
	isNew := p == nil
	if isNew {
		taken := map[int]bool{}
		for _, uid := range ids {
			taken[uid] = true
		}
		if p, err = ps.New(cfg, m.Project, src, taken, time.Now()); err != nil {
			return err
		}
	}
	x.Project = p
	p.Repos = m.Repos // the scope its GitHub token should have
	p.Domains = m.AllowedDomains
	_, registered := ids[p.Identity]
	fmt.Fprintf(stdout, "Workspace: %s (agent %s, uid %d)%s%s\n", p.Container(cfg), p.Identity, p.UID,
		map[bool]string{true: " — new", false: ""}[isNew], map[bool]string{true: "", false: "; identity not registered yet"}[registered])

	acts := ws.Plan(m.Project, conns, existing, p.Identity)
	if len(acts) > 0 {
		fmt.Fprintln(stdout)
	}
	changes := ws.RenderPlan(stdout, acts)
	svcChanges := ws.DiffServices(p.Services, m.ServiceList())
	ws.RenderServiceChanges(stdout, svcChanges)
	var missing []string
	if len(m.AllowedDomains) > 0 {
		missing = ws.MissingDomains(m.AllowedDomains, baseDomains(x), cfg.ExtraDomains)
	}
	if len(missing) > 0 {
		fmt.Fprintf(stdout, "\nEgress domains the manifest asks for, not allowed yet: %s\n", strings.Join(missing, " "))
	}
	if !apply {
		if len(m.Repos) > 0 {
			if x.TokenSecret(p) == "" {
				fmt.Fprintf(stdout, "\nGitHub token: %s has none of its own yet; «ws project add» will ask for it\n", p.Name)
			}
		}
		if len(missing) > 0 {
			fmt.Fprintln(stdout, "«ws project add» will offer to allow them (or: ws domain add "+strings.Join(missing, " ")+")")
		}
		if len(svcChanges) > 0 {
			fmt.Fprintln(stdout, "«ws project add» will ask before running the services")
		}
		if changes > 0 || isNew || !registered || len(missing) > 0 || len(svcChanges) > 0 {
			fmt.Fprintf(stdout, "\nApply with: ws project add %s\n", strings.Join(args[1:], " "))
		} else {
			fmt.Fprintln(stdout, "\nNothing to change.")
		}
		return nil
	}

	if err := ps.Save(); err != nil { // the uid is reserved from here on, even if a later step is cancelled
		return err
	}
	if len(missing) > 0 {
		if err := askAllowDomains(x, missing, stdout); err != nil {
			return err
		}
	}
	recreateForServices, servicesChanged := false, false
	if len(svcChanges) > 0 {
		want := m.ServiceList()
		if askYes(fmt.Sprintf("\nRun these services for %s (images are pulled from their registries)? [Y/n] ", p.Name), stdout) {
			recreateForServices, servicesChanged = ws.NamesChanged(p.Services, want), true
			p.Services = want
			if err := ps.Save(); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(stdout, "Services not changed; run «ws project add» again to be asked again\n")
		}
	}
	if !registered {
		fmt.Fprintf(stdout, "\n== %s: register the project's agent (confirm in the executor)\n", p.Identity)
		if err := x.RegisterIdentity(p); err != nil {
			return fmt.Errorf("identity not registered: %v", err)
		}
		// Restart now, not at the end: if a later step fails (the token, the volumes), a second «ws project add»
		// finds the identity registered and would otherwise leave the executor running without it.
		if err := x.Restart(); err != nil {
			return err
		}
	}
	tokenNew, err := askProjectToken(x, p, len(m.Repos) > 0, stdout)
	if err != nil {
		return err
	}
	if (tokenNew || recreateForServices) && ws.ContainerState(x.RT, p.Container(cfg)) != "absent" {
		if recreateForServices {
			fmt.Fprintf(stdout, "· recreating the workspace so it reaches the services by name (its volumes are kept)\n")
		}
		err = x.RecreateWorkspace(p) // a running workspace only sees a new secret or network once recreated
	} else {
		err = x.EnsureWorkspace(p)
	}
	if err != nil {
		return err
	}
	if servicesChanged {
		x.RemoveStaleServices(p) // after the workspace, which leaves an unused service network once recreated
	}
	// A connection that is not added (cancelled, missing key, failed test) does not stop the rest: the workspace and
	// its repositories are still set up, and the error is reported at the end.
	var connErr error
	if changes > 0 {
		if isTerminal(os.Stdin) {
			in := bufio.NewReader(os.Stdin)
			x.AskLine = func(prompt string) (string, error) {
				fmt.Fprint(stdout, prompt)
				return in.ReadString('\n')
			}
		}
		connErr = x.Apply(acts)
	} else {
		fmt.Fprintln(stdout, "\nConnections are up to date.")
	}
	var cloneErr error
	if len(m.Repos) > 0 {
		fmt.Fprintln(stdout, "\nRepositories:")
		cloneErr = x.CloneRepos(m.Repos)
	}
	if connErr == nil && cloneErr == nil {
		fmt.Fprintf(stdout, "\nReady: ws claude %s\n", p.Name)
		return nil
	}
	var msgs []string
	if connErr != nil {
		msgs = append(msgs, fmt.Sprintf("connections: %v\n  the workspace works without them; fix the cause shown above and run «ws project add» again\n  (it only applies what is still missing)", connErr))
	}
	if cloneErr != nil {
		msgs = append(msgs, cloneErr.Error())
	}
	fmt.Fprintf(stdout, "\nPartly ready: ws claude %s works, but not everything was set up.\n", p.Name)
	return errors.New(strings.Join(msgs, "\n"))
}

func projectList(stdout io.Writer) error {
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	if len(ps.List) == 0 {
		fmt.Fprintln(stdout, "No projects yet: ws project add OWNER/REPO")
		return nil
	}
	rt := ws.Podman{}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PROJECT\tAGENT\tUID\tWORKSPACE\tSTATE\tMANIFEST")
	for _, p := range ps.List {
		src := p.Source
		if src == "" {
			src = "(local file)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", p.Name, p.Identity, p.UID, p.Container(cfg), ws.ContainerState(rt, p.Container(cfg)), src)
	}
	return tw.Flush()
}

func projectRemove(args []string, stdout io.Writer) error {
	if len(args) == 0 || len(args) > 2 || (len(args) == 2 && args[1] != "--volumes") {
		return errors.New("usage: ws project rm NAME [--volumes]")
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	p := ps.Get(args[0])
	if p == nil {
		return fmt.Errorf("no project %q", args[0])
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	if err := x.EnsureExecutor(); err != nil {
		return err
	}
	ids, err := x.Identities()
	if err != nil {
		return err
	}
	if _, ok := ids[p.Identity]; ok {
		fmt.Fprintf(stdout, "== %s: remove the agent and all its grants (confirm in the executor)\n", p.Identity)
		if err := x.RevokeIdentity(p.Identity); err != nil {
			return err
		}
		if err := x.Restart(); err != nil {
			return err
		}
	}
	if ws.ContainerState(x.RT, p.Container(cfg)) != "absent" {
		if _, err := x.RT.Output("rm", "-f", "-t", "2", p.Container(cfg)); err != nil {
			return err
		}
	}
	p.Services = nil
	x.RemoveStaleServices(p) // all of them, and their network
	if len(args) == 2 {
		for _, v := range []string{p.HomeVolume, p.WorkVolume} {
			if _, err := x.RT.Output("volume", "rm", v); err != nil {
				fmt.Fprintf(stdout, "⚠ volume %s not removed: %v\n", v, err)
			}
		}
	} else {
		fmt.Fprintf(stdout, "· volumes kept: %s, %s (remove them with --volumes)\n", p.HomeVolume, p.WorkVolume)
	}
	ps.Remove(p.Name)
	if err := ps.Save(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✓ project %s removed (its connections stay in the executor; remove them with «ws conn rm»)\n", p.Name)
	return nil
}

// runClaude and runShell open the project's workspace.
func runClaude(args []string, stdout, stderr io.Writer) error {
	return openWorkspace(args, stdout, true, func(p *ws.Project, rest []string) []string {
		return append([]string{"claude", "--dangerously-skip-permissions"}, rest...)
	})
}

func runShell(args []string, stdout, stderr io.Writer) error {
	return openWorkspace(args, stdout, false, func(*ws.Project, []string) []string { return []string{"bash", "-l"} })
}

func openWorkspace(args []string, stdout io.Writer, needClaude bool, cmd func(*ws.Project, []string) []string) error {
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	if len(ps.List) == 0 {
		return errors.New("no projects yet:\n" + ws.StartSteps("PROJECT", ws.ManifestFile, "OWNER/REPO"))
	}
	sel, rest := "", args
	if len(args) > 0 && ps.Get(args[0]) != nil {
		sel, rest = args[0], args[1:]
	}
	p, err := ps.ProjectByArg(sel)
	if err != nil {
		return err
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	if err := x.EnsureInfra(); err != nil {
		return err
	}
	if err := x.EnsureWorkspace(p); err != nil {
		return err
	}
	if needClaude {
		if err := x.EnsureClaude(); err != nil {
			return err
		}
	}
	return x.RT.Interactive(append([]string{"exec", "-it", "--workdir", "/workspace", p.Container(cfg)}, cmd(p, rest)...)...)
}

func projectRecreate(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: ws project recreate NAME")
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	p := ps.Get(args[0])
	if p == nil {
		return fmt.Errorf("no project %q", args[0])
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	if err := x.EnsureInfra(); err != nil {
		return err
	}
	return x.RecreateWorkspace(p)
}

const secretUsage = "secret github PROJECT [--remove]  replace or remove the project's GitHub token («project add» asks for the first one)"

// runSecret stores or removes a project's own GitHub token.
func runSecret(args []string, stdout, _ io.Writer) error {
	if len(args) < 2 || args[0] != "github" || args[1] == "--remove" {
		return fmt.Errorf("usage: ws %s", secretUsage)
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	p := ps.Get(args[1])
	if p == nil {
		return fmt.Errorf("no project %q (ws project list)", args[1])
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	name := p.GitHubSecret(cfg)
	switch {
	case len(args) == 3 && args[2] == "--remove":
		if _, err := x.RT.Output("secret", "rm", name); err != nil {
			fmt.Fprintf(stdout, "%s had no token of its own\n", p.Name)
		} else {
			fmt.Fprintf(stdout, "✓ %s's token removed\n", p.Name)
		}
	case len(args) == 2:
		githubTokenHelp(stdout, p)
		t, err := ws.ReadSecretLine("GitHub token for "+p.Name+" (not shown): ", stdout)
		if err != nil {
			return err
		}
		if t == "" {
			return errors.New("empty token: nothing stored")
		}
		if err := x.StoreSecret(name, t); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "✓ stored as Podman secret %s\n", name)
	default:
		return fmt.Errorf("usage: ws %s", secretUsage)
	}
	if ws.ContainerState(x.RT, p.Container(cfg)) != "absent" {
		fmt.Fprintf(stdout, "⚠ the running workspace does not see the change until it is recreated: ws project recreate %s\n"+
			"  (its volumes are kept; leave any Claude session in it first)\n", p.Name)
	}
	return nil
}

// githubTokenHelp says which GitHub token to create for a project.
func githubTokenHelp(w io.Writer, p *ws.Project) {
	fmt.Fprintf(w, "Create a fine-grained token (GitHub → Settings → Developer settings → Fine-grained tokens)\n"+
		"  repository access: ONLY %s's repositories", p.Name)
	if len(p.Repos) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(p.Repos, ", "))
	}
	fmt.Fprintln(w, "\n  permissions: Contents and Pull requests read and write, Actions read (so the agent can see CI\n"+
		"  results; Metadata read comes with them) and an expiry date.")
}

// askProjectToken asks for the project's own GitHub token when it has repositories and none yet, so the workspace
// is created with it and the clones work at once. Enter skips it. It reports whether a token was stored.
func askProjectToken(x *ws.Executor, p *ws.Project, hasRepos bool, stdout io.Writer) (bool, error) {
	if !hasRepos {
		return false, nil
	}
	if x.TokenSecret(p) != "" {
		return false, nil
	}
	fmt.Fprintf(stdout, "\n== %s: GitHub token of the project\n", p.Name)
	githubTokenHelp(stdout, p)
	t, err := ws.ReadSecretLine("GitHub token for "+p.Name+" (not shown; Enter to skip): ", stdout)
	switch {
	case err != nil:
		fmt.Fprintf(stdout, "⚠ token not asked (%v); later: ws secret github %s\n", err, p.Name)
		return false, nil
	case t == "":
		fmt.Fprintf(stdout, "· skipped: private repositories will not clone; later: ws secret github %s\n", p.Name)
		return false, nil
	}
	if err := x.StoreSecret(p.GitHubSecret(x.Cfg), t); err != nil {
		return false, err
	}
	fmt.Fprintf(stdout, "✓ stored as Podman secret %s\n", p.GitHubSecret(x.Cfg))
	return true, nil
}

func mustConfigPath() string {
	p, _ := ws.DefaultConfigPath()
	return p
}

// projectStop stops one project's workspace. The executor, the proxy and other projects keep running; «ws claude
// NAME» starts it again.
func projectStop(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: ws project stop NAME")
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return err
	}
	p := ps.Get(args[0])
	if p == nil {
		return fmt.Errorf("no project %q (ws project list)", args[0])
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now, Project: p}
	return x.StopWorkspace(p)
}

// askYes asks a yes/no question that defaults to yes. Without a terminal the answer is no.
func askYes(prompt string, stdout io.Writer) bool {
	if !isTerminal(os.Stdin) {
		fmt.Fprintln(stdout, strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(prompt), "[Y/n]"))+" — no terminal to ask: no")
		return false
	}
	fmt.Fprint(stdout, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "y", "yes", "s", "si", "sí":
		return true
	}
	return false
}

// askAllowDomains offers to allow the egress domains a manifest asks for (only the proxy is recreated). Without a
// terminal, or when declined, it says how to allow them later.
func askAllowDomains(x *ws.Executor, missing []string, stdout io.Writer) error {
	later := "ws domain add " + strings.Join(missing, " ")
	if !isTerminal(os.Stdin) {
		fmt.Fprintf(stdout, "\nEgress domains not allowed: allow them with «%s»\n", later)
		return nil
	}
	fmt.Fprintf(stdout, "\nAllow the workspaces to reach %s (and subdomains)? [Y/n] ", strings.Join(missing, " "))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "y", "yes", "s", "si", "sí":
		return allowDomains(x, missing)
	}
	fmt.Fprintf(stdout, "Not allowed; later: %s\n", later)
	return nil
}
