package ws

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Fetched is a manifest and where it came from.
type Fetched struct {
	Data      []byte
	Origin    string // "owner/repo@branch (commit abc1234)" or a local path
	Protected bool   // the branch it was read from is protected on GitHub
	Local     bool   // read from a local file: not the reviewed copy
}

var ownerRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// FetchManifest reads the manifest from the default branch of a GitHub repository with the developer's gh session on
// the host, never from the agent's working copy (which the agent can edit). It pins the commit first and reads the
// file at that commit, so the plan and the file cannot come from different versions.
func FetchManifest(gh Runtime, repo string) (*Fetched, error) {
	if !ownerRepoRe.MatchString(repo) {
		return nil, fmt.Errorf("%q: expected owner/repo", repo)
	}
	q := func(args ...string) (string, error) {
		out, err := gh.Output(args...)
		switch {
		case err == nil:
			return strings.TrimSpace(out), nil
		case isNotFound(err):
			return "", fmt.Errorf("%v\n  repository %s not found, or not visible to the account gh is logged in with on this machine:\n"+
				"  check the name (git remote get-url origin) and the account («gh auth status»; an organization may require\n"+
				"  SSO authorization). Before the manifest is merged, use «ws project add --file %s»", err, repo, ManifestFile)
		}
		return "", fmt.Errorf("%v (is gh installed and logged in? «gh auth status»)", err)
	}
	branch, err := q("api", "repos/"+repo, "--jq", ".default_branch")
	if err != nil {
		return nil, err
	}
	sha, err := q("api", "repos/"+repo+"/commits/"+branch, "--jq", ".sha")
	if err != nil {
		return nil, err
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(sha) {
		return nil, fmt.Errorf("unexpected commit id %q", sha)
	}
	data, err := gh.Output("api", "-H", "Accept: application/vnd.github.raw+json", "repos/"+repo+"/contents/"+ManifestFile+"?ref="+sha)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%s is not on %s@%s yet: merge it through a pull request, or try it first with «ws project add --file %s» from the clone",
				ManifestFile, repo, branch, ManifestFile)
		}
		return nil, fmt.Errorf("%s not read from %s@%s: %v", ManifestFile, repo, branch, err)
	}
	prot, _ := q("api", "repos/"+repo+"/branches/"+branch, "--jq", ".protected")
	return &Fetched{Data: []byte(data), Origin: fmt.Sprintf("%s@%s (commit %s)", repo, branch, sha[:7]), Protected: prot == "true"}, nil
}

// isNotFound reports a «gh api» 404 ("gh: Not Found (HTTP 404)").
func isNotFound(err error) bool {
	return strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "Not Found")
}

// ReadLocalManifest reads a manifest file for testing a manifest before it is merged.
func ReadLocalManifest(file string) (*Fetched, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return &Fetched{Data: data, Origin: file, Local: true}, nil
}

// Warnings about where the manifest came from.
func (f *Fetched) Warnings() []string {
	switch {
	case f.Local:
		return []string{"read from a local file, not from the reviewed default branch: use it only to try a manifest out"}
	case !f.Protected:
		return []string{"the default branch is not protected: anyone (or an agent with push access) could change these permissions; protect it and put " + ManifestFile + " under CODEOWNERS"}
	}
	return nil
}

// Executor is how the launcher drives the executor and the workspace containers.
type Executor struct {
	Cfg     *Config
	RT      Runtime
	Out     io.Writer
	Now     func() time.Time
	Project *Project // the project acted on (required by the per-project methods)
	// AskLine asks the person at the terminal for a line (nil: no terminal, nothing is asked).
	AskLine func(prompt string) (string, error)
}

// ErrNoProject: a per-project method was called without x.Project.
var ErrNoProject = errors.New("no project selected (ws project list)")

func (x *Executor) agent() string       { return x.Project.Identity }
func (x *Executor) wsContainer() string { return x.Project.Container(x.Cfg) }
func (x *Executor) wsUser() string      { return x.Project.User() }

const execSocket = "/run/secure-executor/executor.sock"

// Connections reads the executor's catalog and grants.
func (x *Executor) Connections() ([]ExecConn, error) {
	if err := x.requireExecutor(); err != nil {
		return nil, err
	}
	out, err := x.RT.Output("exec", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "list", "--json")
	if err != nil {
		return nil, fmt.Errorf("%v (is the executor running and up to date? «ws status», «ws build executor»)", err)
	}
	return ParseExecConns(out)
}

func (x *Executor) proposalPath(tag string) string {
	return path.Join("/srv/secex/proposals", fmt.Sprintf("ws-%s-%s.json", tag, x.Now().UTC().Format("20060102T150405.000000000")))
}

// Apply carries out a plan. Every change is reviewed and confirmed by the operator in the executor's own terminal;
// passwords are typed there and never pass through the launcher. New connections are tested once they are live, and
// a connection that fails its test is disabled again.
func (x *Executor) Apply(acts []Action) error {
	if x.Project == nil {
		return ErrNoProject
	}
	var added []string
	var failed []string
	engines := map[string]string{}
	changed := false
	for _, a := range acts {
		switch a.Kind {
		case ActAdd:
			fmt.Fprintf(x.Out, "\n== %s: new connection (review it and confirm in the executor)\n", a.Alias)
			if err := x.add(a.Conn); err != nil {
				fmt.Fprintf(x.Out, "   %s: not added: %v\n", a.Alias, err)
				failed = append(failed, a.Alias)
				continue
			}
			added, changed = append(added, a.Alias), true
			engines[a.Alias] = a.Conn.Engine
		case ActGrants:
			fmt.Fprintf(x.Out, "\n== %s: agent permissions\n", a.Alias)
			if err := x.grants(a); err != nil {
				fmt.Fprintf(x.Out, "   %s: permissions not changed: %v\n", a.Alias, err)
				failed = append(failed, a.Alias)
				continue
			}
			changed = true
		}
	}
	if !changed {
		return summary(failed)
	}
	if err := x.Restart(); err != nil {
		return err
	}
	var broken []string
	for _, al := range added {
		test := []string{"exec", x.wsContainer(), "secure-exec", "db", "test", "--connection", al}
		okMark := "ok=true"
		switch engines[al] {
		case "aws": // the role can be assumed and the account is the expected one
			test = []string{"exec", x.wsContainer(), "secure-exec", "aws", "call", "--connection", al, "sts", "get-caller-identity"}
			okMark = `"Account"`
		case "mail": // it logs in and every folder of the manifest exists
			test = []string{"exec", x.wsContainer(), "secure-exec", "mail", "test", "--connection", al}
		}
		out, err := x.RT.Output(test...)
		if err == nil && strings.Contains(out, okMark) {
			fmt.Fprintf(x.Out, "✓ %s: %s\n", al, firstLine(out))
			continue
		}
		reason := firstLine(out)
		if err != nil {
			reason = err.Error()
		}
		fmt.Fprintf(x.Out, "✗ %s: test failed: %s\n  disabling it until it works (confirm in the executor)\n", al, reason)
		if derr := x.change("disable-"+al, "disable", "--alias", al); derr != nil {
			fmt.Fprintf(x.Out, "  could not disable %s: %v — disable it with «ws conn disable %s»\n", al, derr, al)
		}
		broken = append(broken, al)
	}
	if len(broken) > 0 {
		if err := x.Restart(); err != nil {
			return err
		}
		fmt.Fprintf(x.Out, "\nDisabled because their test failed: %s.\nCheck the password, the settings or the network, then «ws conn rm ALIAS» and run «ws project add» again.\n", strings.Join(broken, ", "))
	}
	return summary(append(failed, broken...))
}

func summary(failed []string) error {
	if len(failed) > 0 {
		return fmt.Errorf("not applied or not working: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (x *Executor) add(c Conn) error {
	prop := x.proposalPath("conn-" + c.Alias)
	if c.Engine == "aws" {
		return x.addAWS(c, prop)
	}
	args := []string{"exec", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "propose",
		"--alias", c.Alias, "--engine", c.Engine, "--project", c.Project, "--env", c.Env,
		"--host", c.Host, "--port", strconv.Itoa(c.Port)}
	if c.Database != "" {
		args = append(args, "--database", c.Database)
	}
	args = append(args, "--read-user", c.ReadUser)
	for _, f := range c.Folders {
		args = append(args, "--folder", f)
	}
	if c.WriteUser != "" {
		args = append(args, "--write-user", c.WriteUser)
	}
	args = append(args, "--tls-mode", c.TLS)
	if c.CA == "rds" {
		args = append(args, "--with-ca")
	}
	if len(c.Schemas) > 0 {
		args = append(args, "--schemas", strings.Join(c.Schemas, ","))
	}
	args = append(args, "--enable", "--grant-agent", strings.Join(c.GrantOps(), ","), "--grant-identity", x.agent(), "--out", prop)
	if _, err := x.RT.Output(args...); err != nil {
		return err
	}
	apply := []string{"exec", "-it", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "apply", "--proposal", prop}
	if p := c.CAPath(); p != "" {
		apply = append(apply, "--ca-file", p)
	}
	return x.RT.Interactive(apply...)
}

var awsKeyIDRe = regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`)

// awsKeyID returns this developer's access key id. It is a per-machine setting (WS_AWS_ACCESS_KEY_ID in the ws
// config), never part of a manifest: when it is missing and there is a terminal, it is asked for once and saved.
func (x *Executor) awsKeyID(alias string) (string, error) {
	if key := x.Cfg.AWSAccessKeyID; awsKeyIDRe.MatchString(key) {
		return key, nil
	}
	where := fmt.Sprintf("this machine's ws settings (%s), not the project manifest", x.Cfg.Path)
	if x.AskLine == nil {
		return "", fmt.Errorf("%s needs the access key id of your executor IAM user, and this machine has none yet:\n"+
			"  add the line WS_AWS_ACCESS_KEY_ID=AKIA… to %s\n"+
			"  (only the id: the secret is typed at the executor, never stored) and run «ws project add» again; see examples/aws-iam", alias, where)
	}
	fmt.Fprintf(x.Out, "   %s uses AWS through your executor IAM user (one per developer; see examples/aws-iam).\n"+
		"   Its access key id is not set on this machine yet; it is saved in %s.\n", alias, where)
	for i := 0; i < 3; i++ {
		key, err := x.AskLine("   Access key id (AKIA…, not the secret; Enter to skip): ")
		key = strings.TrimSpace(key)
		switch {
		case err != nil:
			return "", fmt.Errorf("access key id not asked: %v", err)
		case key == "":
			return "", errors.New("skipped: no access key id (add WS_AWS_ACCESS_KEY_ID=AKIA… to " + x.Cfg.Path + " and run «ws project add» again)")
		case !awsKeyIDRe.MatchString(key):
			fmt.Fprintln(x.Out, "   ✗ an access key id is «AKIA» and 16 more capital letters or digits")
			continue
		}
		if err := SetConfigValue(x.Cfg.Path, "WS_AWS_ACCESS_KEY_ID", key); err != nil {
			return "", err
		}
		x.Cfg.AWSAccessKeyID = key
		fmt.Fprintf(x.Out, "   ✓ saved in %s\n", x.Cfg.Path)
		return key, nil
	}
	return "", errors.New("no valid access key id")
}

// addAWS proposes an aws connection with this developer's access key id; the secret is typed at the executor's terminal.
func (x *Executor) addAWS(c Conn, prop string) error {
	key, err := x.awsKeyID(c.Alias)
	if err != nil {
		return err
	}
	args := []string{"exec", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "propose",
		"--alias", c.Alias, "--engine", "aws", "--project", c.Project, "--env", c.Env, "--read-user", key,
		"--region", c.Region, "--account-id", c.AccountID, "--read-role-arn", c.ReadRoleARN}
	if c.WriteRoleARN != "" {
		args = append(args, "--write-role-arn", c.WriteRoleARN, "--allowed-writes", strings.Join(c.AllowedWrites, ","))
	}
	if c.DeployRoleARN != "" {
		args = append(args, "--deploy-role-arn", c.DeployRoleARN)
	}
	args = append(args, "--enable", "--grant-agent", strings.Join(c.GrantOps(), ","), "--grant-identity", x.agent(), "--out", prop)
	if _, err := x.RT.Output(args...); err != nil {
		return err
	}
	return x.RT.Interactive("exec", "-it", x.Cfg.ExecutorContainer(), "secex-ctl", "connection", "apply", "--proposal", prop)
}

func (x *Executor) grants(a Action) error {
	agent := x.agent()
	if len(a.Grant) > 0 {
		if err := x.change("grant-"+a.Alias, "grant", "--alias", a.Alias, "--identity", agent, "--ops", strings.Join(a.Grant, ",")); err != nil {
			return err
		}
	}
	if len(a.Revoke) > 0 {
		if err := x.change("revoke-"+a.Alias, "revoke", "--alias", a.Alias, "--identity", agent, "--ops", strings.Join(a.Revoke, ",")); err != nil {
			return err
		}
	}
	return nil
}

// change proposes an administrative change and applies it interactively.
func (x *Executor) change(tag, kind string, args ...string) error {
	prop := x.proposalPath(tag)
	p := append([]string{"exec", x.Cfg.ExecutorContainer(), "secex-ctl", "change", "propose", kind}, args...)
	if _, err := x.RT.Output(append(p, "--out", prop)...); err != nil {
		return err
	}
	return x.RT.Interactive("exec", "-it", x.Cfg.ExecutorContainer(), "secex-ctl", "change", "apply", "--proposal", prop)
}

// Restart restarts the executor so a written configuration takes effect, and waits for its socket. Containers that
// share the executor's network namespace (a dev database on 127.0.0.1, the only case where TLS may be off) lose it
// when the executor restarts, so they are restarted after it to join the new one.
func (x *Executor) Restart() error {
	sidecars := x.sidecars()
	if _, err := x.RT.Output("restart", "-t", "5", x.Cfg.ExecutorContainer()); err != nil {
		return networkHint(err)
	}
	for i := 0; i < 60; i++ {
		if _, err := x.RT.Output("exec", x.Cfg.ExecutorContainer(), "test", "-S", execSocket); err == nil {
			fmt.Fprintln(x.Out, "✓ executor restarted with the new configuration")
			for _, sc := range sidecars {
				if _, err := x.RT.Output("restart", "-t", "5", sc); err != nil {
					fmt.Fprintf(x.Out, "⚠ %s shares the executor's network and could not be restarted: %v\n", sc, err)
					continue
				}
				fmt.Fprintf(x.Out, "· %s restarted to rejoin the executor's network\n", sc)
			}
			return nil
		}
		if ContainerState(x.RT, x.Cfg.ExecutorContainer()) != "running" {
			return errors.New("the executor stopped after the change: see «podman logs " + x.Cfg.ExecutorContainer() + "»")
		}
		x.sleep(500 * time.Millisecond)
	}
	return errors.New("the executor did not open its socket in 30 s: see «podman logs " + x.Cfg.ExecutorContainer() + "»")
}

// sidecars lists running containers that share the executor's network namespace.
func (x *Executor) sidecars() []string {
	id, err := x.RT.Output("container", "inspect", "--format", "{{.Id}}", x.Cfg.ExecutorContainer())
	if err != nil {
		return nil
	}
	ids, err := x.RT.Output("ps", "-q", "--no-trunc")
	if err != nil || strings.TrimSpace(ids) == "" {
		return nil
	}
	out, err := x.RT.Output(append([]string{"container", "inspect", "--format", "{{.Name}} {{.HostConfig.NetworkMode}}"}, strings.Fields(ids)...)...)
	if err != nil {
		return nil
	}
	var res []string
	want := "container:" + strings.TrimSpace(id)
	for _, l := range strings.Split(out, "\n") {
		if name, mode, ok := strings.Cut(strings.TrimSpace(l), " "); ok && mode == want {
			res = append(res, name)
		}
	}
	return res
}

var sleepFn = time.Sleep

func (x *Executor) sleep(d time.Duration) { sleepFn(d) }

// CloneRepos clones the manifest's repositories into the workspace when they are missing. A failed clone does not
// stop the others; the error at the end names the repositories left out and the likely fix.
func (x *Executor) CloneRepos(repos []string) error {
	if x.Project == nil {
		return ErrNoProject
	}
	if s := ContainerState(x.RT, x.Cfg.EgressContainer()); s != "running" {
		return fmt.Errorf("not cloned: %s\n  the egress proxy is not running (%s): see «ws logs egress», run «ws start»,\n"+
			"  then run «ws project add» again (it clones only what is missing)", strings.Join(repos, ", "), s)
	}
	var failed []string
	why := map[cloneFailure]bool{}
	for _, r := range repos {
		url := r
		if !strings.Contains(r, "://") {
			url = "https://github.com/" + r + ".git"
		}
		dir := strings.TrimSuffix(path.Base(url), ".git")
		// GIT_TERMINAL_PROMPT=0: without a usable token git fails at once instead of asking for a user name.
		in := []string{"exec", "--workdir", "/workspace", "-e", "GIT_TERMINAL_PROMPT=0", x.wsContainer()}
		if _, err := x.RT.Output(append(in, "test", "-d", "/workspace/"+dir)...); err == nil {
			fmt.Fprintf(x.Out, "· %s already in /workspace/%s\n", r, dir)
			continue
		}
		fmt.Fprintf(x.Out, "· cloning %s\n", url)
		if err := x.RT.Interactive(append(in, "git", "clone", url, "/workspace/"+dir)...); err != nil {
			fmt.Fprintf(x.Out, "  ✗ %s not cloned (%v)\n", r, err)
			failed = append(failed, r)
			why[x.whyNotCloned(url)] = true
		}
	}
	if len(failed) == 0 {
		return nil
	}
	msg := "not cloned: " + strings.Join(failed, ", ")
	if why[cloneNetwork] {
		msg += "\n  the workspace could not reach the server through the egress proxy: see «ws status» and «ws logs egress»" +
			"\n  (a refused domain is allowed with «ws domain add DOMAIN»)"
	}
	if why[cloneAccess] {
		hint := "check that the project's GitHub token reaches them (fine-grained scope, expiry) and replace it if needed:"
		if x.TokenSecret(x.Project) == "" {
			hint = "the workspace has no GitHub token:"
		}
		msg += fmt.Sprintf("\n  %s ws secret github %s, then ws project recreate %s", hint, x.Project.Name, x.Project.Name)
	}
	if why[cloneOther] {
		msg += "\n  see git's message above"
	}
	return errors.New(msg + "\n  then run «ws project add» again (it clones only what is missing)")
}
