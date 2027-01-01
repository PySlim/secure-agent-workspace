package ws

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"example.com/secure-executor/internal/auth"
)

// Status is everything «ws status» reports: what runs, which connections exist and what the agent may do on each.
type Status struct {
	Config      *Config
	Containers  []ContainerStatus
	Connections []ConnStatus
	ConnErr     string // why connections could not be read, if so
	Pending     int    // pending database operations awaiting approval; -1 if unknown
	NoApprovals bool   // the executor has no approval channel: no agent can prepare writes yet
	Unknown     int    // operations whose result is unknown and wait for «ws reconcile»
	Projects    []ProjectStatus
}

type ProjectStatus struct {
	Name, Identity, Container, State, User string
	TokenKind                              string // own | none
	Token                                  TokenStatus
	Services                               []string // «name (state)» of each declared service
}

// TokenStatus is what GitHub says about the workspace's token.
type TokenStatus struct {
	Checked  bool       // GitHub was asked
	Expires  *time.Time // nil: the token has no expiry (or GitHub did not say)
	Rejected bool       // GitHub answered 401: expired or revoked
	Err      string     // could not ask (workspace down, no network, …)
}

// TokenWarnDays: «ws status» warns this many days before the token expires.
const TokenWarnDays = 14

var nowFn = time.Now

type ContainerStatus struct{ Role, Name, State string }

type ConnStatus struct {
	Alias, Project, Environment, Engine string
	Enabled, CanWrite                   bool
	Agents                              []string // every agent with grants: "identity=profile"
	Problems                            []string
}

// connListJSON mirrors «secex-ctl connection list --json» (format secure-executor/connection-list, schema 1).
type connListJSON struct {
	Format        string `json:"format"`
	SchemaVersion int    `json:"schema_version"`
	Identities    []struct {
		Name string `json:"name"`
		Role string `json:"role"`
	} `json:"identities"`
	Connections []struct {
		Alias       string   `json:"alias"`
		Engine      string   `json:"engine"`
		Project     string   `json:"project"`
		Environment string   `json:"environment"`
		Enabled     bool     `json:"enabled"`
		CanWrite    bool     `json:"can_write"`
		Problems    []string `json:"problems"`
		Grants      []struct {
			Identity   string   `json:"identity"`
			Operations []string `json:"operations"`
		} `json:"grants"`
	} `json:"connections"`
}

// GatherStatus collects the status. It never fails as a whole: each part reports what it could not read.
func GatherStatus(cfg *Config, rt Runtime) *Status {
	st := &Status{Config: cfg, Pending: -1}
	st.Containers = []ContainerStatus{}
	if cfg.Executor == ExecutorContainer {
		st.Containers = append(st.Containers, ContainerStatus{"executor", cfg.ExecutorContainer(), ContainerState(rt, cfg.ExecutorContainer())})
	}
	st.Containers = append(st.Containers, ContainerStatus{"egress", cfg.EgressContainer(), ContainerState(rt, cfg.EgressContainer())})
	if ps, err := LoadProjects(cfg); err == nil {
		for _, p := range ps.List {
			n := p.Container(cfg)
			pst := ProjectStatus{Name: p.Name, Identity: p.Identity, Container: n, State: ContainerState(rt, n), User: p.User(), TokenKind: "none"}
			if _, err := rt.Output("secret", "inspect", p.GitHubSecret(cfg)); err == nil {
				pst.TokenKind = "own"
			}
			for _, sv := range p.Services {
				pst.Services = append(pst.Services, sv.Name+" ("+ContainerState(rt, p.ServiceContainer(cfg, sv.Name))+")")
			}
			if pst.TokenKind != "none" && pst.State == "running" {
				pst.Token = checkToken(rt, n, pst.User)
			}
			st.Projects = append(st.Projects, pst)
		}
	}

	switch cfg.Executor {
	case ExecutorNone:
		st.ConnErr = "no executor configured (WS_EXECUTOR=none)"
		return st
	case ExecutorHost:
		st.ConnErr = ErrHostMode.Error()
		return st
	}
	if st.Containers[0].State != "running" {
		st.ConnErr = "the executor is not running (ws start)"
		return st
	}
	out, err := rt.Output("exec", cfg.ExecutorContainer(), "secex-ctl", "connection", "list", "--json")
	if err != nil {
		st.ConnErr = "could not read connections: " + err.Error() + " (an older executor image? rebuild with «ws build executor»)"
	} else if conns, perr := parseConnList(out); perr != nil {
		st.ConnErr = perr.Error()
	} else {
		st.Connections = conns
	}
	if !hasApprovalChannel(rt, cfg.ExecutorContainer()) {
		st.Pending, st.NoApprovals = 0, true
	} else if out, err := rt.Output("exec", cfg.ExecutorContainer(), "secure-exec-admin", "db-operations", "list", "--state", "pending"); err == nil {
		var p struct {
			Count int `json:"count"`
		}
		if json.Unmarshal([]byte(out), &p) == nil {
			st.Pending = p.Count
		}
		st.Unknown = countToReconcile(rt, cfg.ExecutorContainer())
	}
	return st
}

// checkToken asks GitHub, from inside the workspace and with the workspace's own token, when that token expires.
// /rate_limit does not count against the rate limit; GitHub reports the expiry of fine-grained and expiring tokens in
// the Github-Authentication-Token-Expiration header.
func checkToken(rt Runtime, workspace, user string) TokenStatus {
	out, err := rt.Output("exec", workspace, "gh", "api", "--include", "/rate_limit")
	ts := TokenStatus{Checked: true}
	if err != nil {
		if strings.Contains(err.Error(), "401") || strings.Contains(out, " 401") {
			ts.Rejected = true
		} else {
			ts.Checked, ts.Err = false, err.Error()
		}
		return ts
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "github-authentication-token-expiration") {
			continue
		}
		if t, perr := time.Parse("2006-01-02 15:04:05 MST", strings.TrimSpace(v)); perr == nil {
			ts.Expires = &t
		}
		break
	}
	return ts
}

func parseConnList(out string) ([]ConnStatus, error) {
	var doc connListJSON
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("unexpected output from the executor: %v", err)
	}
	if doc.Format != "secure-executor/connection-list" || doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported connection list format %q v%d", doc.Format, doc.SchemaVersion)
	}
	approver := map[string]bool{}
	for _, i := range doc.Identities {
		if i.Role == "approver" {
			approver[i.Name] = true
		}
	}
	var res []ConnStatus
	for _, c := range doc.Connections {
		var agents []string
		for _, g := range c.Grants {
			if !approver[g.Identity] {
				agents = append(agents, g.Identity+"="+Profile(g.Operations))
			}
		}
		sort.Strings(agents)
		res = append(res, ConnStatus{Alias: c.Alias, Project: c.Project, Environment: c.Environment, Engine: c.Engine,
			Enabled: c.Enabled, CanWrite: c.CanWrite, Agents: agents, Problems: c.Problems})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Alias < res[j].Alias })
	return res, nil
}

// Profile names a set of agent operations with the permission profiles of the design (read, write, write-auto; for
// aws also +terraform).
// Anything that is not exactly one of them is reported as "custom".
func Profile(ops []string) string {
	if len(ops) == 0 {
		return "none"
	}
	has := map[string]bool{}
	for _, o := range ops {
		has[o] = true
	}
	take := func(list ...string) bool {
		for _, o := range list {
			if !has[o] {
				return false
			}
		}
		for _, o := range list {
			delete(has, o)
		}
		return true
	}
	if has[auth.OpAWSCall] { // aws: read | write | write-auto, +terraform (the same profiles as the manifest)
		take(auth.OpAWSCall)
		p := "read"
		if take(auth.OpAWSChange) {
			p = "write"
			if take(auth.OpAWSAuto) {
				p = "write-auto"
			}
		}
		if take(auth.OpAWSTF) {
			p += "+terraform"
		}
		if len(has) > 0 {
			return "custom"
		}
		return p
	}
	if take(auth.OpMailFolders, auth.OpMailSearch, auth.OpMailGet) {
		if len(has) > 0 {
			return "custom"
		}
		return "read"
	}
	meta := []string{auth.OpDBTest, auth.OpDBSchemaList, auth.OpDBTableList, auth.OpDBColumnList}
	if !take(append(meta, auth.OpPGQuery)...) && !take(append(meta, auth.OpOraQuery)...) {
		return "custom"
	}
	p := "read"
	if take(auth.OpPGChange) {
		p = "write"
		if take(auth.OpPGAuto) {
			p = "write-auto"
		}
	}
	if take(auth.OpPGMigrate) {
		if take(auth.OpPGMigrateAuto) {
			p += "+migrate-auto"
		} else {
			p += "+migrate"
		}
	}
	if len(has) > 0 {
		return "custom"
	}
	return p
}

// Render writes the status for a person at a terminal.
func (st *Status) Render(w io.Writer) {
	c := st.Config
	fmt.Fprintf(w, "secure-agent-workspace %s (executor: %s)\n", c.Name, c.Executor)
	fmt.Fprintf(w, "config: %s\n\n", c.Path)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CONTAINER\tNAME\tSTATE")
	for _, ct := range st.Containers {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", ct.Role, ct.Name, ct.State)
	}
	tw.Flush()
	if len(st.Projects) > 0 {
		fmt.Fprintln(w)
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "PROJECT\tAGENT\tWORKSPACE\tSTATE\tSERVICES")
		for _, p := range st.Projects {
			svcs := strings.Join(p.Services, ", ")
			if svcs == "" {
				svcs = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Identity, p.Container, p.State, svcs)
		}
		tw.Flush()
	}
	fmt.Fprintln(w)

	if st.ConnErr != "" {
		fmt.Fprintf(w, "connections: %s\n", st.ConnErr)
	} else if len(st.Connections) == 0 {
		fmt.Fprintln(w, "connections: none (add one with «ws conn add»)")
	} else {
		fmt.Fprintln(w, "connections:")
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  ALIAS\tPROJECT/ENV\tENGINE\tENABLED\tAGENTS (profile)\tMATERIAL")
		for _, cn := range st.Connections {
			mat := "ok"
			if len(cn.Problems) > 0 {
				mat = "PROBLEM: " + strings.Join(cn.Problems, "; ")
			}
			agents := strings.Join(cn.Agents, " ")
			if agents == "" {
				agents = "(none)"
			}
			fmt.Fprintf(tw, "  %s\t%s/%s\t%s\t%s\t%s\t%s\n", cn.Alias, cn.Project, cn.Environment, cn.Engine, yesNo(cn.Enabled), agents, mat)
		}
		tw.Flush()
	}
	switch {
	case st.Pending < 0:
		fmt.Fprintln(w, "pending approvals: unknown")
	case st.NoApprovals:
		fmt.Fprintln(w, "pending approvals: none (no project has write permissions yet)")
	case st.Pending == 0:
		fmt.Fprintln(w, "pending approvals: none")
	default:
		fmt.Fprintf(w, "pending approvals: %d (review with «ws pending», then «ws approve»)\n", st.Pending)
	}
	if st.Unknown > 0 {
		fmt.Fprintf(w, "unknown results: %d operation(s) may or may not have been applied: «ws reconcile»\n", st.Unknown)
	}
	if len(st.Projects) == 0 {
		fmt.Fprintln(w, "projects: none yet; "+NoProjectsYet)
		return
	}
	for _, p := range st.Projects {
		renew := "«ws secret github " + p.Name + "», then «ws project recreate " + p.Name + "»"
		switch p.TokenKind {
		case "none":
			fmt.Fprintf(w, "GitHub token (%s): none (%s)\n", p.Name, renew)
		default:
			fmt.Fprintln(w, tokenText("GitHub token ("+p.Name+"): own;", p.Token, renew))
		}
	}
}

// tokenText describes a stored token: prefix, then what GitHub said about it.
func tokenText(prefix string, t TokenStatus, renew string) string {
	switch {
	case t.Rejected:
		return "⚠ " + strings.TrimPrefix(prefix, "⚠ ") + " REJECTED by GitHub (expired or revoked): renew it with " + renew
	case !t.Checked && t.Err != "":
		return prefix + " expiry unknown (" + t.Err + ")"
	case !t.Checked:
		return prefix + " expiry unknown (the workspace is not running)"
	case t.Expires == nil:
		return prefix + " no expiry date (prefer a fine-grained token with an expiry)"
	}
	days := int(t.Expires.Sub(nowFn()).Hours() / 24)
	date := t.Expires.Format("2006-01-02")
	switch {
	case days < 0:
		return fmt.Sprintf("⚠ %s EXPIRED on %s: renew it with %s", strings.TrimPrefix(prefix, "⚠ "), date, renew)
	case days < TokenWarnDays:
		return fmt.Sprintf("⚠ %s expires on %s (in %d days): renew it with %s", strings.TrimPrefix(prefix, "⚠ "), date, days, renew)
	}
	return fmt.Sprintf("%s expires on %s (in %d days)", prefix, date, days)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
