package ws

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"example.com/secure-executor/internal/awscli"
)

// Friendly operation names («ws grant», manifests) and the executor operations they stand for.
var friendlyToOp = map[string]map[string]string{
	"postgresql": {"test": "db.test", "schemas": "db.schema.list", "tables": "db.table.list", "columns": "db.column.list",
		"query": "pg.query", "change": "pg.change.prepare", "auto": "pg.change.auto", "migrate": "pg.migrate.prepare", "migrate-auto": "pg.migrate.auto"},
	"oracle": {"test": "db.test", "schemas": "db.schema.list", "tables": "db.table.list", "columns": "db.column.list", "query": "ora.query"},
	"aws":    {"call": "aws.call", "change": "aws.change.prepare", "auto": "aws.change.auto", "terraform": "aws.tf.prepare"},
	"mail":   {"folders": "mail.folder.list", "search": "mail.search", "get": "mail.get"},
}

// Fixed order, so plans and proposals are stable.
var friendlyOrder = []string{"test", "schemas", "tables", "columns", "query", "call", "change", "auto", "terraform", "migrate", "migrate-auto", "folders", "search", "get"}

// ExecConn is a connection as the executor reports it (connection list --json).
type ExecConn struct {
	Alias       string `json:"alias"`
	Engine      string `json:"engine"`
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Database    string `json:"database"`
	ReadUser    string `json:"read_user"`
	WriteUser   string `json:"write_user"`
	TLSMode     string `json:"tls_mode"`
	TLSCA       bool   `json:"tls_ca"`
	AWS         *struct {
		Region        string   `json:"region"`
		AccountID     string   `json:"account_id"`
		ReadRoleARN   string   `json:"read_role_arn"`
		WriteRoleARN  string   `json:"write_role_arn"`
		AllowedWrites []string `json:"allowed_writes"`
		DeployRoleARN string   `json:"deploy_role_arn"`
	} `json:"aws"`
	MailFolders []string `json:"mail_folders"`
	Grants      []struct {
		Identity   string   `json:"identity"`
		Operations []string `json:"operations"`
	} `json:"grants"`
}

func (c ExecConn) agentOps(agent string) []string {
	for _, g := range c.Grants {
		if g.Identity == agent {
			return g.Operations
		}
	}
	return nil
}

// ParseExecConns reads «secex-ctl connection list --json».
func ParseExecConns(out string) ([]ExecConn, error) {
	var doc struct {
		Format        string     `json:"format"`
		SchemaVersion int        `json:"schema_version"`
		Connections   []ExecConn `json:"connections"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("unexpected output from the executor: %v", err)
	}
	if doc.Format != "secure-executor/connection-list" || doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported connection list format %q v%d", doc.Format, doc.SchemaVersion)
	}
	for _, c := range doc.Connections {
		if c.ReadUser == "" { // every connection has a read user: the executor predates the fields plans compare
			return nil, errors.New("the executor is too old to compare connections (no read_user in its list): rebuild it with «ws build executor» and recreate it")
		}
	}
	return doc.Connections, nil
}

// Action kinds of a project plan.
const (
	ActAdd      = "add"      // register, grant and enable in one reviewed proposal
	ActGrants   = "grants"   // connection is right, the agent's operations differ
	ActOK       = "ok"       // nothing to do
	ActConflict = "conflict" // same alias, different destination or settings: never changed automatically
	ActForeign  = "foreign"  // in the executor, not in this manifest: left as is
)

type Action struct {
	Kind       string
	Alias      string
	Conn       Conn     // from the manifest (add, grants, ok, conflict)
	Grant      []string // friendly names to grant (grants)
	Revoke     []string // friendly names to revoke (grants)
	Why        string   // conflict: what differs
	Escalation string   // why the executor will ask for the full phrase, if it will
}

// Plan compares the manifest with the executor. It never proposes to change a connection's destination or credentials:
// that is a conflict for a person to resolve.
func Plan(project string, conns []Conn, existing []ExecConn, agent string) []Action {
	byAlias := map[string]ExecConn{}
	for _, e := range existing {
		byAlias[e.Alias] = e
	}
	var acts []Action
	seen := map[string]bool{}
	for _, c := range conns {
		seen[c.Alias] = true
		e, ok := byAlias[c.Alias]
		if !ok {
			acts = append(acts, Action{Kind: ActAdd, Alias: c.Alias, Conn: c, Escalation: joinWarn(escalation(c.GrantOps()), anyWriteWarning(c))})
			continue
		}
		if why := differs(c, e); why != "" {
			acts = append(acts, Action{Kind: ActConflict, Alias: c.Alias, Conn: c, Why: why})
			continue
		}
		have := toFriendly(e.Engine, e.agentOps(agent))
		want := c.GrantOps()
		grant, revoke := setDiff(want, have), setDiff(have, want)
		if len(grant) == 0 && len(revoke) == 0 {
			acts = append(acts, Action{Kind: ActOK, Alias: c.Alias, Conn: c})
			continue
		}
		acts = append(acts, Action{Kind: ActGrants, Alias: c.Alias, Conn: c, Grant: grant, Revoke: revoke, Escalation: escalation(grant)})
	}
	// Connections of other projects are none of this plan's business, unless this project's agent can use them.
	for _, e := range existing {
		if !seen[e.Alias] && (e.Project == project || len(e.agentOps(agent)) > 0) {
			acts = append(acts, Action{Kind: ActForeign, Alias: e.Alias})
		}
	}
	return acts
}

// anyWriteWarning flags an AWS connection whose agent may run any write (allowed_writes: ["*"]).
func anyWriteWarning(c Conn) string {
	for _, w := range c.AllowedWrites {
		if w == awscli.AnyWrite {
			return "allowed_writes \"*\": any AWS write the write role permits (never IAM, credentials or the organization)"
		}
	}
	return ""
}

func joinWarn(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

func escalation(ops []string) string {
	for _, o := range ops {
		if o == "auto" || o == "migrate-auto" {
			return "execution without human approval: the executor asks for the full phrase"
		}
	}
	return ""
}

func differs(c Conn, e ExecConn) string {
	var d []string
	check := func(name, want, have string) {
		if want != have {
			d = append(d, fmt.Sprintf("%s %q (executor: %q)", name, want, have))
		}
	}
	check("engine", c.Engine, e.Engine)
	check("project", c.Project, e.Project)
	check("env", c.Env, e.Environment)
	if c.Engine == "aws" {
		if e.AWS == nil {
			return "the executor does not report the AWS settings: rebuild it with «ws build executor»"
		}
		check("account_id", c.AccountID, e.AWS.AccountID)
		check("region", c.Region, e.AWS.Region)
		check("read_role", c.ReadRoleARN, e.AWS.ReadRoleARN)
		check("write_role", c.WriteRoleARN, e.AWS.WriteRoleARN)
		check("allowed_writes", strings.Join(c.AllowedWrites, ","), strings.Join(e.AWS.AllowedWrites, ","))
		check("deploy_role", c.DeployRoleARN, e.AWS.DeployRoleARN)
		return strings.Join(d, ", ")
	}
	if c.Engine == "mail" {
		check("folders", strings.Join(c.Folders, ","), strings.Join(e.MailFolders, ","))
	}
	check("host", strings.ToLower(c.Host), strings.ToLower(e.Host))
	check("port", fmt.Sprint(c.Port), fmt.Sprint(e.Port))
	check("database", c.Database, e.Database)
	check("read user", c.ReadUser, e.ReadUser)
	check("write user", c.WriteUser, e.WriteUser)
	tls := e.TLSMode
	if tls == "" {
		tls = "verify-full" // the executor's default
	}
	check("tls", c.TLS, tls)
	if c.TLS != "disable" && (c.CA == "rds") != e.TLSCA {
		check("ca", c.CA, map[bool]string{true: "file", false: "system roots"}[e.TLSCA])
	}
	return strings.Join(d, ", ")
}

func toFriendly(engine string, ops []string) []string {
	rev := map[string]string{}
	for f, o := range friendlyToOp[engine] {
		rev[o] = f
	}
	var out []string
	for _, o := range ops {
		if f, ok := rev[o]; ok {
			out = append(out, f)
		} else {
			out = append(out, o) // unknown to the manifest vocabulary: shown and revoked as is
		}
	}
	return out
}

// setDiff returns the elements of a not in b, in friendly order.
func setDiff(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	rank := map[string]int{}
	for i, f := range friendlyOrder {
		rank[f] = i + 1
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := rank[out[i]], rank[out[j]]
		if ri == 0 {
			ri = 99
		}
		if rj == 0 {
			rj = 99
		}
		return ri < rj
	})
	return out
}

// RenderPlan writes the plan for a person.
func RenderPlan(w io.Writer, acts []Action) (changes int) {
	for _, a := range acts {
		c := a.Conn
		switch a.Kind {
		case ActAdd:
			changes++
			ca := ""
			if c.CA != "" {
				ca = ", CA " + c.CA
			}
			if c.Engine == "aws" {
				extra := ""
				if c.Terraform == "approve" {
					extra = ", terraform with approval"
				}
				fmt.Fprintf(w, "  + %-20s add: %s aws account %s, %s; agent %s (%s)%s\n", a.Alias, c.Env, c.AccountID, c.Region, c.Agent, strings.Join(c.GrantOps(), ","), extra)
				break
			}
			if c.Engine == "mail" {
				fmt.Fprintf(w, "  + %-20s add: %s mailbox %s on %s:%d; agent %s, every message in: %s\n", a.Alias, c.Env, c.ReadUser, c.Host, c.Port, c.Agent, strings.Join(c.Folders, ", "))
				break
			}
			fmt.Fprintf(w, "  + %-20s add: %s %s@%s:%d/%s (%s%s); agent %s, migrations %s\n", a.Alias, c.Env, c.ReadUser, c.Host, c.Port, c.Database, c.TLS, ca, c.Agent, c.Migrations)
		case ActGrants:
			changes++
			var parts []string
			if len(a.Grant) > 0 {
				parts = append(parts, "grant "+strings.Join(a.Grant, ","))
			}
			if len(a.Revoke) > 0 {
				parts = append(parts, "revoke "+strings.Join(a.Revoke, ","))
			}
			fmt.Fprintf(w, "  ~ %-20s %s (agent %s)\n", a.Alias, strings.Join(parts, "; "), c.Agent)
		case ActOK:
			fmt.Fprintf(w, "  = %-20s up to date (agent %s)\n", a.Alias, c.Agent)
		case ActConflict:
			fmt.Fprintf(w, "  ! %-20s differs from the executor: %s\n", a.Alias, a.Why)
			fmt.Fprintf(w, "    %-20s not changed automatically; to replace it: ws conn rm %s, then run this again\n", "", a.Alias)
		case ActForeign:
			fmt.Fprintf(w, "  · %-20s in the executor but not in this manifest: left as is\n", a.Alias)
		}
		if a.Escalation != "" {
			fmt.Fprintf(w, "    %-20s ⚠ %s\n", "", a.Escalation)
		}
	}
	return changes
}
