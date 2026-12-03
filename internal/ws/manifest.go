package ws

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// ManifestFile is the name of the connection manifest at the root of each project repository.
const ManifestFile = ".claude-ws.yaml"

// Manifest declares a project's repositories, database connections and the agent's permissions on them. It holds no
// secrets: passwords are typed at the terminal and stored only in the executor.
//
//	version: 1
//	project: acme
//	repos: [acme-org/acme-backend]
//	connections:
//	  acme-qa:
//	    env: qa
//	    url: postgres://acme_readonly@db.example.internal:5432/acme
//	    write_user: acme_readwrite
//	    agent: write-auto        # read | write | write-auto
//	    migrations: approve      # none (default) | approve | auto
//	  acme-aws-qa:               # AWS: the executor runs allow-listed AWS CLI calls with an assumed IAM role
//	    engine: aws
//	    env: qa
//	    account_id: "123456789012"
//	    region: us-east-1
//	    read_role: arn:aws:iam::123456789012:role/ws-acme-qa-read
//	    write_role: arn:aws:iam::123456789012:role/ws-acme-qa-write   # optional
//	    allowed_writes: [ecs update-service]                        # with write_role
//	    deploy_role: arn:aws:iam::123456789012:role/ws-acme-qa-deploy # optional: Terraform applies
//	    terraform: approve       # none (default) | approve: the agent prepares, «ws tf apply» plans and applies
//	    agent: read              # read | write | write-auto
//	services:                    # throwaway containers for tests, reachable by name (services.go)
//	  db: {image: postgres:16, env: {POSTGRES_PASSWORD: test}}
//	allowed_domains: []
//
// The access key of each developer's executor IAM user is not in the manifest: its id comes from WS_AWS_ACCESS_KEY_ID
// (~/.config/claude-ws/config) and its secret is typed at the terminal.
type Manifest struct {
	Version        int                        `yaml:"version"`
	Project        string                     `yaml:"project"`
	Repos          []string                   `yaml:"repos"`
	Connections    map[string]ManifestConn    `yaml:"connections"`
	Services       map[string]ManifestService `yaml:"services"`
	AllowedDomains []string                   `yaml:"allowed_domains"`

	services []Service // Services, validated
}

// ServiceList is the manifest's services, validated and with their images written in full.
func (m *Manifest) ServiceList() []Service { return m.services }

type ManifestConn struct {
	Engine     string   `yaml:"engine"` // postgresql (default) | aws
	Env        string   `yaml:"env"`
	URL        string   `yaml:"url"`
	WriteUser  string   `yaml:"write_user"`
	TLS        string   `yaml:"tls"`        // verify-full (default) | disable (dev, loopback only)
	CA         string   `yaml:"ca"`         // auto (default) | rds | system
	Agent      string   `yaml:"agent"`      // read | write | write-auto
	Migrations string   `yaml:"migrations"` // none (default) | approve | auto
	Schemas    []string `yaml:"schemas"`
	// engine aws
	AccountID     string   `yaml:"account_id"`
	Region        string   `yaml:"region"`
	ReadRole      string   `yaml:"read_role"`
	WriteRole     string   `yaml:"write_role"`
	AllowedWrites []string `yaml:"allowed_writes"`
	DeployRole    string   `yaml:"deploy_role"`
	Terraform     string   `yaml:"terraform"` // none (default) | approve
}

// Conn is one validated connection of a manifest, ready to be proposed to the executor.
type Conn struct {
	Alias, Project, Env string
	Engine              string
	Host                string
	Port                int
	Database            string
	ReadUser, WriteUser string
	TLS                 string
	CA                  string // rds | system (auto is resolved)
	Agent, Migrations   string
	Schemas             []string
	// engine aws (ReadUser is filled with the developer's access key id when the connection is added)
	AccountID, Region, ReadRoleARN, WriteRoleARN, DeployRoleARN string
	AllowedWrites                                               []string
	Terraform                                                   string // none | approve
}

// Profiles and the executor operations («ws grant» names) each one grants.
var profileOps = map[string][]string{
	"read":       {"test", "schemas", "tables", "columns", "query"},
	"write":      {"test", "schemas", "tables", "columns", "query", "change"},
	"write-auto": {"test", "schemas", "tables", "columns", "query", "change", "auto"},
}

var awsProfileOps = map[string][]string{"read": {"call"}, "write": {"call", "change"}, "write-auto": {"call", "change", "auto"}}

var migrationOps = map[string][]string{"none": nil, "approve": {"migrate"}, "auto": {"migrate", "migrate-auto"}}

// GrantOps returns the executor operations the agent gets on the connection.
func (c Conn) GrantOps() []string {
	if c.Engine == connections.AWS {
		ops := append([]string{}, awsProfileOps[c.Agent]...)
		if c.Terraform == "approve" {
			ops = append(ops, "terraform")
		}
		return ops
	}
	ops := append([]string{}, profileOps[c.Agent]...)
	return append(ops, migrationOps[c.Migrations]...)
}

var (
	projectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	userRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$.-]{0,62}$`)
	dbRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_$.-]{0,62}$`)
	repoRe    = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|https://[^\s]+)$`)
	domainRe  = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// ParseManifest decodes and validates a manifest. Unknown keys are errors, so a typo never silently drops a setting.
func ParseManifest(data []byte) (*Manifest, []Conn, error) {
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ManifestFile, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, nil, fmt.Errorf("%s: only one YAML document is allowed", ManifestFile)
	}
	conns, err := m.validate()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ManifestFile, err)
	}
	return &m, conns, nil
}

func (m *Manifest) validate() ([]Conn, error) {
	if m.Version != 1 {
		return nil, fmt.Errorf("version %d is not supported (expected 1)", m.Version)
	}
	if !projectRe.MatchString(m.Project) {
		return nil, fmt.Errorf("project %q: use lowercase letters, digits and dashes (2-32 chars)", m.Project)
	}
	for _, r := range m.Repos {
		if !repoRe.MatchString(r) {
			return nil, fmt.Errorf("repos: %q is not owner/repo or an https URL", r)
		}
	}
	for _, d := range m.AllowedDomains {
		if !domainRe.MatchString(d) {
			return nil, fmt.Errorf("allowed_domains: %q is not a domain name", d)
		}
	}
	svcs, err := resolveServices(m.Services)
	if err != nil {
		return nil, err
	}
	m.services = svcs
	aliases := make([]string, 0, len(m.Connections))
	for a := range m.Connections {
		aliases = append(aliases, a)
	}
	sort.Strings(aliases)
	var out []Conn
	dest := map[string]string{}
	for _, a := range aliases {
		c, err := m.Connections[a].resolve(a, m.Project)
		if err != nil {
			return nil, fmt.Errorf("connections.%s: %w", a, err)
		}
		k := fmt.Sprintf("%s:%d/%s", strings.ToLower(c.Host), c.Port, c.Database)
		if c.Engine == connections.AWS {
			k = "aws:" + c.AccountID + "/" + c.Region + "/" + c.ReadRoleARN
		}
		if other, dup := dest[k]; dup {
			return nil, fmt.Errorf("connections.%s and connections.%s point to the same database", other, a)
		}
		dest[k] = a
		out = append(out, c)
	}
	return out, nil
}

func (mc ManifestConn) resolve(alias, project string) (Conn, error) {
	switch mc.Engine {
	case "", connections.Postgres:
		if mc.AccountID != "" || mc.Region != "" || mc.ReadRole != "" || mc.WriteRole != "" || len(mc.AllowedWrites) > 0 || mc.DeployRole != "" || mc.Terraform != "" {
			return Conn{}, errors.New("account_id, region, read_role, write_role, allowed_writes, deploy_role and terraform are for engine: aws")
		}
	case connections.AWS:
		return mc.resolveAWS(alias, project)
	default:
		return Conn{}, fmt.Errorf("engine %q: expected postgresql or aws", mc.Engine)
	}
	c := Conn{Alias: alias, Project: project, Env: mc.Env, WriteUser: mc.WriteUser, Schemas: mc.Schemas,
		TLS: def(mc.TLS, connections.TLSVerifyFull), CA: def(mc.CA, "auto"), Agent: mc.Agent, Migrations: def(mc.Migrations, "none")}
	if err := config.ValidateAlias(alias); err != nil {
		return c, err
	}
	switch c.Env {
	case connections.EnvDev, connections.EnvQA, connections.EnvStaging:
	case connections.EnvProd:
		return c, errors.New("env prod is not allowed: production connections stay out of the agent's reach")
	case "":
		return c, errors.New("env is required (dev, qa or staging)")
	default:
		return c, fmt.Errorf("env %q: expected dev, qa or staging", c.Env)
	}
	if err := c.parseURL(mc.URL); err != nil {
		return c, err
	}
	if c.WriteUser != "" && !userRe.MatchString(c.WriteUser) {
		return c, fmt.Errorf("write_user %q is not a valid user name", c.WriteUser)
	}
	if _, ok := profileOps[c.Agent]; !ok {
		return c, fmt.Errorf("agent %q: expected read, write or write-auto", c.Agent)
	}
	if _, ok := migrationOps[c.Migrations]; !ok {
		return c, fmt.Errorf("migrations %q: expected none, approve or auto", c.Migrations)
	}
	if (c.Agent != "read" || c.Migrations != "none") && c.WriteUser == "" {
		return c, errors.New("agent write/write-auto and migrations need write_user")
	}
	switch c.TLS {
	case connections.TLSVerifyFull:
	case "disable":
		if c.Env != connections.EnvDev || !isLoopback(c.Host) {
			return c, errors.New("tls: disable is only allowed for a loopback host in env dev")
		}
	default:
		return c, fmt.Errorf("tls %q: expected verify-full or disable", c.TLS)
	}
	switch c.CA {
	case "auto":
		c.CA = "system"
		if IsRDSHost(c.Host) {
			c.CA = "rds"
		}
	case "rds", "system":
	default:
		return c, fmt.Errorf("ca %q: expected auto, rds or system", c.CA)
	}
	if c.CA == "rds" {
		if _, ok := RDSRegion(c.Host); !ok {
			return c, errors.New("ca rds needs a regional RDS endpoint (NAME.ID.REGION.rds.amazonaws.com)")
		}
	}
	if c.TLS == "disable" {
		c.CA = ""
	}
	for _, s := range c.Schemas {
		if !dbRe.MatchString(s) {
			return c, fmt.Errorf("schemas: %q is not a valid schema name", s)
		}
	}
	return c, nil
}

func (mc ManifestConn) resolveAWS(alias, project string) (Conn, error) {
	c := Conn{Alias: alias, Project: project, Env: mc.Env, Engine: connections.AWS, Agent: mc.Agent, Migrations: "none",
		AccountID: mc.AccountID, Region: mc.Region, ReadRoleARN: mc.ReadRole, WriteRoleARN: mc.WriteRole, AllowedWrites: awscli.SortedWrites(mc.AllowedWrites),
		DeployRoleARN: mc.DeployRole, Terraform: def(mc.Terraform, "none")}
	if err := config.ValidateAlias(alias); err != nil {
		return c, err
	}
	switch c.Env {
	case connections.EnvDev, connections.EnvQA, connections.EnvStaging:
	case connections.EnvProd:
		return c, errors.New("env prod is not allowed: production connections stay out of the agent's reach")
	default:
		return c, errors.New("env is required (dev, qa or staging)")
	}
	if mc.URL != "" || mc.WriteUser != "" || mc.TLS != "" || mc.CA != "" || len(mc.Schemas) > 0 || (mc.Migrations != "" && mc.Migrations != "none") {
		return c, errors.New("engine aws does not use url, write_user, tls, ca, schemas or migrations")
	}
	if !awscli.AccountRe.MatchString(c.AccountID) {
		return c, errors.New(`account_id must be the 12-digit AWS account id (quote it: account_id: "123456789012")`)
	}
	if !awscli.RegionRe.MatchString(c.Region) {
		return c, fmt.Errorf("region %q is not an AWS region (e.g. us-east-1)", c.Region)
	}
	for name, arn := range map[string]string{"read_role": c.ReadRoleARN, "write_role": c.WriteRoleARN, "deploy_role": c.DeployRoleARN} {
		if arn == "" && name != "read_role" {
			continue
		}
		if !awscli.RoleARNRe.MatchString(arn) || strings.Split(arn, ":")[4] != c.AccountID {
			return c, fmt.Errorf("%s must be an IAM role ARN of account %s (arn:aws:iam::%s:role/NAME)", name, c.AccountID, c.AccountID)
		}
	}
	if _, ok := awsProfileOps[c.Agent]; !ok {
		return c, fmt.Errorf("agent %q: expected read, write or write-auto", c.Agent)
	}
	if c.Agent != "read" && (c.WriteRoleARN == "" || len(c.AllowedWrites) == 0) {
		return c, errors.New("agent write/write-auto needs write_role and allowed_writes")
	}
	if (c.WriteRoleARN == "") != (len(c.AllowedWrites) == 0) {
		return c, errors.New("write_role and allowed_writes go together")
	}
	for _, w := range c.AllowedWrites {
		if err := awscli.ValidWriteName(w); err != nil {
			return c, fmt.Errorf("allowed_writes: %v", err)
		}
	}
	switch c.Terraform {
	case "none":
	case "approve":
		if c.DeployRoleARN == "" {
			return c, errors.New("terraform: approve needs deploy_role")
		}
	default:
		return c, fmt.Errorf("terraform %q: expected none or approve (applies always need a person: «ws tf apply»)", c.Terraform)
	}
	if c.DeployRoleARN != "" && (c.DeployRoleARN == c.ReadRoleARN || c.DeployRoleARN == c.WriteRoleARN) {
		return c, errors.New("deploy_role must differ from read_role and write_role")
	}
	return c, nil
}

func (c *Conn) parseURL(raw string) error {
	if raw == "" {
		return errors.New("url is required, e.g. postgres://readonly_user@host:5432/database")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url: %v", err)
	}
	switch u.Scheme {
	case "postgres", "postgresql":
		c.Engine = connections.Postgres
	default:
		return fmt.Errorf("url scheme %q: only postgres:// is supported in manifests for now", u.Scheme)
	}
	if u.User == nil || u.User.Username() == "" {
		return errors.New("url needs the read-only user: postgres://USER@host/database")
	}
	if _, has := u.User.Password(); has {
		return errors.New("url contains a password: remove it; passwords are typed at the terminal, never stored in the repo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("url: query parameters are not supported; use the tls and ca keys")
	}
	c.ReadUser = u.User.Username()
	if !userRe.MatchString(c.ReadUser) {
		return fmt.Errorf("url user %q is not a valid user name", c.ReadUser)
	}
	c.Host = u.Hostname()
	if c.Host == "" {
		return errors.New("url has no host")
	}
	c.Port = 5432
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("url port %q is not valid", p)
		}
		c.Port = n
	}
	c.Database = strings.TrimPrefix(u.Path, "/")
	if !dbRe.MatchString(c.Database) {
		return fmt.Errorf("url database %q is not valid (postgres://user@host:port/DATABASE)", c.Database)
	}
	return nil
}

// IsRDSHost reports whether host is an Amazon RDS endpoint, whose certificates chain to the RDS CA bundles.
// (AWS China endpoints use a different trust store and are not covered.)
func IsRDSHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".rds.amazonaws.com")
}

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// RDSRegion extracts the region of an RDS endpoint (NAME.ID.REGION.rds.amazonaws.com).
func RDSRegion(host string) (string, bool) {
	if !IsRDSHost(host) {
		return "", false
	}
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if len(labels) < 6 {
		return "", false
	}
	r := labels[len(labels)-4]
	return r, regionRe.MatchString(r)
}

// RDSBundleDir is where the executor image ships the Amazon RDS regional CA bundles.
const RDSBundleDir = "/opt/secex/ca/rds"

// CAPath is the CA file inside the executor for this connection, or "" to use the system roots.
func (c Conn) CAPath() string {
	if c.CA != "rds" {
		return ""
	}
	r, _ := RDSRegion(c.Host)
	return RDSBundleDir + "/" + r + ".pem"
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func def(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
