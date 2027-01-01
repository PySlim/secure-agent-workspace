package main

import (
	"encoding/json"
	"sort"

	"example.com/secure-executor/internal/connections"
)

// connection list --json: a stable, machine-readable view of the catalog and of the grants on each connection, for tools
// such as «ws status». It holds no secrets: only names, destinations, state and operation names.

const connListFormat = "secure-executor/connection-list"

type connListDoc struct {
	Format        string         `json:"format"`
	SchemaVersion int            `json:"schema_version"`
	PolicyVersion int            `json:"policy_version"`
	Identities    []connListID   `json:"identities"` // who the executor knows (name, uid, role); no secrets
	Connections   []connListItem `json:"connections"`
}

type connListID struct {
	Name string `json:"name"`
	UID  uint32 `json:"uid"`
	Role string `json:"role"`
}

type connListItem struct {
	Alias       string          `json:"alias"`
	ID          string          `json:"id"`
	Engine      string          `json:"engine"`
	Project     string          `json:"project"`
	Environment string          `json:"environment"`
	Enabled     bool            `json:"enabled"`
	CanWrite    bool            `json:"can_write"`
	Host        string          `json:"host"`
	Port        int             `json:"port"`
	Database    string          `json:"database,omitempty"`
	ServiceName string          `json:"service_name,omitempty"`
	SID         string          `json:"sid,omitempty"`
	ReadUser    string          `json:"read_user"`
	WriteUser   string          `json:"write_user,omitempty"`
	TLSMode     string          `json:"tls_mode"`
	TLSCA       bool            `json:"tls_ca"` // a CA file is configured (else the system roots)
	Problems    []string        `json:"problems"`
	Grants      []connListGrant `json:"grants"`
	AWS         *connListAWS    `json:"aws,omitempty"`
	MailFolders []string        `json:"mail_folders,omitempty"`
}

type connListAWS struct {
	Region        string   `json:"region"`
	AccountID     string   `json:"account_id"`
	ReadRoleARN   string   `json:"read_role_arn"`
	WriteRoleARN  string   `json:"write_role_arn,omitempty"`
	AllowedWrites []string `json:"allowed_writes,omitempty"`
	DeployRoleARN string   `json:"deploy_role_arn,omitempty"`
}

type connListGrant struct {
	Identity   string   `json:"identity"`
	Operations []string `json:"operations"`
}

func (e *Env) connListJSON() error {
	doc := connListDoc{Format: connListFormat, SchemaVersion: 1, Identities: []connListID{}, Connections: []connListItem{}}
	grants := map[string][]connListGrant{}
	if pol, err := e.loadPolicy(); err == nil {
		doc.PolicyVersion = pol.Version
		for _, i := range pol.Identities {
			doc.Identities = append(doc.Identities, connListID{i.Name, i.UID, i.Role})
		}
		if pol.ConnectionGrants != nil {
			for _, g := range *pol.ConnectionGrants {
				ops := append([]string{}, g.Operations...)
				sort.Strings(ops)
				grants[g.Connection] = append(grants[g.Connection], connListGrant{g.Identity, ops})
			}
		}
	} else if !isNotExist(err) {
		return err
	}
	conns, err := e.loadConns()
	if err != nil && !isNotExist(err) {
		return err
	}
	if conns != nil {
		for _, c := range conns.Connections {
			g := grants[c.Alias]
			if g == nil {
				g = []connListGrant{}
			}
			sort.Slice(g, func(i, j int) bool { return g[i].Identity < g[j].Identity })
			probs := e.connProblems(c)
			if probs == nil {
				probs = []string{}
			}
			wu := ""
			if c.Write != nil {
				wu = c.Write.User
			}
			var folders []string
			if c.Mail != nil {
				folders = c.Mail.Folders
			}
			doc.Connections = append(doc.Connections, connListItem{
				ReadUser: c.Read.User, WriteUser: wu, TLSCA: c.TLS.CARef != "",
				Alias: c.Alias, ID: c.ID, Engine: c.Engine, Project: c.Project, Environment: c.Environment,
				Enabled: c.Enabled, CanWrite: c.CanWrite(), Host: c.Host, Port: c.Port,
				Database: c.Database, ServiceName: c.ServiceName, SID: c.SID, TLSMode: c.TLS.Mode,
				Problems: probs, Grants: g, AWS: awsListItem(c), MailFolders: folders,
			})
		}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = e.Out.Write(append(b, '\n'))
	return err
}

func awsListItem(c connections.Connection) *connListAWS {
	if c.AWS == nil {
		return nil
	}
	return &connListAWS{c.AWS.Region, c.AWS.AccountID, c.AWS.ReadRoleARN, c.AWS.WriteRoleARN, c.AWS.AllowedWrites, c.AWS.DeployRoleARN}
}
