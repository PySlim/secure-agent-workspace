package awsconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/awstf"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

// OpTF es la operación de política de un cambio de Terraform.
const OpTF connector.Op = "aws.tf.prepare"

// TFPayload es lo que se almacena, se hashea y aprueba el operador: el destino (cuenta, región, roles) y el código EXACTO.
type TFPayload struct {
	ConnectionID  string            `json:"connection_id"`
	AccountID     string            `json:"account_id"`
	Region        string            `json:"region"`
	ReadRoleARN   string            `json:"read_role_arn"`
	DeployRoleARN string            `json:"deploy_role_arn"`
	Name          string            `json:"name"`
	FilesSHA256   string            `json:"files_sha256"`
	Files         map[string]string `json:"files"`
}

// ParseTFPayload decodifica un payload almacenado.
func ParseTFPayload(b []byte) (TFPayload, error) {
	var p TFPayload
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(&p)
	return p, err
}

// Summary: lo que recibe el agente al preparar.
func (p TFPayload) Summary() map[string]any {
	return map[string]any{"name": p.Name, "files": len(p.Files), "filesSHA256": p.FilesSHA256, "region": p.Region, "account": p.AccountID}
}

// Review: lo que revisa el operador (el código completo va en el payload).
func (p TFPayload) Review() map[string]any {
	return map[string]any{"name": p.Name, "files": awstf.SortedPaths(p.Files), "filesSHA256": p.FilesSHA256, "account": p.AccountID,
		"region": p.Region, "planRole": p.ReadRoleARN, "deployRole": p.DeployRoleARN}
}

// ParseTFRequest decodifica la solicitud del agente.
func ParseTFRequest(raw []byte) (awstf.Change, error) {
	var c awstf.Change
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, errors.New("JSON inválido (name, files)")
	}
	return c, c.Validate()
}

// PrepareTF valida el código y produce el payload canónico. No toca AWS.
func (c *Connector) PrepareTF(t connector.Target, raw []byte) (connector.Prepared, *connector.Failure) {
	conn, ok := c.conn(t)
	if !ok {
		return connector.Prepared{}, notAuthorized
	}
	if !conn.AWS.AllowsTerraform() || conn.Environment == connections.EnvProd {
		return connector.Prepared{}, fail(403, "terraform_not_configured", "la conexión no admite cambios de Terraform (sin aws.deploy_role_arn)")
	}
	ch, err := ParseTFRequest(raw)
	if err != nil {
		return connector.Prepared{}, fail(400, "tf_rejected", err.Error())
	}
	p := TFPayload{ConnectionID: conn.ID, AccountID: conn.AWS.AccountID, Region: conn.AWS.Region, ReadRoleARN: conn.AWS.ReadRoleARN,
		DeployRoleARN: conn.AWS.DeployRoleARN, Name: ch.Name, FilesSHA256: awstf.FilesSHA256(ch.Files), Files: ch.Files}
	body, _ := json.Marshal(p)
	return connector.Prepared{Kind: awstf.Kind, Body: body, EquivName: "tf:" + ch.Name}, nil
}

// Phases de un cambio de Terraform: el plan usa el rol de lectura; el apply, el de despliegue.
const (
	PhasePlan  = "plan"
	PhaseApply = "apply"
)

// Session asume el rol de la fase para la operación (sesión «secex-plan-ID» o «secex-ID») si el destino aprobado sigue
// siendo el de la conexión. La sesión dura 15 minutos (el plan) o 1 hora (el apply).
func (c *Connector) Session(ctx context.Context, t connector.Target, key connector.Secret, opID, phase string, payload []byte) (awscli.Creds, *connector.Failure) {
	conn, ok := c.conn(t)
	if !ok {
		return awscli.Creds{}, fail(409, "connection_unavailable", "la conexión ya no está disponible")
	}
	p, err := ParseTFPayload(payload)
	if err != nil {
		return awscli.Creds{}, fail(409, "invalid_payload", "contenido de la operación ilegible")
	}
	if p.ConnectionID != conn.ID || p.AccountID != conn.AWS.AccountID || p.Region != conn.AWS.Region ||
		p.ReadRoleARN != conn.AWS.ReadRoleARN || p.DeployRoleARN != conn.AWS.DeployRoleARN || conn.Environment == connections.EnvProd {
		return awscli.Creds{}, fail(409, "connection_changed", "la conexión cambió desde que se preparó la operación (cuenta, región o roles)")
	}
	role, session, dur := p.ReadRoleARN, "secex-plan-"+opID, 900
	if phase == PhaseApply {
		role, session, dur = p.DeployRoleARN, "secex-"+opID, 3600
	} else if phase != PhasePlan {
		return awscli.Creds{}, fail(400, "invalid_request", "fase no válida (plan|apply)")
	}
	secret, err := key()
	if err != nil {
		return awscli.Creds{}, fail(503, "credential_unavailable", "la credencial de la conexión no está disponible")
	}
	cr, err := c.runner(conn).AssumeRole(ctx, awscli.Creds{AccessKeyID: conn.Read.User, SecretAccessKey: secret},
		awscli.Target{Region: p.Region, RoleARN: role, Session: session}, dur)
	if err != nil {
		return awscli.Creds{}, fail(502, "assume_role_failed", "no se pudo asumir el rol: "+strings.TrimPrefix(err.Error(), awscli.ErrAssume.Error()+": "))
	}
	return cr, nil
}
