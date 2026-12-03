package awscli

import (
	"bytes"
	"encoding/json"
	"strings"
)

// secretOutputWrites: escrituras cuya respuesta ES un secreto, una clave privada o un token. Se pueden ejecutar (si la
// conexión las permite), pero su salida jamás se devuelve al agente ni se guarda: solo el estado de la operación.
// Es el control real: el agente podría renombrar campos con --query, así que el tachado por nombre de campo
// (ScrubOutput) es solo una segunda capa.
var secretOutputWrites = map[string]bool{
	"ec2 create-key-pair": true, "acm export-certificate": true,
	"lightsail create-key-pair": true, "lightsail download-default-key-pair": true,
	"lightsail create-bucket-access-key": true,
	"apigateway create-api-key":          true, "appsync create-api-key": true, "ivs create-stream-key": true,
	"cognito-idp create-user-pool-client": true, "cognito-idp initiate-auth": true,
	"cognito-idp admin-initiate-auth": true, "cognito-idp respond-to-auth-challenge": true,
	"cognito-idp admin-respond-to-auth-challenge": true,
	"iot create-keys-and-certificate":             true, "iot create-provisioning-claim": true,
	"ssm create-activation": true, "ssm start-session": true,
	"rds generate-db-auth-token": true, "dsql generate-db-connect-auth-token": true,
	"dsql generate-db-connect-admin-auth-token": true,
}

// SecretOutput informa si la salida de la escritura debe retenerse por completo.
func SecretOutput(c Command) bool { return secretOutputWrites[c.Name()] }

// Redacted sustituye a los valores tachados.
const Redacted = "[REDACTED]"

// secretKeyParts: un campo cuyo nombre (en minúsculas) contiene alguna de estas partes se tacha.
var secretKeyParts = []string{"secret", "password", "passwd", "privatekey", "keymaterial", "sessiontoken",
	"accesstoken", "idtoken", "refreshtoken", "authtoken", "activationcode", "tokenvalue", "credentials"}

// notSecretKeys: nombres que coinciden con lo anterior pero no son secretos (identificadores, paginación).
var notSecretKeys = map[string]bool{"secretarn": true, "secretid": true, "secretname": true, "passwordlastused": true,
	"passwordpolicy": true, "masteruserpasswordarn": true}

func secretKey(k string) bool {
	k = strings.ToLower(k)
	if notSecretKeys[k] {
		return false
	}
	for _, p := range secretKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

// ScrubOutput tacha en una respuesta JSON los valores de los campos con nombre de secreto. Devuelve la salida (igual
// si no es JSON) y cuántos valores tachó.
func ScrubOutput(out []byte) ([]byte, int) {
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil || dec.More() {
		return out, 0
	}
	n := 0
	v = scrub(v, &n)
	if n == 0 {
		return out, 0
	}
	b, err := json.Marshal(v)
	if err != nil {
		return out, 0
	}
	return b, n
}

func scrub(v any, n *int) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if secretKey(k) && x != nil {
				t[k] = Redacted
				*n++
			} else {
				t[k] = scrub(x, n)
			}
		}
	case []any:
		for i := range t {
			t[i] = scrub(t[i], n)
		}
	}
	return v
}
