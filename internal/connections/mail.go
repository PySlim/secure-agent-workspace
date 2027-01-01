package connections

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mail: un buzón de correo que se lee por IMAP (internal/mailconn). Host y Port son los del servidor IMAP (TLS
// implícito); credentials.read es la dirección del buzón y su contraseña, normalmente una contraseña de aplicación.
const Mail = "mail"

const (
	GmailIMAPHost = "imap.gmail.com"
	ZohoIMAPHost  = "imap.zoho.com"
	IMAPSPort     = 993

	// Límites de una lectura de correo: abrir sesión y buscar en un buzón grande tarda más que una consulta SQL, y el
	// texto de un mensaje rara vez pasa de unos KB (MailMaxBytes acota lo que recibe el agente; el tope es Caps.MaxBytes).
	MailTimeoutCapMs = 60000
	MailTimeoutMs    = 30000
	MailMaxBytes     = 100 << 10

	maxMailFolders = 16
)

// MailConfig es el alcance de una conexión mail.
type MailConfig struct {
	Folders []string // las ÚNICAS carpetas que el agente puede ver, por su nombre exacto
}

type rawMail struct {
	Folders []string `json:"folders"`
}

// AllowsFolder informa si la carpeta está en la conexión. Solo INBOX se compara sin distinguir mayúsculas (RFC 9051).
func (m *MailConfig) AllowsFolder(name string) bool {
	if m == nil {
		return false
	}
	for _, f := range m.Folders {
		if f == name || f == "INBOX" && strings.EqualFold(name, f) {
			return true
		}
	}
	return false
}

var mailUserRe = regexp.MustCompile(`^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

// ValidMailUser informa si s es una dirección de correo simple.
func ValidMailUser(s string) bool { return len(s) <= 253 && mailUserRe.MatchString(s) }

// NormalizeFolders valida la lista de carpetas y escribe INBOX en mayúsculas.
func NormalizeFolders(in []string) ([]string, error) {
	if len(in) == 0 || len(in) > maxMailFolders {
		return nil, errors.New("folders: give 1 to 16 folder names, e.g. [INBOX]")
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range in {
		if strings.EqualFold(f, "INBOX") {
			f = "INBOX"
		}
		if f == "" || len(f) > 200 || f != strings.TrimSpace(f) || !utf8.ValidString(f) || strings.ContainsAny(f, "*%") || strings.IndexFunc(f, unicode.IsControl) >= 0 {
			return nil, errors.New("folders: a name is not valid (exact folder names, without * or %)")
		}
		if seen[f] {
			return nil, errors.New("folders: a name is repeated")
		}
		seen[f] = true
		out = append(out, f)
	}
	return out, nil
}

// parseMail valida el destino, el transporte y las carpetas de una conexión mail (host y puerto ya se validaron).
func parseMail(bad func(string, ...any), w string, r rawConn, c *Connection) {
	c.TLS, c.Schemas = TLS{Mode: TLSVerifyFull}, nil
	if r.Database != "" || r.ServiceName != "" || r.SID != "" || r.Pin != nil || r.Schemas != nil {
		bad("%s: una conexión mail no usa database, service_name, sid, identity_pin ni schemas", w)
	}
	if t := r.TLS; t != nil {
		if t.ClientCert != "" || t.ClientKey != "" || t.Wallet != "" || t.WalletPassCrd != "" {
			bad("%s: una conexión mail solo admite tls.mode y tls.ca_credential", w)
		}
		switch t.Mode {
		case "", TLSVerifyFull:
			if t.CACredential != "" && !secretRe.MatchString(t.CACredential) {
				bad("%s: tls.ca_credential no válida (formato %s; es un NOMBRE de credencial)", w, secretRe.String())
			}
			c.TLS.CARef = t.CACredential
		case TLSDisable:
			c.TLS.Mode = TLSDisable
			if t.CACredential != "" {
				bad("%s: tls.ca_credential no tiene sentido con tls.mode=disable", w)
			}
			if !loopbackHost(r.Host) || r.Environment != EnvDev {
				bad("%s: tls.mode=disable solo se admite para un host de bucle local en el ambiente dev", w)
			}
		default:
			bad("%s: tls.mode no válido (verify-full|disable)", w)
		}
	}
	if r.Mail == nil {
		bad("%s: falta el bloque «mail» (folders)", w)
		return
	}
	f, err := NormalizeFolders(r.Mail.Folders)
	if err != nil {
		bad("%s: mail.%v", w, err)
	}
	c.Mail = &MailConfig{Folders: f}
}
