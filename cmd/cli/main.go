package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/ops"
)

// version se fija en la compilación del release (-ldflags "-X main.version=…").
// OJO: la prueba de oro de Brevo (testdata/golden/cli.golden) fija «secure-exec 0.2.0-dev» y NO se regenera: la versión del producto
// se inyecta en la compilación del release (install/release.sh: -X main.version=…).
var version = "0.2.0-dev"

// jsonOut: con --json se imprimen las respuestas del servidor sin formatear.
var jsonOut bool

const socket = "/run/secure-executor/executor.sock"
const maxHTML = 1 << 20

var client = &http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socket)
}}}

func api(method, path string, v any) ([]byte, error) {
	var body io.Reader
	if v != nil {
		b, e := json.Marshal(v)
		if e != nil {
			return nil, e
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequest(method, "http://unix"+path, body)
	if e != nil {
		return nil, e
	}
	if v != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 3<<20))
	if e != nil {
		return nil, e
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("servidor HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

var httpErrRe = regexp.MustCompile(`^servidor HTTP (\d{3}): (?:([a-z_]+): )?(.*)$`)

// errHints: ayuda breve y accionable por código de error del servidor (sin datos sensibles).
var errHints = map[string]string{
	"not_authorized":          "cuenta u operación no concedida a esta identidad (no se distingue de una cuenta inexistente); consulte «brevo accounts list»",
	"identity_unknown":        "esta identidad no está en la política del ejecutor; pida a un operador que la incorpore",
	"writes_disabled":         "las escrituras están deshabilitadas en el servidor (sin canal de aprobación); avise a un operador",
	"reconciliation_required": "hay una operación equivalente INDETERMINADA sin conciliar: NO reintente; un operador debe comprobarla y conciliarla",
	"limit_exceeded":          "límite operativo alcanzado; espere o cancele operaciones pendientes propias",
	"stale_base":              "la plantilla cambió en Brevo: descárguela de nuevo antes de preparar la actualización",
	"template_active":         "no se modifican plantillas activas",
	"direct_write_removed":    "la escritura directa fue retirada: use create/update (preparan una operación pendiente)",
	"account_disabled":        "la cuenta está deshabilitada",
	"credential_missing":      "la cuenta no tiene credencial disponible en el servidor; avise a un operador",
	"credential_invalid":      "la credencial de la cuenta no es válida en el servidor; avise a un operador",
	"wrong_channel":           "esta identidad no puede usar este canal",
	// bases de datos (secure-exec db …)
	"query_rejected":          "la consulta no se admite (una sola sentencia de lectura, sin funciones no autorizadas ni cambios de sesión): reescríbala; no intente eludir el control",
	"role_not_read_only":      "el usuario técnico de lectura de la conexión tiene privilegios de más; avise a un operador/DBA (no se ejecuta nada)",
	"target_mismatch":         "el servidor no es el destino esperado para esta conexión; avise a un operador",
	"authentication_failed":   "el servidor rechazó la credencial de la conexión; avise a un operador",
	"tls_verification_failed": "el certificado del servidor no es válido para esta conexión; avise a un operador (no se acepta TLS inseguro)",
	"tls_not_available":       "el servidor no ofrece TLS y la conexión lo exige; avise a un operador",
	"connection_disabled":     "la conexión está deshabilitada",
	"statement_timeout":       "la consulta superó el tiempo máximo; acótela (WHERE, LIMIT)",
	"lock_timeout":            "la consulta esperó demasiado por un bloqueo; reintente más tarde",
	"schema_not_allowed":      "ese esquema no está habilitado para la conexión",
	"connection_lost":         "se perdió la conexión con la base de datos; reintente",
	"connect_failed":          "no se pudo conectar con la base de datos; avise a un operador",
	"connection_busy":         "demasiadas consultas simultáneas sobre la conexión; espere",
	"environment_not_clean":   "el servicio tiene variables de entorno PG*; avise a un operador",
	"audit_failure":           "no se pudo registrar la auditoría: no se devuelven datos; avise a un operador",
	// AWS (secure-exec aws …)
	"aws_call_rejected":       "la llamada no se admite tal cual (opción global, valor con archivo o URL, parámetros sin «--nombre valor»): corríjala; no intente eludir el control",
	"aws_operation_forbidden": "esa operación no está disponible para el agente (devuelve secretos, o es una escritura fuera de la lista de la conexión); no busque rodeos",
	"assume_role_failed":      "el ejecutor no pudo asumir el rol IAM de la conexión; avise a un operador",
	"aws_timeout":             "la llamada superó el tiempo máximo; acótela (--max-items, filtros)",
	"aws_unavailable":         "el ejecutor no pudo ejecutar la AWS CLI; avise a un operador",
	"credential_unavailable":  "la credencial de la conexión no está disponible en el servidor; avise a un operador",
	"wrong_engine":            "esa operación no corresponde al motor de la conexión (db … para bases de datos, aws … para AWS)",
}

// dbErrHints replace errHints for «secure-exec db …»: the same server code means a connection, not a Brevo account.
var dbErrHints = map[string]string{
	"not_authorized": "conexión u operación no concedida a esta identidad (no se distingue de una conexión inexistente); consulte «secure-exec db connections list»",
}

// dbArea: the running command is «secure-exec db …» (selects dbErrHints).
var dbArea bool

// fatal imprime un error COMPACTO: código HTTP, etiqueta y mensaje, y una pista. Nunca secretos
// (el servidor ya devuelve mensajes sin claves ni HTML).
func fatal(e error) {
	msg := e.Error()
	if m := httpErrRe.FindStringSubmatch(msg); m != nil {
		tag, text := m[2], strings.TrimSpace(m[3])
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[:i]
		}
		if tag != "" {
			fmt.Fprintf(os.Stderr, "Error: servidor HTTP %s %s: %s\n", m[1], tag, clean(text, 240))
			h := errHints[tag]
			if dh, ok := dbErrHints[tag]; ok && dbArea {
				h = dh
			}
			if h != "" {
				fmt.Fprintln(os.Stderr, "Pista:", h)
			}
		} else {
			fmt.Fprintf(os.Stderr, "Error: servidor HTTP %s: %s\n", m[1], clean(text, 240))
		}
		os.Exit(1)
	}
	var oe *net.OpError
	if errors.As(e, &oe) {
		fmt.Fprintln(os.Stderr, "Error: no se pudo conectar con el ejecutor (¿servicio detenido o sin acceso al socket del agente?)")
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "Error:", clean(msg, 300))
	os.Exit(1)
}
func usage() {
	fmt.Fprintln(os.Stderr, `Uso: secure-exec (CLI del agente, plantillas Brevo multicuenta). Salida compacta; --json = JSON del servidor.

CONSULTAS (solo lectura)
  secure-exec brevo accounts list
  secure-exec brevo templates list --account ALIAS
  secure-exec brevo templates get ID --account ALIAS --output ARCHIVO.html

PREPARAR ESCRITURAS (no escriben nada: dejan una operación PENDIENTE)
  secure-exec brevo templates create --account ALIAS --file ARCHIVO.html --name NOMBRE --subject ASUNTO --sender-email CORREO [--sender-name NOMBRE]
  secure-exec brevo templates update ID --account ALIAS --file ARCHIVO.html --backup-dir DIRECTORIO

OPERACIONES PROPIAS
  secure-exec brevo operations list
  secure-exec brevo operations status ID
  secure-exec brevo operations cancel ID

OTROS: secure-exec health | secure-exec version

La cuenta se elige SIEMPRE con --account (no hay cuenta predeterminada). El servidor solo permite las
cuentas y operaciones concedidas a su identidad (SO_PEERCRED). La aprobación y la conciliación de
resultados indeterminados las hace un OPERADOR por otro canal (secure-exec-admin); esta CLI no puede.`)
	os.Exit(2)
}

func usageMsg(msg string) {
	fmt.Fprintln(os.Stderr, "Error:", msg)
	usage()
}

// requireAccount exige un alias explícito y con formato válido (el servidor lo valida de nuevo).
func requireAccount(alias string) string {
	if alias == "" {
		usageMsg("falta --account ALIAS (consulte las cuentas con: secure-exec brevo accounts list)")
	}
	if err := config.ValidateAlias(alias); err != nil {
		usageMsg(err.Error())
	}
	return alias
}

func writeExclusive(path string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, we := f.Write(b)
	ce := f.Close()
	if we != nil || ce != nil {
		_ = os.Remove(path)
		if we != nil {
			return we
		}
		return ce
	}
	return nil
}
func readHTML(path string) (string, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("archivo HTML debe ser regular")
	}
	if info.Size() > maxHTML {
		return "", errors.New("HTML supera 1 MiB")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	if len(b) < 11 {
		return "", errors.New("HTML demasiado corto")
	}
	return string(b), nil
}

// get consulta por la ruta v0.2 (cuenta explícita). Para la ruta v0.1 usar getLegacy.
func get(alias string, id int) (map[string]json.RawMessage, error) {
	return fetch(fmt.Sprintf("/v1/accounts/%s/brevo/templates/%d", alias, id))
}

func fetch(path string) (map[string]json.RawMessage, error) {
	b, e := api("GET", path, nil)
	if e != nil {
		return nil, e
	}
	var m map[string]json.RawMessage
	if e = json.Unmarshal(b, &m); e != nil {
		return nil, e
	}
	return m, nil
}
func fieldString(m map[string]json.RawMessage, k string) string {
	var s string
	_ = json.Unmarshal(m[k], &s)
	return s
}
func hash(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func parseID(s string) int {
	v, e := strconv.Atoi(s)
	if e != nil || v <= 0 {
		usage()
	}
	return v
}
func main() {
	// --json puede ir en cualquier posición; se retira antes de interpretar el resto
	args := []string{os.Args[0]}
	for _, a := range os.Args[1:] {
		if a == "--json" {
			jsonOut = true
			continue
		}
		args = append(args, a)
	}
	os.Args = args
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("secure-exec", version)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "health" {
		b, e := api("GET", "/health", nil)
		if e != nil {
			fatal(e)
		}
		fmt.Println(string(b))
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "db" {
		dbArea = true
		dbMain()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "aws" {
		dbArea = true
		awsMain()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "mail" {
		dbArea = true
		mailMain()
		return
	}
	if len(os.Args) < 4 || os.Args[1] != "brevo" {
		usage()
	}
	if os.Args[2] == "accounts" {
		if os.Args[3] != "list" || len(os.Args) != 4 {
			usage()
		}
		b, e := api("GET", "/v1/accounts", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
		} else {
			printAccounts(b)
		}
		return
	}
	if os.Args[2] == "operations" {
		operationsCmd()
		return
	}
	if os.Args[2] != "templates" {
		usage()
	}
	command := os.Args[3]
	switch command {
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		account := fs.String("account", "", "alias de la cuenta")
		_ = fs.Parse(os.Args[4:])
		if fs.NArg() != 0 {
			usage()
		}
		alias := requireAccount(*account)
		b, e := api("GET", "/v1/accounts/"+alias+"/brevo/templates", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
		} else {
			printTemplates(alias, b)
		}
	case "get":
		if len(os.Args) < 5 {
			usage()
		}
		id := parseID(os.Args[4])
		fs := flag.NewFlagSet("get", flag.ExitOnError)
		account := fs.String("account", "", "alias de la cuenta")
		output := fs.String("output", "", "ruta destino")
		_ = fs.Parse(os.Args[5:])
		if *output == "" {
			usage()
		}
		alias := requireAccount(*account)
		m, e := get(alias, id)
		if e != nil {
			fatal(e)
		}
		html := fieldString(m, "htmlContent")
		if html == "" {
			fatal(errors.New("sin HTML"))
		}
		if e = writeExclusive(*output, []byte(html)); e != nil {
			fatal(e)
		}
		metadata := map[string]any{"account": alias, "id": id, "name": fieldString(m, "name"), "subject": fieldString(m, "subject"), "sha256": hash(html)}
		if e = writeExclusive(*output+".meta.json", mustJSON(metadata)); e != nil {
			fmt.Fprintln(os.Stderr, "Aviso: HTML exportado pero metadatos no guardados:", e)
			os.Exit(1)
		}
		fmt.Printf("Plantilla %d exportada a %s (%d bytes, sha256 %s…; metadatos: %s.meta.json)\n", id, *output, len(html), short(hash(html)), *output)
	case "create":
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		account := fs.String("account", "", "alias de la cuenta")
		file := fs.String("file", "", "HTML")
		name := fs.String("name", "", "nombre")
		subject := fs.String("subject", "", "asunto")
		sender := fs.String("sender-email", "", "email remitente")
		senderName := fs.String("sender-name", "", "nombre remitente")
		confirm := fs.Bool("confirm", false, "OBSOLETO: se ignora")
		_ = fs.Parse(os.Args[4:])
		if *file == "" || *name == "" || *subject == "" || *sender == "" {
			usage()
		}
		alias := requireAccount(*account)
		warnConfirm(*confirm)
		html, e := readHTML(*file)
		if e != nil {
			fatal(e)
		}
		payload := map[string]any{"kind": "create", "name": *name, "subject": *subject, "senderEmail": *sender, "senderName": *senderName, "htmlContent": html}
		b, e := api("POST", "/v1/accounts/"+alias+"/operations", payload)
		if e != nil {
			fatal(e)
		}
		printPrepared(b, "")
	case "update":
		if len(os.Args) < 5 {
			usage()
		}
		id := parseID(os.Args[4])
		fs := flag.NewFlagSet("update", flag.ExitOnError)
		account := fs.String("account", "", "alias de la cuenta")
		file := fs.String("file", "", "HTML")
		backupDir := fs.String("backup-dir", "", "carpeta existente de respaldos")
		confirm := fs.Bool("confirm", false, "OBSOLETO: se ignora")
		_ = fs.Parse(os.Args[5:])
		if *file == "" || *backupDir == "" {
			usage()
		}
		alias := requireAccount(*account)
		warnConfirm(*confirm)
		html, e := readHTML(*file)
		if e != nil {
			fatal(e)
		}
		info, e := os.Stat(*backupDir)
		if e != nil {
			fatal(e)
		}
		if !info.IsDir() {
			fatal(errors.New("backup-dir no es directorio"))
		}
		m, e := get(alias, id)
		if e != nil {
			fatal(e)
		}
		var active bool
		_ = json.Unmarshal(m["isActive"], &active)
		if active {
			fatal(errors.New("plantilla ACTIVA: actualización bloqueada"))
		}
		old := fieldString(m, "htmlContent")
		if old == "" {
			fatal(errors.New("no se pudo recuperar HTML original"))
		}
		backupFile := filepath.Join(*backupDir, fmt.Sprintf("brevo-%d-%s.html", id, time.Now().UTC().Format("20060102T150405.000000000Z")))
		if e = writeExclusive(backupFile, []byte(old)); e != nil {
			fatal(fmt.Errorf("respaldo no creado, operación cancelada: %w", e))
		}
		// El servidor verifica que la plantilla siga igual (expectedSHA256) y la vuelve a
		// verificar justo antes de ejecutar; aquí solo se PREPARA: nada se escribe sin aprobación.
		payload := map[string]any{"kind": "update", "templateId": id, "htmlContent": html, "expectedSHA256": hash(old)}
		b, e := api("POST", "/v1/accounts/"+alias+"/operations", payload)
		if e != nil {
			fatal(fmt.Errorf("respaldo %s; %w", backupFile, e))
		}
		printPrepared(b, backupFile)
	default:
		usage()
	}
}

func warnConfirm(c bool) {
	if c {
		fmt.Fprintln(os.Stderr, "Aviso: --confirm está obsoleto y se ignora; la escritura SIEMPRE requiere la aprobación de un operador.")
	}
}

// printPrepared muestra el resultado de preparar: estado pendiente, hash y cómo aprobar.
func printPrepared(b []byte, backup string) {
	var r struct {
		OpID          string `json:"opId"`
		State         string `json:"state"`
		PayloadSHA256 string `json:"payloadSHA256"`
		ExpiresAt     string `json:"expiresAt"`
	}
	_ = json.Unmarshal(b, &r)
	if backup != "" {
		fmt.Printf("Respaldo: %s\n", backup)
	}
	if jsonOut {
		fmt.Println(string(b))
	} else {
		var o opView
		if json.Unmarshal(b, &o) == nil && o.OpID != "" {
			fmt.Printf("PENDIENTE op=%s cuenta=%s tipo=%s", o.OpID, clean(o.Account, 32), o.Kind)
			if o.TemplateID != 0 {
				fmt.Printf(" plantilla=%d", o.TemplateID)
			}
			fmt.Printf(" hash=%s html=%dB expira=%s\n", short(o.PayloadSHA256), o.HTMLBytes, clean(o.ExpiresAt, 25))
		} else {
			fmt.Println(string(b))
		}
	}
	ac := adminCmd()
	fmt.Fprintf(os.Stderr, "\nOperación %s PENDIENTE (hash %.12s…, expira %s).\nNO se ha escrito nada en Brevo. Un operador debe revisarla y aprobarla:\n  %s operations show %s\n  %s operations approve %s\n", r.OpID, r.PayloadSHA256, r.ExpiresAt, ac, r.OpID, ac, r.OpID)
}

// operations: consulta o cancela operaciones PROPIAS (la identidad la fija el servidor).
func operationsCmd() {
	if len(os.Args) < 4 {
		usage()
	}
	switch os.Args[3] {
	case "list":
		if len(os.Args) != 4 {
			usage()
		}
		b, e := api("GET", "/v1/operations", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
		} else {
			printOperations(b)
		}
	case "status", "cancel":
		if len(os.Args) != 5 || !ops.ValidID(os.Args[4]) {
			usageMsg("se requiere un ID de operación válido (32 caracteres hexadecimales)")
		}
		method, path := "GET", "/v1/operations/"+os.Args[4]
		if os.Args[3] == "cancel" {
			method, path = "POST", path+"/cancel"
		}
		b, e := api(method, path, nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
		} else {
			printOperation(b)
		}
	default:
		usage()
	}
}

func mustJSON(v any) []byte { b, _ := json.MarshalIndent(v, "", "  "); return append(b, '\n') }
