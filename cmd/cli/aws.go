package main

// Subárbol «aws» de la CLI del agente (M5, nivel 1): llamadas a la AWS CLI que EJECUTA el ejecutor con un rol IAM asumido.
// La CLI nunca recibe claves ni credenciales de sesión: solo envía el alias, el servicio, la operación y sus parámetros.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func awsUsage() {
	fmt.Fprintln(os.Stderr, `Uso: secure-exec aws … (salida compacta; --json = JSON del servidor)

  secure-exec aws connections list
  secure-exec aws call --connection ALIAS [--output RESULTADO.json] SERVICIO OPERACIÓN [--param valor]...
  secure-exec aws change prepare --connection ALIAS [--expires SEGUNDOS] SERVICIO OPERACIÓN [--param valor]...
  secure-exec aws change list | status OPID | cancel OPID
  secure-exec aws tf prepare --connection ALIAS --dir DIRECTORIO --name NOMBRE   (cambio de infraestructura con Terraform)

Ejemplos:
  secure-exec aws call --connection acme-aws-qa ecs describe-services --cluster main --services api
  secure-exec aws call --connection acme-aws-qa logs filter-log-events --log-group-name /ecs/api --filter-pattern ERROR --max-items 50
  secure-exec aws change prepare --connection acme-aws-qa ecs update-service --cluster main --service api --force-new-deployment

«aws call» ejecuta solo LECTURAS (describe-, list-, get-…) con el rol de lectura de la conexión; las que devuelven secretos
(Secrets Manager, parámetros SSM, tokens de ECR/EKS…) no están disponibles. La región, la salida y el perfil los fija el
ejecutor: --region, --profile, --endpoint-url, --output y --cli-* se rechazan, y también los valores file:// y fileb://
(escriba el JSON en línea). Los resultados se limitan en bytes y tiempo; sin --max-items se devuelve solo la primera página.
«aws change prepare» PREPARA una escritura de la lista de la conexión («escrituras=» en connections list): con aprobación
queda PENDIENTE hasta que un operador la apruebe; automática se ejecuta al prepararla. Producción: nunca. Si el estado
es indeterminate: no reintente (un operador lo comprueba en CloudTrail, sesión secex-OPID).
«aws tf prepare» envía el código de Terraform del directorio (*.tf, *.tfvars y datos; sin .terraform/ ni estado local)
como operación PENDIENTE: nunca se ejecuta solo. Exige backend "s3", solo admite los proveedores hashicorp/aws y
hashicorp/random y módulos locales, y rechaza provisioners y data "external". El operador ve el plan y lo aplica.`)
	os.Exit(2)
}

func awsUsageMsg(msg string) {
	fmt.Fprintln(os.Stderr, "Error:", msg)
	awsUsage()
}

// awsArgs separa las opciones de la CLI (antes del servicio) de la llamada.
func awsArgs(a []string, allowed ...string) (map[string]string, string, string, []string) {
	opts := map[string]string{}
	ok := map[string]bool{}
	for _, x := range allowed {
		ok[x] = true
	}
	i := 0
	for i < len(a) {
		t := a[i]
		if t == "--" {
			i++
			break
		}
		if !strings.HasPrefix(t, "--") {
			break
		}
		name, val, eq := strings.Cut(strings.TrimPrefix(t, "--"), "=")
		if !ok[name] {
			awsUsageMsg("opción desconocida antes del servicio: --" + name + " (los parámetros de AWS van DESPUÉS de SERVICIO OPERACIÓN)")
		}
		if !eq {
			if i+1 >= len(a) {
				awsUsageMsg("falta el valor de --" + name)
			}
			val = a[i+1]
			i++
		}
		opts[name] = val
		i++
	}
	rest := a[i:]
	if len(rest) < 2 {
		awsUsageMsg("indique SERVICIO y OPERACIÓN (como en «aws SERVICIO OPERACIÓN»)")
	}
	return opts, rest[0], rest[1], rest[2:]
}

func awsMain() {
	a := os.Args[2:]
	if len(a) == 0 {
		awsUsage()
	}
	switch {
	case len(a) == 2 && a[0] == "connections" && a[1] == "list":
		b, e := api("GET", "/v1/connections", nil)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printConnections(b)
	case a[0] == "call":
		opts, svc, op, args := awsArgs(a[1:], "connection", "output")
		alias := requireConnection(opts["connection"])
		b, e := api("POST", "/v1/connections/"+alias+"/aws/call", map[string]any{"service": svc, "operation": op, "args": nonNil(args)})
		if e != nil {
			fatal(e)
		}
		printAWSCall(b, opts["output"])
	case a[0] == "change" && len(a) >= 2 && a[1] == "prepare":
		opts, svc, op, args := awsArgs(a[2:], "connection", "expires")
		alias := requireConnection(opts["connection"])
		req := map[string]any{"service": svc, "operation": op, "args": nonNil(args)}
		if s := opts["expires"]; s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 60 || n > 86400 {
				awsUsageMsg("--expires debe estar entre 60 y 86400 segundos")
			}
			req["expires_in_seconds"] = n
		}
		b, e := api("POST", "/v1/connections/"+alias+"/aws/changes", req)
		if e != nil {
			fatal(e)
		}
		if jsonOut {
			fmt.Println(string(b))
			return
		}
		printChange(b, true)
	case a[0] == "tf":
		awsTF(a[1:])
	case a[0] == "change":
		dbChange(a[1:]) // list | status | cancel: las operaciones de conexiones son comunes a todos los motores
	default:
		awsUsage()
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func printAWSCall(b []byte, outFile string) {
	if jsonOut && outFile == "" {
		fmt.Println(string(b))
		return
	}
	var r struct {
		Service    string          `json:"service"`
		Operation  string          `json:"operation"`
		Region     string          `json:"region"`
		Output     json.RawMessage `json:"output"`
		Text       string          `json:"text"`
		Truncated  bool            `json:"truncated"`
		DurationMs int64           `json:"durationMs"`
	}
	if json.Unmarshal(b, &r) != nil {
		fmt.Println(string(b))
		return
	}
	var out []byte
	if len(r.Output) > 0 {
		var buf bytes.Buffer
		if json.Indent(&buf, r.Output, "", "  ") == nil {
			out = buf.Bytes()
		} else {
			out = r.Output
		}
	} else {
		out = []byte(r.Text)
	}
	if outFile != "" {
		if err := writeExclusive(outFile, append(out, '\n')); err != nil {
			fatal(err)
		}
		fmt.Printf("%s %s (%s): %d bytes → %s\n", r.Service, r.Operation, r.Region, len(out), outFile)
	} else {
		fmt.Println(string(out))
	}
	if r.Truncated {
		fmt.Fprintln(os.Stderr, "AVISO: salida TRUNCADA por el límite de la conexión; acote la consulta (--max-items, --query, filtros)")
	}
}
