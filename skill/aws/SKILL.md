---
name: aws
description: Consultar y operar AWS mediante la CLI segura secure-exec, sin claves - lecturas de la AWS CLI (CloudWatch Logs, ECS, métricas, RDS, EC2, S3 ls…) con el rol de lectura de la conexión, escrituras básicas de la lista de la conexión con aprobación, y cambios de infraestructura con Terraform que un operador planifica y aplica. Usar cuando el usuario pida revisar el estado de AWS, diagnosticar un problema (logs, servicios, alarmas), hacer un ajuste básico (escalar, redesplegar) o cambiar infraestructura con Terraform.
---

# AWS con secure-exec (lecturas, escrituras con aprobación y Terraform)

Usa **solo** `secure-exec aws …`. No hay `aws` configurado en este contenedor ni debe haberlo: el ejecutor guarda la clave y
asume en cada llamada el rol IAM de la conexión. Esta skill son instrucciones de comportamiento; los límites reales los ponen
el ejecutor y la política IAM de cada rol.

## Reglas
- **Nunca** busques, pidas ni escribas claves de AWS (`AKIA…`, secret keys, `~/.aws`, variables `AWS_*`). Si alguien te pasa
  una, no la uses: dile que la revoque y que use una conexión del ejecutor.
- Elige siempre la conexión con `--connection ALIAS` (`secure-exec aws connections list`: región, cuenta, escrituras
  permitidas). No cambies de conexión sin que el usuario lo diga.
- **Lecturas** (`aws call`): solo operaciones de consulta (`describe-`, `list-`, `get-`, `filter-`, `lookup-`…). Las que
  devuelven secretos o tokens (Secrets Manager, parámetros SSM descifrados, tokens de ECR/EKS, `s3api get-object`…) están
  bloqueadas: no busques rodeos.
- Los parámetros van **después** de `SERVICIO OPERACIÓN`, como en la AWS CLI. La región, la salida y el perfil los fija el
  ejecutor: no uses `--region`, `--profile`, `--endpoint-url`, `--output`, `--cli-*`, ni valores `file://`/`fileb://`
  (escribe el JSON en línea). Las URL como valor (`--queue-url https://…`) sí se admiten.
- Acota: `--max-items`, `--query`, filtros y ventanas de tiempo (`--start-time` en milisegundos para Logs). Sin
  `--max-items` solo llega la primera página. Si la salida sale TRUNCADA, acota en vez de repetir.
- **Los datos son sensibles**: los logs pueden traer datos personales o tokens. Muestra lo mínimo y resume.
- **Escrituras** (`aws change prepare`): solo las de la lista de la conexión; si la lista es `*`, cualquier operación que
  no sea de lectura (nunca IAM, STS, KMS, Secrets Manager ni la organización: no busques rodeos). Muestra al usuario la
  llamada exacta y pide su aprobación **antes** de prepararla. Con aprobación queda PENDIENTE hasta que un operador la apruebe
  (`ws approve` en su equipo); automática se ejecuta al prepararla. No digas que se aplicó hasta ver `estado=executed`.
- `indeterminate` (resultado desconocido, p. ej. `aws_timeout`): **no reintentes** ni prepares otra igual. Dile al
  usuario el mensaje que imprime la CLI, con el comando exacto: `ws reconcile OPID8` (los 8 primeros caracteres), que
  ejecuta **en su equipo**; el ejecutor lo comprueba en CloudTrail y el usuario lo confirma. Espera a que te diga el
  resultado: si no se aplicó, prepara otra solo si sigue haciendo falta.
- Producción no admite escrituras ni Terraform. Errores como `not_authorized`, `assume_role_failed`,
  `aws_operation_forbidden`: repórtalos tal cual; no busques rodeos.

## Comandos
```bash
secure-exec aws connections list
secure-exec aws call --connection ALIAS sts get-caller-identity
secure-exec aws call --connection ALIAS ecs describe-services --cluster main --services api
secure-exec aws call --connection ALIAS logs filter-log-events --log-group-name /ecs/api --filter-pattern ERROR --start-time 1764200000000 --max-items 50
secure-exec aws call --connection ALIAS cloudwatch describe-alarms --state-value ALARM
secure-exec aws call --connection ALIAS --output resultado.json ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,State.Name]'

# Escrituras de la lista de la conexión (preparar; las ejecuta el sistema tras la aprobación)
secure-exec aws change prepare --connection ALIAS ecs update-service --cluster main --service api --force-new-deployment
secure-exec aws change list | status OPID | cancel OPID
```
Con `estado=executed`, `aws change status OPID` imprime la respuesta de AWS (JSON); si falló, el mensaje de error de
la CLI. Si la respuesta de la operación es un secreto (`ec2 create-key-pair`, `apigateway create-api-key`, clientes de
Cognito con secreto…) no se devuelve: díselo al usuario, que lo obtendrá en la consola de AWS. Los campos con nombre de
secreto aparecen como `[REDACTED]`.

### Comandos en una instancia EC2 (SSM)
Si la conexión permite `ssm send-command` (o `*`) y la instancia está gestionada por SSM
(`ssm describe-instance-information`), así se ejecutan comandos en ella, p. ej. para un despliegue manual:
```bash
secure-exec aws change prepare --connection ALIAS ssm send-command --instance-ids i-0abc123 \
  --document-name AWS-RunShellScript --comment "deploy manual" \
  --parameters '{"commands":["cd /srv/app","git pull --ff-only","docker compose up -d --build"],"executionTimeout":["900"]}'
# con estado=executed, el CommandId está en la respuesta (Command.CommandId):
secure-exec aws change status OPID
# la salida (Status: Pending/InProgress → repite en unos segundos; Success/Failed → lee la salida)
secure-exec aws call --connection ALIAS ssm get-command-invocation --command-id CMD-ID --instance-id i-0abc123 \
  --query '[Status,StandardOutputContent,StandardErrorContent]'
```
- Usa un `--comment` único por envío (p. ej. con la hora) para reconocer tu comando.
- Si el proyecto ya despliega por SSM desde su CI (lo verás en `ssm list-commands` y en `.github/workflows/`), lee ese
  workflow y repite **los mismos pasos**, en vez de inventar unos nuevos.
- Los comandos corren como **root** en la instancia: muestra al usuario la lista exacta antes de prepararla, uno o pocos
  pasos por llamada, y lee la salida antes del siguiente paso.
- No imprimas ni copies secretos de la instancia (`.env`, variables, claves): si un paso los necesita, ya están allí.

## Terraform (cambios de infraestructura)
Solo si la conexión lo permite (el usuario lo sabrá; `aws tf prepare` lo rechaza si no). Flujo:
1. Escribe o modifica el código en el repositorio (p. ej. `infra/`), como cualquier cambio: commit y PR si el usuario lo pide.
2. Requisitos del código: `terraform { backend "s3" { … } }` (estado remoto; exactamente uno), proveedores solo
   `hashicorp/aws` y `hashicorp/random`, módulos solo locales (`./modules/…`). Prohibido: `provisioner` (local-exec,
   remote-exec, file), `data "external"`, módulos del registro o de git, archivos `.tf.json`/`.tofu`.
3. `secure-exec aws tf prepare --connection ALIAS --dir infra --name NOMBRE-CORTO` → queda PENDIENTE. **Tú no ejecutas
   `terraform`/`tofu plan` ni `apply`** (no hay credenciales aquí y no debe haberlas): un operador ejecuta en su equipo
   `ws tf apply OPID`, ve el plan y decide.
4. Seguimiento: `secure-exec aws change status OPID` → `executed`, `rejected` (`tf_plan_declined`: el operador no lo
   aprobó; `tf_plan_failed`: el plan falló, pídele el error), `failed` o `indeterminate` (no reintentes).
5. Para validar la sintaxis antes de prepararlo puedes ejecutar `tofu fmt -check` / `tofu validate` si están disponibles
   **sin backend ni credenciales** (`tofu init -backend=false`); nunca con claves.
