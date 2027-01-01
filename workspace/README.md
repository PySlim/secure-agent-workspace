# secure-agent-workspace

[English version](README.en.md)

Espacio de trabajo aislado para Claude Code, **sin root**: el agente trabaja sin pedir permisos dentro de
un contenedor sin capacidades, sale a internet solo por un proxy con lista de dominios y llega a bases de
datos y servicios únicamente a través de **secure-executor**, sin conocer contraseñas. Las aprobaciones
se hacen desde el host, fuera de su alcance.

Nada está fijado a un equipo: cada dev genera su configuración con `ws init` (fuera del repo).

## Arquitectura

```
 host del dev (operador de confianza) ── podman sin root, sin sudo en ningún paso
 │
 ├─ executor   secure-executor + secure-executor-ctl          red propia → bases de datos / Brevo
 │             credenciales y política en volúmenes; canal de aprobación SOLO dentro (ws approve)
 │             └─ volumen agent-sock: socket del agente (0660, grupo del agente) ─────────────┐
 ├─ egress     tinyproxy con lista de DOMINIOS                  red interna + red con salida  │
 └─ workspace  uno por proyecto: Claude Code*, Go, Node, Python, psql, git, gh                │
               uid propio sin capacidades (CapEff=CapBnd=0), no-new-privileges, raíz de solo   │
               lectura, red INTERNA (sin DNS externo) → HTTPS_PROXY=egress ; socket ◄─────────┘
```
\* Claude Code es software de Anthropic y no va dentro de la imagen publicada: `ws claude` lo instala desde npm
(`@anthropic-ai/claude-code`) la primera vez en el volumen del home del proyecto, y después se actualiza solo. Con
`WS_CLAUDE_VERSION=2.1.0` (en la configuración de `ws`) se fija una versión y no se actualiza. Su uso se rige por
los términos de Anthropic; este proyecto no está afiliado a Anthropic.

Todos los contenedores usan `--uidmap 0:1:65536`, así que los ids internos coinciden: el ejecutor ve al
agente de cada proyecto por su uid (1001, 1002…, `SO_PEERCRED`) y nada depende del rango de subuid de cada dev.

## Inicio rápido

Requisitos: `podman` funcionando sin root (en Linux, un rango de 65536 ids en `/etc/subuid` y `/etc/subgid`;
en macOS y Windows, una `podman machine`). `ws doctor` lo comprueba y dice cómo arreglar lo que falte.
En Windows, usa WSL2 con Ubuntu 24.04 y, dentro, los pasos de Linux (probado en Windows Server 2025). Windows nativo con
`podman machine` funciona con Podman 6.2 o posterior, en una máquina creada con esa versión: las creadas con 6.1 o anterior
no aplican los límites de memoria y procesos y hay que recrearlas (`podman machine rm`, `podman machine init`; `ws doctor`
lo indica). Ver [#9](https://github.com/PySlim/secure-agent-workspace/issues/9).

```
ws init                 # comprueba el equipo, pregunta la configuración (~/.config/claude-ws/config)
                        # y descarga las imágenes de la versión (fijadas por digest; también: ws pull)
ws start                # ejecutor y proxy; los workspaces se crean por proyecto (abajo)
```

Desde un clon, para desarrollar: `go build -o ~/.local/bin/ws ./cmd/ws` y, en lugar de descargarlas, construir
las imágenes con `ws build` (el ejecutor se compila con el código confirmado en `WS_SECEX_REF`, nunca con cambios
sin commit). `ws build` usa el clon de `--src`, el de `WS_SECEX_SRC` o el directorio actual.

## Empezar un proyecto (un workspace por proyecto)

Cada proyecto tiene su propio workspace, su agente y su token de GitHub. Sus repos y conexiones se declaran en
`.claude-ws.yaml`, en la raíz de su repo principal (referencia: `examples/claude-ws.example.yaml`). Desde el clon
local del repo:

```
ws manifest init [DIR…]                  # 0. genera .claude-ws.yaml a partir del «origin» de los clones
                                         # 1. edítalo: conexiones solo si hacen falta bases de datos o AWS
ws manifest check .claude-ws.yaml        # 2. valídalo
ws project plan --file .claude-ws.yaml   # 3. opcional: qué haría el paso 4, sin cambiar nada
ws project add --file .claude-ws.yaml    # 4. crea el workspace, pide el token de GitHub del proyecto y clona
ws claude NOMBRE                         # 5. Claude Code en el workspace del proyecto
                                         # 6. sube .claude-ws.yaml por PR; desde entonces: ws project add OWNER/REPO
```

La misma lista, en inglés, sale al final de `ws help` y al terminar `ws manifest init`. Para cambiar el token:
`ws secret github NOMBRE` y luego `ws project recreate NOMBRE`.

**Servicios para las pruebas.** En el workspace no hay Docker (sería una puerta al host). Lo que las pruebas suelen
pedirle a Docker (una base de datos, una caché, una cola, un servidor simulado) se declara en `services:` del
manifiesto, como los `services:` de un job de CI:

```yaml
services:
  db: {image: postgres:16, env: {POSTGRES_PASSWORD: test}}
  cache: {image: redis:7}
```

`ws project add` los enseña y pregunta antes de ejecutarlos. `ws` los arranca junto al workspace (y los para con
`ws project stop`) en una red interna solo de ese proyecto: el agente llega a ellos por su nombre (`db:5432`), sin
internet, sin carpetas del host y sin credenciales. Sus datos son desechables: un cambio en su entrada los recrea
vacíos. Valores de prueba solamente: el manifiesto está en el repositorio. `ws status` muestra su estado.

**Construir y publicar imágenes.** Tampoco se construyen dentro del workspace. El agente prepara y confirma (commit)
el `Containerfile`/`Dockerfile` y te pide el build; tú lo lanzas en el host:

```
ws image build NOMBRE api [--ref COMMIT] [--file deploy/api.Dockerfile] [--tag acme-api:1.4] [--offline]
ws image push localhost/acme-api:1.4 123456789012.dkr.ecr.us-east-1.amazonaws.com/acme-api:1.4
ws image ls
```

- `build` toma el **commit** (`git archive` dentro del workspace; lo no confirmado no entra), te enseña el commit, el
  archivo de build completo y sus imágenes base, y solo construye si respondes `y`. Rechaza `ADD` desde URL o git.
- Los `RUN` corren como un subuid (no tu usuario), sin secretos ni carpetas del host, con internet pero sin llegar a
  los servicios de tu máquina. La lista de dominios del proxy no se aplica aquí (un build sin root no puede usar una
  red con nombre); `--offline` construye sin red.
- Capturas de Playwright grabadas en el contenedor oficial (`toHaveScreenshot`): el navegador corre como servicio
  en esa misma imagen y las pruebas siguen en el workspace. Receta probada: `examples/playwright-remote/`.
- `push` solo publica imágenes construidas con `ws image build`, pide confirmación, usa **tu** login del registro
  (`podman login`; para ECR, `aws ecr get-login-password … | podman login …`; el error lo explica) y devuelve la
  referencia `…@sha256:` para dársela al agente. Desplegar sigue pasando por las conexiones AWS con aprobación.

Conexiones a mano, sin manifiesto (las contraseñas se piden sin eco; cada cambio se revisa y se confirma):
```
ws conn add --alias mi-bd --engine postgresql --project P --env qa --host H --port 5432 \
            --database D --read-user R --write-user W --tls-mode verify-full
ws grant mi-bd test,schemas,tables,columns,query          # lectura
ws grant mi-bd change                                     # escrituras que apruebas tú (ws pending / ws approve)
ws grant mi-bd change,auto                                # escrituras automáticas (nunca en producción)
ws grant mi-bd migrate | migrate,migrate-auto             # migraciones (DDL)
```

Trabajo diario:
```
ws claude NOMBRE        # Claude Code dentro, sin diálogos de permisos (la 1.ª vez lo instala desde npm y pide iniciar sesión)
ws check NOMBRE         # identidad, privilegios, ejecutor, GitHub y red, dentro del workspace
ws cp NOMBRE ~/Downloads/x.zip repo     # pasar un archivo al workspace (a /workspace/repo)
ws cp NOMBRE --from repo/informe.md     # traer uno del workspace a la carpeta actual
ws pending | ws approve ID | ws reject ID
ws reconcile [ID]       # operaciones con resultado desconocido: el ejecutor comprueba, tú confirmas
```

Auditar la instalación, diagnosticar por qué el agente no llega a AWS o a una base de datos y cambiar una conexión:
[TROUBLESHOOTING.es.md](TROUBLESHOOTING.es.md) ([English](TROUBLESHOOTING.md)).

## Correo (solo lectura)

El agente lista, busca y lee los mensajes de las carpetas que elijas de un buzón, por IMAP y sin ver su contraseña. No
puede enviar, mover ni borrar; leer no marca los mensajes como leídos, y los adjuntos se listan pero no se descargan.

```yaml
# .claude-ws.yaml → connections
acme-support: {engine: mail, provider: gmail, env: qa, user: support@example.com, folders: [INBOX], agent: read}
```

- **Usa un buzón dedicado, nunca el personal:** quien lee un buzón lee también sus códigos de verificación y los enlaces
  para restablecer contraseñas. Además, cualquiera puede escribirle texto pensado para engañar al agente.
- **Gmail:** activa la verificación en dos pasos y crea una contraseña de aplicación (Cuenta de Google → Seguridad). Las
  carpetas se llaman como las etiquetas; las del sistema, `[Gmail]/…` en el idioma de la cuenta.
- **Zoho:** activa IMAP en la configuración del buzón y, con verificación en dos pasos, crea una contraseña de
  aplicación. El servidor por defecto es `imap.zoho.com`; los planes de pago y otras regiones usan otro: ponlo en `imap:`.
  Aún no se ha probado con un buzón real de Zoho.
- **Otro servidor:** `provider: custom` con `imap: HOST` (TLS, puerto 993 salvo que indiques otro).
- **Microsoft** (Outlook, Microsoft 365) todavía no: no admite contraseñas por IMAP.
- `ws project add` pide la contraseña en el ejecutor y prueba la conexión. Dentro: `secure-exec mail --help`.

## AWS (consultas, escrituras con aprobación y Terraform)

El agente usa AWS sin claves. El ejecutor guarda la clave de un usuario IAM que solo puede asumir roles
(`examples/aws-iam`, que aplica un administrador) y asume el rol de la conexión en cada llamada.

```
# 1. IAM (con TUS credenciales de administrador, nunca desde el agente)
cd examples/aws-iam && tofu init && tofu apply -var 'projects={acme={envs=["qa"], terraform_envs=["qa"]}}' -var state_bucket=acme-tf-state
# 2. el id de la clave (AKIA…) lo pide «ws project add» la primera vez en cada máquina y lo guarda en
#    ~/.config/claude-ws/config (WS_AWS_ACCESS_KEY_ID; nunca en el manifiesto); la clave secreta se teclea en el ejecutor
# 3. en el .claude-ws.yaml del repo:
#    acme-aws-qa: {engine: aws, env: qa, account_id: "123456789012", region: us-east-1,
#                  read_role: arn:aws:iam::123456789012:role/ws-acme-qa-read,
#                  deploy_role: arn:aws:iam::123456789012:role/ws-acme-qa-deploy, terraform: approve, agent: read}
ws project add OWNER/REPO
```

- **Dentro:** `secure-exec aws call --connection acme-aws-qa logs filter-log-events …` para lecturas;
  `secure-exec aws change prepare …` para escrituras de la lista, que se aprueban con `ws approve`;
  `secure-exec aws tf prepare --dir infra --name X` para Terraform.
- **En tu equipo:** `ws tf apply ID` ejecuta el plan en un contenedor desechable con el rol de lectura y te lo muestra.
  Si escribes la frase, aplica ese plan en otro contenedor nuevo con el rol de despliegue. La imagen (`runner`) viene
  con la versión publicada; desde un clon se construye con `ws build runner`.

## Configuración (`ws init`)

| Variable | Qué es | Por omisión |
|---|---|---|
| `WS_NAME` | prefijo de contenedores, volúmenes y redes | `claude-ws` |
| `WS_EXECUTOR` | `container` o `none` (sin ejecutor; el modo `host` se retiró) | `container` |
| `WS_SECEX_SRC` / `WS_SECEX_REF` | solo para `ws build`: clon de secure-executor (ruta o URL) y referencia | — / `HEAD` |
| `WS_SKILLS` | skills de `~/.claude/skills` montadas (solo lectura) | las que tengan `SKILL.md` |
| `WS_GIT_NAME` / `WS_GIT_EMAIL` | autor de los commits dentro | `git config --global` |
| `WS_MEMORY` / `WS_PIDS` | límites del workspace | `8g`, o la mitad de la memoria del equipo si es menos (mínimo `2g`) / `4096` |
| `WS_EXTRA_DOMAINS` | dominios (y subdominios) añadidos a la salida permitida; se gestiona con `ws domain add\|rm` | — |

Tras editarla a mano: `ws recreate` (conserva volúmenes); `ws domain` no lo necesita. Otro entorno: `WS_CONFIG=/ruta/config ws …`.

## Modelo de seguridad

- **El agente** (workspace) no tiene capacidades ni forma de ganarlas, no ve credenciales, configuración
  ni canal de aprobación, y solo puede salir a los dominios permitidos. Sin DNS externo: no hay
  exfiltración por consultas DNS.
- **El ejecutor** guarda las credenciales y aplica la política (lectura acotada, escrituras estructuradas,
  `expected_rows`, producción nunca escribible, auditoría). Su demonio corre sin capacidades.
- **El operador** es la cuenta del dev en el host: administra y aprueba con `ws`. Las credenciales están a
  su alcance (volúmenes de su Podman), nunca al del agente.
- Lo que **no** cubre: un fallo del kernel o de Podman (escape → un uid subordinado sin privilegios);
  los tokens que se meten dentro (sesión de Claude Code, `GH_TOKEN`) quedan al alcance del agente.
- **No ejecute Claude Code en el host** con la misma cuenta: ahí no hay aislamiento.

## Operación

- Dominios: `ws domain add|rm|ls` (los tuyos; recrea solo el proxy, las sesiones abiertas siguen) o
  `images/egress/allowed-domains.txt` (para todos, imagen nueva). Ver [TROUBLESHOOTING.es.md](TROUBLESHOOTING.es.md#5-el-agente-no-llega-a-un-sitio-web).
- Registros: `ws logs executor|egress|PROYECTO`.
- Administración avanzada: `ws ctl …` (secure-executor-ctl sobre la raíz del contenedor) y `ws admin …`.
- Autocompletado (comandos, opciones y nombres de proyecto; desde la 0.4.0-rc12): añade
  `source <(ws completion bash)` a `~/.bashrc`, o `source <(ws completion zsh)` a `~/.zshrc`, después de la línea que
  pone `~/.local/bin` en el `PATH`, y abre otra terminal.
- Actualizar, con una versión publicada: `ws upgrade` (`--check` solo mira si hay una nueva). Descarga el binario
  de la última release (con `gh` si está instalado y con sesión, que también llega a un repo privado; si no, por
  HTTPS), comprueba su SHA-256, se reemplaza (el anterior queda como `ws.previous`), baja las imágenes de esa
  versión y recrea el ejecutor y el proxy. Los workspaces en uso solo se recrean si aceptas, porque se cortan sus
  sesiones de Claude; los parados se eliminan y `ws claude` los crea con la imagen nueva. Configuración, proyectos,
  tokens, conexiones y `/workspace` se conservan. `ws doctor` avisa cuando hay una versión nueva.
  Desde un clon: `git pull`, reinstalar `ws` con `go build`, `ws build all && ws recreate`.

## Desinstalación

Esto borra el `/workspace` de los proyectos y las credenciales guardadas: antes, sube o copia lo que quieras conservar.

```
ws project rm NOMBRE --volumes          # cada proyecto: workspace, agente y volúmenes
podman secret rm <WS_NAME>-NOMBRE-github
ws rm
podman volume rm <WS_NAME>-secex-root <WS_NAME>-secex-state <WS_NAME>-agent-sock <WS_NAME>-secex-bin
podman network rm <WS_NAME>-int <WS_NAME>-ext
podman rmi localhost/<WS_NAME> localhost/<WS_NAME>-executor localhost/<WS_NAME>-egress localhost/<WS_NAME>-runner
podman images --format '{{.Repository}}@{{.Digest}}' | grep '^ghcr.io/pyslim/secure-agent-workspace' | xargs -r podman rmi   # las de ws pull
```
