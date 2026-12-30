# ws: auditoría y resolución de problemas

[English version](TROUBLESHOOTING.md)

Cómo comprobar que una instalación de `ws` y los workspaces de sus proyectos están bien configurados, cómo averiguar por
qué el agente no llega a AWS (o a una base de datos) y cómo cambiar una conexión más adelante. Nada de esto cambia nada
salvo donde se indica.

En los ejemplos, `PROYECTO` es el nombre de un proyecto (`ws status` los lista), `ALIAS` el alias de una conexión y
`claude-ws` el `WS_NAME` por omisión; usa los tuyos.

## 1. Auditoría en tres comandos

Ejecútalos en el host, en este orden. El primer fallo que encuentres es el que hay que arreglar.

### `ws doctor`: la máquina

Comprueba Podman y su versión, el modo sin root, subuid/subgid, cgroups v2, el runtime OCI (el probado es crun; runc da
un aviso), el disco libre, la arquitectura, las herramientas que necesita `ws` y tu configuración de `ws`. Cada aviso o
fallo trae su arreglo.

### `ws status`: qué está en marcha y qué puede hacer el agente

```
CONTAINER  NAME               STATE
executor   claude-ws-executor running
egress     claude-ws-egress   running

PROJECT  AGENT   WORKSPACE          STATE    SERVICES
acme     ...     claude-ws-acme     running  db (running)

connections:
  ALIAS        PROJECT/ENV  ENGINE  ENABLED  AGENTS (profile)  MATERIAL
  acme-aws-qa  acme/qa      aws     yes      ...=read          ok
pending approvals: none
GitHub token (acme): own; expires on ...
```

Qué mirar:

- `executor` y `egress` deben estar en `running`; el workspace de un proyecto está en marcha mientras lo usas
  (`ws claude PROYECTO`).
- Aparecen todas las conexiones que necesita el proyecto, con `ENABLED yes`.
- `AGENTS (profile)` muestra la identidad del agente con `read`, `write` o `write-auto` (más `+terraform` / `+migrate`
  si se concedieron). `(none)` significa que el agente no puede usar esa conexión.
- `MATERIAL` debe ser `ok`. `PROBLEM: …` significa que al ejecutor le falta algo para esa conexión (normalmente su
  secreto).
- La línea del token de GitHub avisa 14 días antes de que caduque y dice si GitHub lo rechaza.

Si un proyecto **no tiene ninguna conexión**, su manifiesto nunca se aplicó: ver la [sección 3](#3-el-agente-no-llega-a-aws).

### `ws check PROYECTO`: el aislamiento visto desde dentro

Se ejecuta dentro del workspace del proyecto (arráncalo antes con `ws claude PROYECTO` o `ws shell PROYECTO`). Resultado
esperado:

| Sección | Resultado correcto |
|---|---|
| identity | el uid propio del proyecto (1001, 1002…), nunca root |
| privileges | `CapEff: 0000000000000000` y `NoNewPrivs: 1` |
| executor | las conexiones de base de datos que puede usar el agente (las de AWS se listan con `secure-exec aws connections list`) |
| github | `token of <tu usuario de GitHub>` |
| allowed by the proxy (api.anthropic.com) | un código HTTP; un 4xx vale, significa que la petición llegó |
| refused by the proxy (example.com) | `blocked (correct)` |
| direct exit without the proxy | `no route (correct)` |
| external DNS (example.com) | `does not resolve (correct)` |

**Un `REACHABLE!` en cualquier sitio significa que el aislamiento está roto**: para el workspace
(`ws project stop PROYECTO`) y repórtalo.

## 2. Opcional: inspeccionar el workspace desde el host

`ws check` mira desde dentro; esto mira cómo se creó el contenedor:

```sh
podman inspect claude-ws-PROYECTO --format \
  'ro={{.HostConfig.ReadonlyRootfs}} caps={{.EffectiveCaps}} secopt={{.HostConfig.SecurityOpt}} nets={{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
podman inspect claude-ws-PROYECTO --format \
  '{{range .Mounts}}{{.Name}}{{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
```

Lo esperado:

- `ro=true`, ninguna capacidad efectiva, `no-new-privileges` en `secopt` y solo la red interna (`claude-ws-int`).
- Montajes: los volúmenes de home y de trabajo del proyecto (lectura y escritura), el socket del ejecutor y `secex-bin`
  (solo lectura) y las skills de `WS_SKILLS` (solo lectura). Nunca tu home del host, `~/.aws`, `~/.ssh` ni un socket de
  Podman o Docker.

Por el volumen de trabajo, `/workspace/...` no existe en tu máquina: vive en el almacenamiento de Podman. Para pasarle
un archivo al agente (por ejemplo, un artefacto de CI que no puede descargar) o traer uno que escribió, usa `ws cp`, no
la carpeta del volumen en disco (Podman sin root remapea los uid y lo que escribas ahí directamente queda con otro dueño):

```sh
ws cp PROYECTO ~/Downloads/screenshots.zip REPO    # a /workspace/REPO, del agente
ws cp PROYECTO --from REPO/informe.md              # a la carpeta actual; nunca sobrescribe
```

## 3. El agente no llega a AWS

La cadena es:

```
agente → secure-exec → ejecutor → conexión AWS (existe, activa, concedida) → clave IAM → assume role → cuenta
```

### Paso 1: `ws status`

Busca la conexión AWS del proyecto (`ENGINE aws`):

| Lo que ves | Qué falta | Arreglo |
|---|---|---|
| El proyecto no tiene conexión AWS | La conexión del manifiesto nunca se aplicó | `ws project plan OWNER/REPO` (o `--file .claude-ws.yaml` desde un clon): debería listarla como nueva. Luego `ws project add` con los mismos argumentos. Si el plan no la muestra, añádela a `.claude-ws.yaml` (ver la [sección AWS del README](README.md) y [examples/claude-ws.example.yaml](../examples/claude-ws.example.yaml)) |
| `ENABLED no` | Se desactivó, a menudo sola porque su prueba falló al darla de alta | Arregla la causa (paso 2) y luego `ws conn enable ALIAS` |
| `AGENTS (none)`, o el agente no tiene perfil AWS | No se le concedió `call` al agente | Pon `agent: read` (o más) en el manifiesto y vuelve a ejecutar `ws project add`, o a mano: `ws grant PROYECTO ALIAS call` |
| `MATERIAL PROBLEM: …` | Al ejecutor le falta el secreto de la conexión | `ws conn rm ALIAS`, luego `ws project add` otra vez, y teclea la clave secreta cuando la pida |

### Paso 2: probar desde dentro del workspace

```sh
ws shell PROYECTO
secure-exec aws connections list
secure-exec aws call --connection ALIAS sts get-caller-identity
```

Si responde un JSON con `"Account"`, AWS funciona. Si no, el código de error indica el eslabón roto:

| Código | Significado | Arreglo (en el host) |
|---|---|---|
| el alias no aparece en la lista, o `not_authorized` | La conexión no existe, está desactivada o no está concedida a este agente (indistinguibles a propósito) | Paso 1 |
| `credential_unavailable` | El ejecutor no tiene la clave secreta de la conexión | `ws conn rm ALIAS` y luego `ws project add` otra vez |
| `assume_role_failed` | El usuario IAM del ejecutor no pudo asumir el rol de la conexión. El mensaje trae el motivo de AWS: clave de acceso errónea o desactivada, ARN del rol equivocado o un rol cuya política de confianza no permite a ese usuario | Revisa la clave en IAM y el rol (`examples/aws-iam`); luego `ws conn rm ALIAS` y `ws project add` otra vez |
| `aws_unavailable` | El ejecutor no pudo ejecutar la AWS CLI | `ws logs executor`; `ws restart`. Tras cambiar de red (wifi) el DNS de Podman puede caerse: `ws stop`, `ws start` y reiniciar el equipo si persiste |
| `aws_timeout` | La llamada tardó más de lo que permite la conexión (30 s por omisión, 60 s como máximo) | Acota una lectura (`--max-items`, filtros, ventanas de tiempo). Una escritura que agotó el tiempo queda **indeterminada**: compruébala en CloudTrail (sesión `secex-<id de operación>`) antes de conciliarla |
| `aws_operation_forbidden` | Por diseño: la operación devuelve secretos, o es una escritura fuera de la lista de la conexión | Nada que arreglar; las escrituras van por `secure-exec aws change prepare` |

Cuando `ws project add` da de alta una conexión AWS ejecuta esta misma prueba `sts get-caller-identity`: `✓ ALIAS`
significa que funciona; `✗ ALIAS: test failed` vuelve a desactivar la conexión e imprime el motivo.

### Paso 3: AWS funciona, pero Claude dice que no puede conectarse

En el workspace **no hay una CLI `aws` configurada, a propósito**: el agente debe usar `secure-exec aws …`, como
explica la skill `aws` incluida en la imagen. Si Claude intentó usar `aws` directamente, pídeselo explícitamente:
*«usa la skill aws: `secure-exec aws connections list`»*.

Si no conoce la skill, el workspace usa una imagen anterior a ella: actualiza las imágenes (`ws pull` con una release,
`ws build workspace` desde un clon) y `ws recreate`. **`ws recreate` también elimina los workspaces de proyecto en
marcha** (sus volúmenes se conservan): cierra antes tus sesiones de Claude.

## 4. Cambiar una conexión más adelante

El manifiesto (`.claude-ws.yaml`) del repositorio es la fuente de verdad: cámbialo por pull request y luego aplícalo.
Ejecuta siempre antes `ws project plan` para ver qué va a pasar.

### Solo cambian los permisos del agente

Por ejemplo `agent: read` → `agent: write`, o añadir `terraform: approve`. El plan lo muestra como cambio de permisos y
`ws project add` lo aplica tras la revisión de siempre. No vuelve a pedir el secreto.

### Cambia el destino (otra cuenta AWS, región o rol)

`ws` nunca redirige por sí solo una conexión existente. El plan avisa:

```
! ALIAS   differs from the executor: …
          not changed automatically; to replace it: ws conn rm ALIAS, then run this again
```

Pasos:

1. **Primero en AWS:** la cuenta nueva necesita sus roles (`read_role`, y `write_role` / `deploy_role` si los usas), con
   una política de confianza que permita asumirlos a tu usuario IAM del ejecutor (`examples/aws-iam`). Si no, la prueba
   falla con `assume_role_failed`.
2. En `.claude-ws.yaml`, cambia `account_id`, los ARN de los roles (deben ser de esa misma cuenta, o el manifiesto no
   valida) y `region` si hace falta.
3. `ws project plan …`: deberías ver el conflicto de arriba.
4. `ws conn rm ALIAS` (se confirma en el ejecutor).
5. `ws project add …`: vuelve a dar de alta la conexión, pide la clave secreta y la prueba.

El usuario IAM del ejecutor no cambia: a otras cuentas se llega mediante roles. Solo se vuelve a teclear la clave
secreta.

### Mejor un alias nuevo si necesitas las dos cuentas

Si la cuenta nueva es otro entorno (QA y producción, por ejemplo), añade una segunda conexión con su propio alias
(`acme-aws-prod`) en lugar de reemplazar la primera. No hay conflicto: `ws project add` solo añade la nueva. Las
conexiones de producción nunca permiten escrituras ni Terraform.

## 5. El agente no llega a un sitio web

Los workspaces solo salen a internet por el proxy de salida, que permite una lista de dominios (cada uno con sus
subdominios). Un dominio fuera de ella falla con un 403 del proxy (`curl: (7) CONNECT tunnel failed, response 403`,
o una descarga que «no puede conectar»). `ws logs egress` muestra cada petición rechazada.

```
ws domain ls                         # lista base (para todos), la tuya y los que piden tus proyectos
ws domain add dl.google.com gradle.org
ws domain rm gradle.org
```

`ws domain add|rm` guarda el cambio en tu configuración de ws (`WS_EXTRA_DOMAINS`) y recrea **solo el proxy de
salida**: los workspaces abiertos y las sesiones de Claude siguen en marcha (una descarga en curso en ese momento
puede fallar; repítela). Da solo el nombre del dominio: `api.ejemplo.com`, no `https://api.ejemplo.com/v1`. El agente
no puede hacerlo por sí mismo: se hace en el host.

Los dominios que declara el manifiesto de un proyecto (`allowed_domains`) los ofrece `ws project add` (`[Y/n]`);
`ws domain ls` muestra los que aún faltan. Un dominio que necesitan todos va en `images/egress/allowed-domains.txt`
(una imagen de egress nueva).

### El proxy de salida no se mantiene en marcha

`ws start` falla con `the egress proxy stopped` y muestra las últimas líneas de su registro (hasta la 0.4.0-rc10 decía
que todo estaba en marcha, y los clones fallaban con `Could not resolve proxy: claude-ws-egress`). `ws status` muestra
`egress … exited`.

Si el registro dice `Could not open config file "/run/egress/tinyproxy.conf"`, el host tiene un perfil de AppArmor para
tinyproxy (`/etc/apparmor.d/tinyproxy`; no hace falta que tinyproxy esté instalado), que también se aplica dentro del
contenedor. `ws doctor` avisa de ello. Las imágenes de egress posteriores a la 0.4.0-rc10 ejecutan el proxy desde otra
ruta, a la que el perfil no se aplica: actualiza con `ws upgrade`. Para seguir con una imagen anterior, desactiva el
perfil, salvo que el host use su propio tinyproxy:

```
sudo mkdir -p /etc/apparmor.d/disable
sudo ln -s /etc/apparmor.d/tinyproxy /etc/apparmor.d/disable/
sudo apparmor_parser -R /etc/apparmor.d/tinyproxy
ws start
ws status      # egress: running
```

Para deshacerlo después de actualizar:

```
sudo rm /etc/apparmor.d/disable/tinyproxy
sudo apparmor_parser -r /etc/apparmor.d/tinyproxy
```

## 6. El agente pide Docker, o un servicio no arranca

En el workspace no hay motor de contenedores, a propósito: Docker o Podman ahí serían una salida hacia el host. Lo
que las pruebas suelen pedirle a Docker (una base de datos, una caché, una cola, un servidor simulado) va en
`services:` del manifiesto y corre junto al workspace; el agente llega por el nombre (`db:5432`) y
`$WS_SERVICES` le dice cuáles hay. Las imágenes tampoco se construyen en el workspace: el agente confirma el
`Containerfile` y te pide `ws image build PROYECTO CARPETA` (antes revisas el archivo de build) y
`ws image push IMAGEN DESTINO` (con tu login del registro). Tiene indicado no usar GitHub Actions como sustituto
para probar.

```
ws project plan --file .claude-ws.yaml   # muestra + nuevos, ~ cambiados (se recrean vacíos) y - quitados
ws project add --file .claude-ws.yaml    # pregunta antes de ejecutarlos; recrea el workspace si cambian los nombres
ws status                                # columna SERVICES: nombre (estado)
podman logs claude-ws-PROYECTO_db        # por qué se paró un servicio (env incorrecto, sin memoria, …)
```

Un servicio que no arranca se avisa y no impide el workspace. Causas habituales: una variable que la imagen exige
(`POSTGRES_PASSWORD` en `postgres`), poca `memory:` (1g por omisión) o una imagen que el host no puede descargar (un
registro privado necesita `podman login` en el host). Las imágenes de los servicios las descarga el host, no el
proxy de salida, y los servicios no tienen internet.

### `ws image build` / `ws image push`

- *no Containerfile or Dockerfile at the root of that commit*: usa `--file RUTA`, o el agente no lo ha confirmado
  (solo se construyen commits; `--ref` elige otro).
- *ADD from a URL or git repository is not allowed*: el builder lo descargaría desde tu máquina, fuera de la red del
  build. Cámbialo por `RUN curl …` / `RUN git clone …`, o `COPY` de un archivo confirmado.
- Un `RUN` no puede descargar: los builds tienen internet, no la lista del proxy; revisa la URL o el proxy que exija
  tu red. `--offline` quita la red a propósito.
- *the registry refused the push*: inicia sesión en el host con tus credenciales (el error trae el comando para ECR
  y ghcr.io) y reintenta. El agente nunca recibe esas credenciales.

## 7. Una operación tiene un resultado desconocido (`indeterminate`)

Una escritura puede terminar sin que el ejecutor sepa si se aplicó: una conexión a la base de datos que se corta
justo tras enviar el `COMMIT`, o una llamada a AWS que agota el tiempo (`aws_timeout`). La operación queda entonces
**indeterminada**: el agente no puede reintentarla ni preparar otra igual, y te dice qué comando ejecutar. `ws status`
y `ws pending` también la muestran.

```
ws reconcile             # lista las operaciones con resultado desconocido
ws reconcile 9676e9ac    # basta con sus 8 primeros caracteres
```

`ws reconcile ID` muestra qué era la operación y pide al ejecutor que compruebe qué pasó, sin cambiar nada: en la
**base de datos** (PostgreSQL) o en **CloudTrail** para AWS, donde cada operación tiene su propia sesión de rol
(`secex-<id de operación>`) y la consulta usa el rol de lectura de la conexión. Si la comprobación es concluyente, la
confirmas con `y`. CloudTrail puede tardar hasta 15 minutos en mostrar una llamada: justo después de la operación,
la comprobación te dice cuándo volver a intentarlo.

Si el ejecutor no puede resolverlo (sin permiso para leer CloudTrail, un apply de Terraform, una conexión que ya no
existe), te explica cómo comprobarlo tú, te pregunta qué encontraste y una nota de una línea, y lo declaras bajo tu
responsabilidad tecleando `reconcile <id> applied|not_applied`. En ambos casos el resultado queda en la auditoría.
Después avisa al agente: si no se aplicó, puede preparar la operación de nuevo (una nueva, que se aprueba otra vez).
