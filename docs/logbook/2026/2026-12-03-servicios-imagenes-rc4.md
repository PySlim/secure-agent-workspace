# Servicios de prueba, imágenes desde el host y rc4
Date: 2026-12-03 · Branch/PR: ws-services / #29, ws-image / #30, release-rc4 / #31 · Status: done

## Context
El workspace no tiene motor de contenedores, a propósito. Un agente pidió Docker para levantar una base de datos de
pruebas; otro, sin minutos de GitHub Actions, quiso construir la imagen y desplegar a mano, o empujaba commits solo
para probar en el CI. Otro no podía usar el contenedor fijo de Playwright con el que se habían grabado sus capturas.

## Done
- #29: `services:` en `.claude-ws.yaml` (imagen, env, command, memory), como los `services:` de un job de CI.
  `ws project plan` muestra `+`/`~`/`-` y `ws project add` pregunta antes de ejecutarlos. Corren en una red interna
  solo del proyecto (`<ws>-<proyecto>_svc`), con nombre como alias; sin capacidades salvo las que necesitan las
  imágenes de bases de datos para cambiar de usuario, sin nuevos privilegios, con límites, sin internet, sin carpetas
  del host ni credenciales. Una etiqueta con el hash de la entrada recrea (vacío) el servicio cuando cambia. Nombres
  cortos de imagen escritos completos (`docker.io/library/…`) para que Podman no pregunte. El workspace recibe
  `WS_SERVICES` y los nombres en `NO_PROXY`. `ws status`, `project stop|rm`, `ws stop|recreate` los cubren.
  `CLAUDE.md`: las pruebas se hacen en el workspace; no usar el CI como sustituto.
- #30: `ws image build|push|ls`. El contexto es `git archive` de un **commit**, ejecutado en el workspace y extraído
  en el host con `os.Root`, límites y sin rutas ni enlaces que salgan. La revisión muestra el commit (y avisa de
  cambios sin confirmar, que no entran), el archivo de build completo y sus imágenes base, con los caracteres de
  control visibles; pregunta `[y/N]`. `ADD` desde URL o git se rechaza. `push` solo publica imágenes de
  `ws image build`, con el login del registro del desarrollador, y devuelve la referencia `@sha256`. Receta
  `examples/playwright-remote/`: el navegador de Playwright como servicio en la imagen oficial.
- Pruebas reales con Podman: servicios alcanzables por nombre y aislados de otros proyectos y de internet; build de
  punta a punta en un contenedor desechable (la prueba encontró un fallo real: el lector de tar paraba en la marca
  final y `git archive` fallaba al escribir el relleno); capturas idénticas contra el navegador remoto y 1.129 píxeles
  distintos con el Chromium del workspace.
- #31 y release: prerelease privada `v0.4.0-rc4`; las dos máquinas actualizadas con `ws upgrade` (en la segunda,
  tras renovar el login de ghcr.io, con `--apply`).

## Decisions
- Descartado dar un motor de contenedores al agente: el socket de Podman del host es salir al host, y Podman anidado
  exige relajar el confinamiento. Lo que las pruebas suelen pedir a Docker se cubre con servicios declarados.
- Las imágenes se construyen desde un commit, no desde la carpeta de trabajo: lo construido es lo revisable.
- Los `RUN` de un build tienen internet sin la lista del proxy: un build sin root no puede usar una red con nombre
  (`cannot use networks as rootless`). Comprobado que no llegan a los servicios del propio host; `--offline` existe.
  El `root` de los `RUN` es un subuid.
- El push usa el login del desarrollador en el host, no credenciales del ejecutor (habría hecho falta una operación
  nueva); el agente no las ve en ningún caso.
- Los roles IAM que pida un despliegue los crea el usuario con sus credenciales (los roles del agente niegan
  `iam:*`); el agente los entrega como Terraform. Delegarlo con un *permissions boundary* queda como idea si se repite.

## Pending
- Aplicar la receta de Playwright en el proyecto que la necesitaba.
- `push` real a un registro y la revisión `[y/N]` en una terminal: sin probar.
