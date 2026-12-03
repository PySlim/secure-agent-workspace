# Logbook

Bitácora del proyecto: decisiones y su porqué, en entradas cortas. Se lee este índice al empezar y solo las entradas
que hagan falta (ver la skill `logbook`). Sin secretos, cuentas, hosts ni nombres de proyectos o personas.

## Current state
- **En main:** `ws` es un binario Go autónomo (M3) con imágenes en ghcr.io fijadas por digest; ejecutor en
  contenedor; un workspace aislado por proyecto con manifiesto por repo (`.claude-ws.yaml`). Conexiones
  PostgreSQL/Oracle y AWS (lecturas, escrituras, Terraform con `ws tf apply`). Chromium sin pantalla en el workspace.
  Servicios de prueba por proyecto (`services:`), imágenes construidas en el host desde un commit (`ws image`),
  dominios de salida (`ws domain`) y actualización en sitio (`ws upgrade`).
- **Publicado:** prerelease privada `v0.4.0-rc4` (2026-12-03), instalada en las dos máquinas Linux con `ws upgrade`.
- **Documentación:** guía de auditoría y resolución de problemas en `workspace/TROUBLESHOOTING.md` (+ `.es.md`, PR #21).
- **Publicación open source:** técnicamente lista (#24): `install/make-dist-repo.sh` genera el repo público de un
  commit y pasa `tools/secret-scan.sh`. Faltan decisiones del usuario: nombre del repo público (el de desarrollo nunca
  se hace público), paquetes de ghcr públicos y si se anuncia como «probado solo en Linux».
- **Siguiente:** aplicar la receta de Playwright (`examples/playwright-remote/`) en el proyecto que la necesitaba;
  probar la rc4 en una Ubuntu nueva, con la revisión del ejecutor en inglés (`APPLY …`).
- **Pendiente:**
  - 2.ª tanda de UX: crun, `ws doctor` (contenedores parados, kernel sin módulos, DNS de aardvark), pista del agente.
  - Antes del open source: Windows y macOS reales (`install.ps1` incluido); traducir `secure-exec`, `internal/*` y
    comentarios.
  - Ambientes paso 2 (workspace por proyecto y ambiente) sin empezar.
  - CI de GitHub sin arrancar por la facturación de la cuenta: se fusiona con comprobaciones locales.
  - Imágenes de ghcr.io privadas: cada máquina necesita `podman login ghcr.io` y caduca.
  - Idea: delegar roles IAM a `ws tf apply` con un *permissions boundary*, solo si se repite.
- **Riesgos conocidos:** el límite real en AWS son las políticas IAM (y el perfil de instancia con `ssm send-command`);
  el contenedor de Terraform y los `RUN` de `ws image build` ejecutan código del agente con salida general a internet; `ws recreate` tumba los
  workspaces de proyecto abiertos.

## Entries
- 2026-12-03 · [Servicios de prueba, imágenes desde el host y rc4](2026/2026-12-03-servicios-imagenes-rc4.md) — services:, ws image, receta Playwright, PR #29–#31 · ws, release
- 2026-12-02 · [Dominios de salida, ws upgrade y rc3](2026/2026-12-02-dominios-upgrade-rc3.md) — ws domain, ws upgrade, PR #26–#28 · ws, release
- 2026-12-01 · [ws cp y preparación para publicar](2026/2026-12-01-ws-cp-y-publicacion.md) — pasar archivos al workspace, generador del repo público, PR #23 y #24 · ws, opensource
- 2026-12-01 · [Guía de resolución de problemas](2026/2026-12-01-guia-troubleshooting.md) — auditoría, diagnóstico AWS, cambiar conexiones, PR #21 · docs, aws
- 2026-11-30 · [Segunda máquina, operador en inglés y rc2](2026/2026-11-30-segunda-maquina-rc2.md) — UX #17, inglés #18, release rc2 · ws, release
- 2026-11-29 · [Primera release 0.4.0-rc1](2026/2026-11-29-release-rc1.md) — token en Windows, README, ensayo privado, PR #16 · release
- 2026-11-29 · [Chromium en el workspace](2026/2026-11-29-chromium-workspace.md) — navegador sin pantalla, Actions read, PR #15 · workspace
- 2026-11-29 · [M3: ws autónomo](2026/2026-11-29-m3-ws-autonomo.md) — ws en Go, doctor, ghcr por digest, instaladores, PR #13 · m3
- 2026-11-29 · [Salida de escrituras AWS](2026/2026-11-29-aws-salida-escrituras.md) — devuelta al agente sin secretos, PR #14 · aws
- 2026-11-28 · [Segundo proyecto](2026/2026-11-28-ux-segundo-proyecto.md) — manifest init, ayuda única, volúmenes, PR #11 y #12 · ws
- 2026-11-28 · [AWS: escrituras amplias](2026/2026-11-28-aws-escrituras-amplias.md) — allowed_writes "*" fuera de prod, PR #9 y #10 · aws
- 2026-11-28 · [AWS: conexiones, Terraform y prueba real](2026/2026-11-28-m5-aws.md) — M5 niveles 1 y 2, PR #7 · aws, terraform
- 2026-11-27 · [Skills incluidas en la imagen](2026/2026-11-27-skills-en-imagen.md) — db y logbook en /etc/claude-code, PR #6 · skills
- 2026-11-26 · [Ajustes de uso diario](2026/2026-11-26-ajustes-uso-diario.md) — project stop, migraciones, purga de imágenes, PR #5 · ws, postgres
- 2026-11-26 · [Proyectos y token por proyecto](2026/2026-11-26-m2-proyectos.md) — un workspace y una identidad por proyecto, PR #3 y #4 · m2
- 2026-11-25 · [Mensajes del modo contenedor](2026/2026-11-25-fase3-modo-contenedor.md) — pistas y contexto container, PR #2 · fase3
- 2026-11-25 · [Conexiones por manifiesto](2026/2026-11-25-m1-conexiones.md) — monorepo, ws en Go, .claude-ws.yaml, PR #1 · m1
