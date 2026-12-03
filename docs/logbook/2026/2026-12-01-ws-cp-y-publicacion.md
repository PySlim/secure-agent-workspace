# ws cp y preparación para publicar
Date: 2026-12-01 · Branch/PR: ws-cp / #23, prep-publication / #24 · Status: done

## Context
El agente de un proyecto no pudo descargar un artefacto de GitHub Actions (el proxy bloquea el almacenamiento de
artefactos) y pidió al usuario copiarlo a `/workspace/<repo>/` «en el host». Esa ruta no existe en el host:
`/workspace` es un volumen de Podman. No había forma de `ws` de pasar archivos; solo `podman cp` con el nombre
interno del contenedor. Después, el usuario preguntó si el repo estaba listo para liberarlo como open source (sin
contar las pruebas en Windows y macOS).

## Done
- #23: `ws cp [PROYECTO] RUTA_HOST [RUTA_WS]` y `ws cp [PROYECTO] --from RUTA_WS [DIR_HOST]` (`podman cp` por
  debajo). Rutas del workspace solo bajo `/workspace`; la copia queda del uid del agente; hacia el host nunca
  sobrescribe. El `CLAUDE.md` del agente explica que `/workspace` no es una carpeta del host y que pida `ws cp`.
  README, TROUBLESHOOTING y CHANGELOG (Unreleased). Probado contra un workspace real. `ws` reinstalado aquí, imagen
  del workspace reconstruida y el workspace del proyecto recreado.
- Auditoría de publicación: el historial tiene el correo de trabajo del autor en 64 de 90 commits y nombres reales
  en commits antiguos; `install/make-dist-repo.sh` estaba roto (esperaba la carpeta `oss/` de una estructura vieja);
  `tools/secret-scan.sh` daba 49 hallazgos (claves falsas de tests sin permitir); quedaban 4 nombres reales.
- #24: generador reescrito (lista blanca de rutas de la raíz, patrones privados del mantenedor en
  `~/.config/secure-executor/private-patterns` —fuera del repo—, secret-scan sobre el repo generado, determinista);
  claves falsas permitidas en el escáner con su motivo; nombres reales quitados; README en rc2; paso 0b en
  `docs/opensource/GITHUB-PUBLICATION.md`. Comprobado: repo de un commit, autor neutro, 768 archivos,
  `SECRET_SCAN_OK`, `go vet` y `go test` verdes dentro, mismo hash en dos ejecuciones.

## Decisions
- Pasar archivos con un comando del operador (`ws cp`), no montando una carpeta del host en el workspace: no abre una
  vía de escritura del agente hacia el home del usuario. El bloqueo de los artefactos en el proxy se mantiene.
- Mover `ws` a otra máquina: reinstalar (`ws init` + `ws project add` por proyecto) en vez de copiar volúmenes; los
  secretos no salen del ejecutor. Idea no hecha: `ws project export` sin secretos.
- El repo de desarrollo nunca se hace público (historial con datos personales). Lo público es el repo de un commit
  que genera `make-dist-repo.sh`. La lista de nombres privados no va en el repo: listarla la publicaría.

## Pending
- Decisiones del usuario para liberar: nombre del repo público (el actual es el de desarrollo), paquetes de ghcr
  públicos, anunciarlo como «probado solo en Linux» o esperar a Windows/macOS.
- `ws cp` y la guía siguen en Unreleased: entrarán en la rc3.
