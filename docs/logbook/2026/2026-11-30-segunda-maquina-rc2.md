# Segunda máquina Linux, UX y herramientas del operador en inglés; 0.4.0-rc2
Date: 2026-11-30 · Branch/PR: ws-ux-segunda-maquina, secexctl-english, release-0.4.0-rc2 / #17, #18, #19 · Status: done

## Context
Instalación de la rc1 en una segunda máquina Linux (otra distribución) con dos proyectos, uno con conexión AWS.
Funcionó, pero salió una lista de 12 problemas de uso.

## Done
- #17 (puntos 2–9): `project add` pide y guarda el id de la clave AWS del ejecutor la primera vez; una conexión
  fallida ya no impide clonar; ejecutor parado → «ws start» en vez del error de Podman; pista para el error de
  netavark «Could not process rule»; 404 de gh con pistas correctas; `ws init` separa máquina y manifiesto y dice
  que la identidad git sale de `git config --global`.
- #18 (punto 1): `secure-executor-ctl`, `secure-exec-admin` y `ws tf apply` en inglés. Frases tecleadas:
  `APPLY …`, `NO-ISOLATION`, `DELETE-SECRETS`, `approve <hash12>`, `reconcile …`, `DESTROY`; `[y/N]` acepta `s`/`sí`.
- #19 + `release-ws.sh 0.4.0-rc2 --push`: prerelease privada `v0.4.0-rc2` publicada.

## Decisions
- La revisión en español era GRAVE para el open source: quien no habla español escribe «y» en `[s/N]` y el cambio
  no se aplica. Se tradujo lo que el operador lee o teclea; los comentarios, `secure-exec` (CLI del agente) e
  `internal/*` quedan para después.
- El id de la clave AWS es de la máquina (config de ws), no del manifiesto del repo.
- `--json` de `connection list` sin cambios: es lo que lee `ws`.

## Pending
- Probar la revisión en inglés y `APPLY …` con un ejecutor real (se hará al instalar la rc2 en una Ubuntu).
- Puntos 10–12: aviso de runc con cómo instalar crun; `ws doctor` detecta contenedores parados, kernel sin
  módulos y DNS de aardvark caído; pista del agente cuando falta un repo.
- `ws recreate` elimina también los workspaces de proyecto abiertos: avisar o pedir confirmación.
