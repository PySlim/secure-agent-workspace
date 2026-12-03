# Mensajes del modo contenedor
Date: 2026-11-25 · Branch/PR: fase3-mensajes / #2 · Status: done

## Context
Con el ejecutor en contenedor, las pistas seguían hablando de `sudo`, `systemctl` y de una cuenta Brevo obligatoria.

## Done
- `secure-exec.conf` junto a la CLI (`admin_command`), para que las pistas de aprobación digan el comando real.
- `secexctl --context container`: el origen es «podman exec» y la pista de reinicio usa `ws`.
- El catálogo de cuentas puede estar vacío (`"accounts": []`). Migración de la cuenta de relleno en el entrypoint.
- La pista del 403 en bases de datos remite a `db connections list`.

## Decisions
- La conciliación y la aprobación siguen siendo del operador: solo cambian los mensajes, no el modelo.

## Pending
- none
