# Rollback y desinstalación

- **Listar respaldos:** `./install.sh --rollback --list` (o `secure-executor-ctl rollback --list`). Cada `install`/`upgrade`/cambio administrativo crea un respaldo en `/var/backups/secure-executor` (root, `0700`).
- **Restaurar:** `./install.sh --rollback [--backup ID]`. El rollback valida compatibilidad (marcador de política, `operations-db/`) y ejecuta `check-config` antes de arrancar; si el destino fuera v0.1 exige revocar el acceso del agente.
- **Desinstalar:** `secure-executor-ctl uninstall`: retira binarios y unidades; conserva credenciales, estado, respaldos, identidades y la propia herramienta.
- **Purgar secretos (irreversible):** `secure-executor-ctl uninstall --purge-secrets --confirm-purge DELETE-SECRETS`.
- Las identidades `brevo-svc` y `claude-worker` no se eliminan automáticamente; si ya no las necesita, retírelas usted con `userdel`/`groupdel` tras revisar qué archivos poseen.
