Plantillas de configuración — SIN secretos
==========================================
connection-proposal.lab-pg.example.json
    Propuesta de conexión de EJEMPLO (PostgreSQL desechable de laboratorio en 127.0.0.1; usuarios genéricos lab_reader / lab_writer).
    Fue generada por `secure-executor-ctl connection propose` y NO contiene contraseñas. No se instala ni se aplica sola:
    para una conexión real genere la suya (`connection propose --alias … --out …`), revísela y aplíquela como root con
    `connection apply --proposal …` (las contraseñas se piden sin eco en la terminal, nunca en archivos del paquete).

No hay plantillas de accounts.json, policy.json ni connections.json a propósito: los crea el administrador
(`install`, `account add`, `connection apply`, `change apply`) y se validan al escribirse. Una configuración
"de ejemplo" con valores ficticios podría parecer funcional; este paquete no inventa ninguna.
