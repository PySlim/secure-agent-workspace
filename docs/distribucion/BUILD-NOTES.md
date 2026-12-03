# Notas de construcción: ejecutables instalados vs. distribución 0.3.0-rc3

Dos construcciones DISTINTAS; **no se afirma equivalencia binaria entre ellas**.

| | Ejecutables ya instalados en el host de desarrollo | Distribución 0.3.0-rc3 (`install/dist.sh`) |
|---|---|---|
| Banderas | `-mod=vendor -trimpath -buildvcs=false -ldflags "-s -w -X main.version=0.3.0-rc2 -X main.toolVersion=0.3.0-rc2"`; el administrador con `…=0.3.0-rc2-adm006` | las mismas, con `-X main.version=0.3.0-rc3 -X main.toolVersion=0.3.0-rc3` para los cuatro |
| Go | go1.27.4 | go1.27.4 |
| Cadena de versión | 0.3.0-rc2 / 0.3.0-rc2-adm006 | 0.3.0-rc3 |
| SHA-256 | daemon `e8e8baec…39dcb`, secure-exec `bbf65989…59`, admin `1d04b655…ca`, ctl `3d5d138f…f5` | ver `MANIFEST.txt` del paquete y `REFERENCE.txt` |

Qué se comprobó y qué no:
- Comprobado: los cuatro ejecutables instalados se reconstruyen bit a bit desde el commit `8d2659a` **con las banderas originales** (cadena de versión rc2). Eso demuestra procedencia de lo instalado.
- Los de rc3 llevan otra cadena de versión incrustada; sus hashes son otros. No se afirma que sean "los mismos binarios que RC2".
- Los cuatro ejecutables de rc3 salen de UN mismo commit fuente (el del `MANIFEST.txt`), en una única ejecución de `dist.sh`.
- El daemon y `secure-exec-admin` no informan versión: se identifican por su SHA-256.
