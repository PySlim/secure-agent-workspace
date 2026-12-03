-- Roles de MÍNIMO PRIVILEGIO para Secure Executor v0.3.0 en PostgreSQL (ejemplo; ajuste nombres y objetos). Ejecutar como administrador de la base.
-- Principios: dos roles técnicos DISTINTOS (el catálogo lo exige); sin SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS; sin propiedad de objetos;
-- el rol de lectura jamás recibe escritura; el de escritura solo toca las tablas listadas. Secure Executor rechaza roles con privilegios de escritura en la lectura.
CREATE ROLE secex_ro     LOGIN PASSWORD 'CAMBIAR' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 10;
CREATE ROLE secex_writer LOGIN PASSWORD 'CAMBIAR' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
REVOKE ALL ON DATABASE appdb FROM PUBLIC;
GRANT CONNECT ON DATABASE appdb TO secex_ro, secex_writer;
GRANT USAGE ON SCHEMA public TO secex_ro, secex_writer;
-- lectura: solo lo que el agente debe poder consultar (nunca esquemas con secretos)
GRANT SELECT ON public.clientes, public.pedidos TO secex_ro;
-- escritura: solo tablas con clave primaria que el agente pueda cambiar; SELECT incluido porque UPDATE/DELETE con WHERE lo necesitan
GRANT SELECT, INSERT, UPDATE, DELETE ON public.w_items TO secex_writer;
-- tiempos defensivos a nivel de rol (Secure Executor impone además los suyos y topes duros por conexión)
ALTER ROLE secex_ro     SET statement_timeout = '10s';
ALTER ROLE secex_writer SET statement_timeout = '10s';
ALTER ROLE secex_writer SET lock_timeout = '2s';
-- TLS: el servidor debe presentar un certificado cuyo SAN coincida con el «host» del catálogo, firmado por la CA que se entrega con --ca-file.
-- Revise triggers, reglas, funciones SECURITY DEFINER y vistas de las tablas concedidas: sus efectos fuera de la tabla no los deshace un ROLLBACK.
