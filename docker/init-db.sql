-- Initialize PostgreSQL 16 extensions and least-privilege dual roles for Corvus.
-- corvus_migrator: owns schema, runs Alembic migrations, YAML seeding, and audit pruning (BYPASSRLS).
-- corvus_app: runtime web/API role with NOBYPASSRLS — strictly enforced by PostgreSQL RLS.

CREATE EXTENSION IF NOT EXISTS ltree;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
        CREATE ROLE corvus_migrator LOGIN PASSWORD 'corvus_migrator_dev' BYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
        CREATE ROLE corvus_app LOGIN PASSWORD 'corvus_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END $$;

GRANT ALL PRIVILEGES ON DATABASE corvus TO corvus_migrator;
GRANT ALL PRIVILEGES ON SCHEMA public TO corvus_migrator;
GRANT CONNECT ON DATABASE corvus TO corvus_app;
GRANT USAGE ON SCHEMA public TO corvus_app;
