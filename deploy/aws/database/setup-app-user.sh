#!/usr/bin/env bash
# Creates (or updates) the limited database user the app signs in as. Runs on the EC2 instance,
# because RDS is only reachable from there. Safe to run any number of times.
#
# risk_app owns the app's tables, so the app can create new ones. It can't create databases or users,
# and it isn't an RDS administrator. The master user ("risk") is only used by the deploy scripts.
set -euo pipefail

PREFIX="${PARAM_PREFIX:-/risk-runner}"
CA="${RDS_CA_FILE:-$(cd "$(dirname "$0")" && pwd)/rds-ca.pem}"
PG_IMAGE="${PG_IMAGE:-postgres:17}"
param() { aws ssm get-parameter --with-decryption --name "$PREFIX/$1" --query Parameter.Value --output text; }

MASTER_URL="${RDS_MASTER_URL:-$(param RDS_MASTER_URL)}"
APP_PASSWORD="${RDS_APP_PASSWORD:-$(param RDS_APP_PASSWORD)}"
[[ "$APP_PASSWORD" =~ ^[0-9a-fA-F]{32,}$ ]] || { echo "RDS_APP_PASSWORD must be at least 32 hex characters" >&2; exit 1; }

# The URL goes in through the environment and the SQL through stdin, so no password is in a process list.
export MASTER_URL
run_psql() {
  if [ -n "${PSQL:-}" ]; then "$PSQL" "$MASTER_URL" -v ON_ERROR_STOP=1 -q; else
    docker run --rm -i --network host -e MASTER_URL -v "$CA:/rds-ca.pem:ro" "$PG_IMAGE" \
      sh -c 'psql "$MASTER_URL&sslrootcert=/rds-ca.pem" -v ON_ERROR_STOP=1 -q'
  fi
}

run_psql <<SQL
BEGIN;
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'risk_app') THEN CREATE ROLE risk_app; END IF;
END \$\$;
ALTER ROLE risk_app LOGIN NOCREATEDB NOCREATEROLE PASSWORD '$APP_PASSWORD';
GRANT risk_app TO CURRENT_USER;  -- lets the master user keep reading the data (backups, migration)
GRANT USAGE, CREATE ON SCHEMA public TO risk_app;
DO \$\$ DECLARE t record; BEGIN
  -- A table's own sequences and indexes change owner with it.
  FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO risk_app', t.tablename);
  END LOOP;
END \$\$;
COMMIT;
SQL
echo "Database user risk_app is ready."
