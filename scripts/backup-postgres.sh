#!/bin/sh
# Run from the Compose project root with an encrypted backup volume mounted.
set -eu
umask 077
: "${BACKUP_DIR:?Set BACKUP_DIR to an existing encrypted backup directory}"
case "$BACKUP_DIR" in
  /*) ;;
  *) echo "An absolute backup directory is required" >&2; exit 1 ;;
esac
test -d "$BACKUP_DIR"
tmp=$(mktemp "$BACKUP_DIR/.mail-XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
docker compose exec -T backend-api python -c '
from app.core.config import get_settings
from sqlalchemy.engine import make_url
url = make_url(get_settings().database_url)
if url.host != "postgres":
    raise SystemExit("Use the backup service for your external database")
print(url.database)
' > "$tmp"
database=$(cat "$tmp")
docker compose exec -T postgres sh -ec '
    test "$POSTGRES_DB" = "$1"
    exec pg_dump --format=custom --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"
' sh "$database" > "$tmp"
docker compose exec -T postgres pg_restore --list < "$tmp" > /dev/null
dest="$BACKUP_DIR/mail-$(date -u +%Y%m%dT%H%M%SZ)-$$.dump"
ln "$tmp" "$dest"
printf 'Backup archive created at %s\n' "$dest"
