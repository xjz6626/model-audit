#!/usr/bin/env bash
# On the target host: bash release.sh SHA256 (stage bin/model-audit.next first).
set -euo pipefail
umask 077
cd /opt/model-audit
exec 9>bin/.release.lock
flock -n 9
stage=bin/model-audit.next
[[ $1 =~ ^[0-9a-f]{64}$ && -f $stage && ! -L $stage ]]
printf '%s  %s\n' "$1" "$stage" | sha256sum -c -
chmod 755 "$stage"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p backups
backup=backups/model-audit.$stamp
[[ ! -e $backup && ! -e $backup.sqlite3 ]]
"$stage" backup "$backup.sqlite3"
cp -p bin/model-audit "$backup"
sha256sum "$backup" "$backup.sqlite3"
rollback() {
  trap - ERR
  cp -p "$backup" "$stage"
  mv -T "$stage" bin/model-audit
  systemctl restart model-audit.service
  echo 'Previous binary restored. Database retained.' >&2
  exit 1
}
mv -T "$stage" bin/model-audit
trap rollback ERR
systemctl restart model-audit.service
curl --retry 5 --retry-connrefused --max-time 5 -fsS http://127.0.0.1:3426/_audit/health >/dev/null
curl --retry 3 --retry-connrefused --max-time 5 -fsS http://127.0.0.1:3428/ >/dev/null
curl --max-time 5 -fsS http://127.0.0.1:3428/api/v3/quotas >/dev/null
[[ $(systemctl show -p NRestarts --value model-audit.service) == 0 ]]
bin/model-audit doctor
systemctl is-active model-audit.service
trap - ERR
sha256sum bin/model-audit
