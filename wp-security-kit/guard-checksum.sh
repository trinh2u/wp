#!/usr/bin/env bash
# Giam sat "wp core verify-checksums" cho moi site WordPress, bao Telegram khi phat hien file la / sai
# checksum trong core WP (cach da tung bat duoc webshell giau trong core cua nhieu site).
#
# v2 (12/2026):
# - Tim site bang wp-config.php nhu install.sh (truoc day chi nhin /home/<x>/wp-config.php nen tren
#   CyberPanel /home/<domain>/public_html KHONG tim thay site nao).
# - WP-CLI chay bang USER CUA SITE qua run-wp.sh (truoc day --allow-root: wp-cli.yml do ke tan cong dat
#   trong webroot co the "require" PHP va chay bang root).
# - Chi bao phat hien MOI; gui hong thi lan sau bao lai (wpsk_report).
# LUU Y: exit code cua verify-checksums van la 0 khi co Warning -> parse dong "Warning:".
set -u
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$KIT_DIR/wpsk-lib.sh"
LOG=/var/log/wp-security-kit-checksum.log
exec 9>/run/wp-security-kit-checksum.lock; flock -n 9 || exit 0

findings=$(mktemp)
while IFS= read -r site; do
  out=$(timeout 120 "$KIT_DIR/run-wp.sh" "$site" core verify-checksums 2>&1)
  rc=$?
  # Security-relevant only: extra files in core ("should not exist") and modified core files
  # ("doesn't verify"). Missing core files and version-skew noise of the bundled php-ai-client library
  # (WordPress 7.x) are logged but not alerted.
  printf '%s\n' "$out" | grep -E "^Warning: File doesn't exist|php-ai-client/" | sed "s|^|$(date '+%F %T') info $site: |" >> "$LOG"
  warns=$(printf '%s\n' "$out" | grep -E "^Warning:" | grep -v -E "^Warning: File doesn't exist|php-ai-client/" \
          | grep -v -E "should not exist: (.*/)?(\.user\.ini|php\.ini|error_log|robots\.txt|ads\.txt|google[a-f0-9]+\.html|wordfence-waf\.php|\.htaccess)$")
  if [[ -n "$warns" ]]; then
    printf '%s\n' "$warns" | while IFS= read -r w; do
      printf '%s|%s\t%s: %s\n' "$site" "$w" "$site" "${w#Warning: }" >> "$findings"
    done
    echo "$(date '+%F %T') CANH BAO $site:" >> "$LOG"; printf '%s\n' "$warns" >> "$LOG"
  elif (( rc != 0 )) || printf '%s\n' "$out" | grep -q "^Error:"; then
    echo "$(date '+%F %T') LOI kiem tra $site (rc=$rc): $(printf '%s' "$out" | tail -1 | cut -c1-200)" >> "$LOG"
  fi
done < <(wpsk_list_sites)

wpsk_report checksum "file core WordPress la / sai checksum" < "$findings" 2>>"$LOG"
[[ -s "$findings" ]] || echo "$(date '+%F %T') OK - tat ca site verify-checksums sach" >> "$LOG"
rm -f "$findings"
exit 0
