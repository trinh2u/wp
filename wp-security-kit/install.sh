#!/usr/bin/env bash
set -euo pipefail

KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=wpsk-lib.sh
. "$KIT_DIR/wpsk-lib.sh"
ROOT_DIR="auto"
WP_CLI_BIN="auto"
DRY_RUN=0
CONFIG_FILE="/etc/wp-security-kit/config.conf"

lock_wordpress_core() {
  local site="$1" user="${2:-}"
  chmod 0555 "$site/wp-admin" "$site/wp-includes"
  find "$site/wp-admin" "$site/wp-includes" -type d -exec chmod 0555 {} +
  find "$site/wp-admin" "$site/wp-includes" -type f -exec chmod 0444 {} +
  find "$site" -maxdepth 1 -type f -name '*.php' -not -name wp-config.php -exec chmod 0444 {} +
  # wp-config.php holds the DB password: never world-readable (0444 let every other site user on a shared
  # server read it wherever public_html is 755). Owner + the site's PHP group only.
  if [[ -f "$site/wp-config.php" ]]; then
    if [[ -n "$user" && "$(stat -c %U "$site/wp-config.php")" == root ]]; then chgrp "$(id -gn "$user")" "$site/wp-config.php"; fi
    chmod 0440 "$site/wp-config.php"
  fi
}

CRON_PATH="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"  # cron default PATH lacks /usr/sbin (runuser)
usage() { echo "Usage: sudo $0 [--root=auto|PATH] [--wp-cli=auto|PATH] [--config=PATH] [--dry-run]"; }
for arg in "$@"; do
  case "$arg" in
    --root=*) ROOT_DIR="${arg#*=}" ;;
    --wp-cli=*) WP_CLI_BIN="${arg#*=}" ;;
    --config=*) CONFIG_FILE="${arg#*=}" ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg"; usage; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then echo "Run as root: sudo $0"; exit 1; fi
if [[ ! -f "$KIT_DIR/mu-plugins/pfhd-upload-guard.php" || ! -f "$KIT_DIR/mu-plugins/pfhd-core-update.php" || ! -f "$KIT_DIR/mu-plugins/wp-security-monitor.php" || ! -f "$KIT_DIR/run-wp.sh" ]]; then
  echo "Missing package files under $KIT_DIR/mu-plugins"; exit 1
fi

if [[ "$WP_CLI_BIN" == "auto" ]]; then
  WP_CLI_BIN="$(command -v wp || true)"
  [[ -n "$WP_CLI_BIN" ]] || { for candidate in /usr/local/bin/wp /usr/bin/wp /www/server/wp-cli.phar; do [[ -x "$candidate" ]] && WP_CLI_BIN="$candidate" && break; done; }
fi
[[ -n "$WP_CLI_BIN" && -x "$WP_CLI_BIN" ]] || { echo "WP-CLI not found; use --wp-cli=/absolute/path/to/wp"; exit 1; }

if [[ "$ROOT_DIR" == "auto" ]]; then
  ROOTS=()
  for candidate in /www/wwwroot /home /var/www /srv/www /opt/www; do
    [[ -d "$candidate" ]] && ROOTS+=("$candidate")
  done
else
  ROOTS=("$ROOT_DIR")
fi
mapfile -t SITES < <(for root in "${ROOTS[@]}"; do
  find "$root" -type f -name wp-config.php \
    -not -path '*/wp-content/*' -not -path '*/backups/*' -not -path '*/backup/*' \
    -not -path '*/OLD/*' -not -path '*/old/*' -not -path '*/dup-installer/*' \
    -printf '%h\n' 2>/dev/null
done | while IFS= read -r site; do
  [[ -f "$site/wp-load.php" && -d "$site/wp-admin" && -d "$site/wp-includes" ]] && printf '%s\n' "$site"
done | sort -u)
if [[ ${#SITES[@]} -eq 0 ]]; then echo "No WordPress sites found below $ROOT_DIR"; exit 1; fi
echo "Found ${#SITES[@]} WordPress site(s):"; printf '  %s\n' "${SITES[@]}"
if (( DRY_RUN == 0 )); then
  chmod 755 "$KIT_DIR/run-wp.sh" "$KIT_DIR/wpsk-tg-relay.py" "$KIT_DIR/guard-checksum.sh" "$KIT_DIR/guard-root-file.sh" "$KIT_DIR/guard-user-persistence.sh"
  chmod 644 "$KIT_DIR/wpsk-lib.sh"
fi

if [[ ! -f "$CONFIG_FILE" ]]; then
  if (( DRY_RUN )); then
    echo "DRY-RUN: would prompt for Telegram token/chat ID and create $CONFIG_FILE"
  else
  read -r -s -p "Telegram bot token (hidden): " TG_TOKEN; echo
  read -r -p "Telegram group/chat ID: " TG_CHAT
  [[ -n "$TG_TOKEN" && -n "$TG_CHAT" ]] || { echo "Both values are required"; exit 1; }
  if (( DRY_RUN == 0 )); then
    install -d -m 750 "$(dirname "$CONFIG_FILE")"
    umask 077
    printf 'PFHD_TG_BOT_TOKEN=%q\nPFHD_TG_CHAT_ID=%q\n' "$TG_TOKEN" "$TG_CHAT" > "$CONFIG_FILE"
    chown root:root "$CONFIG_FILE"; chmod 600 "$CONFIG_FILE"
  fi
  fi
else
  echo "Using existing config: $CONFIG_FILE"
fi

if (( DRY_RUN == 0 )) && ! grep -q '^WPSK_APPROVAL_SECRET=' "$CONFIG_FILE"; then
  approval_secret="$(openssl rand -hex 32)"
  printf 'WPSK_APPROVAL_SECRET=%q\n' "$approval_secret" >> "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  echo "Added signed approval secret to $CONFIG_FILE"
fi

for site in "${SITES[@]}"; do
  mu="$site/wp-content/mu-plugins"
  echo "==> $site"
  site_user="$(wpsk_site_user "$site" || true)"
  # A different MU-plugin defining the same function names fatals the whole site (seen 09/2026).
  clash="$(grep -lsE 'function[[:space:]]+(pfhd_|wpsk_)[a-z0-9_]+[[:space:]]*\(' "$mu"/*.php 2>/dev/null \
           | grep -v -E '/(00-pfhd-config|pfhd-upload-guard|pfhd-core-update|wp-security-monitor)\.php$' || true)"
  if [[ -n "$clash" ]]; then echo "    SKIP: other MU-plugin defines kit function names: $clash" >&2; continue; fi
  if (( DRY_RUN )); then echo "    DRY-RUN: would install MU-plugins, lock WordPress core, create alert spool and register cron as user '${site_user:-<none: cron skipped>}'"; continue; fi
  install -d -m 755 "$mu"
  backup="$site/wp-content/mu-plugins/.wp-security-kit-backup-$(date +%Y%m%d-%H%M%S)"
  install -d -m 700 "$backup"
  for f in 00-pfhd-config.php pfhd-upload-guard.php pfhd-core-update.php wp-security-monitor.php README.md uploads.htaccess.sample; do
    [[ -f "$mu/$f" ]] && cp -p "$mu/$f" "$backup/$f"
  done
  install -m 644 "$KIT_DIR/mu-plugins/pfhd-upload-guard.php" "$mu/pfhd-upload-guard.php"
  install -m 644 "$KIT_DIR/mu-plugins/pfhd-core-update.php" "$mu/pfhd-core-update.php"
  install -m 644 "$KIT_DIR/mu-plugins/wp-security-monitor.php" "$mu/wp-security-monitor.php"
  install -m 644 "$KIT_DIR/mu-plugins/00-pfhd-config.php" "$mu/00-pfhd-config.php"
  install -m 644 "$KIT_DIR/README.md" "$mu/README-WP-SECURITY-KIT.md"
  install -m 644 "$KIT_DIR/templates/uploads.htaccess" "$mu/uploads.htaccess.sample"
  if [[ -f "$site/wp-content/uploads/.htaccess" ]]; then
    cp -p "$site/wp-content/uploads/.htaccess" "$backup/uploads.htaccess.live"
  else
    install -m 644 "$KIT_DIR/templates/uploads.htaccess" "$site/wp-content/uploads/.htaccess"
  fi
  lock_wordpress_core "$site" "$site_user"
  [[ "$(stat -c '%a' "$site/wp-admin")" == "555" && "$(stat -c '%a' "$site/wp-includes")" == "555" ]] || {
    echo "Failed to lock WordPress core: $site" >&2
    exit 1
  }
  echo "    Core locked: wp-admin/wp-includes=555, core files=444"
  site_hash="$(printf '%s' "$site" | sha256sum | awk '{print $1}')"
  slot="$(( 0x${site_hash:0:2} % 5 ))"
  cron_name="wp-security-kit-$(echo "$site" | tr '/.' '__')"
  if [[ -z "$site_user" ]]; then
    echo "    WARNING: no non-root PHP user found for $site - monitor cron NOT registered (never run site code as root)" >&2
    rm -f "/etc/cron.d/$cron_name"
    continue
  fi
  # Alerts from PHP go to a spool only this site user can write; the root relay delivers them.
  wpsk_prepare_spool "$site" "$site_user"
  echo "    Alert spool: $(wpsk_spool_path "$site") (owner $site_user)"
  # run-wp.sh switches to the site user; the monitor never runs as root.
  echo "$CRON_PATH" > "/etc/cron.d/$cron_name"
  echo "$slot-59/5 * * * * root flock -n /run/wp-security-kit-${site_hash:0:16}.lock timeout 240 $KIT_DIR/run-wp.sh --wp-cli=$WP_CLI_BIN $site cron event run pfhd_upload_guard_scan wpsk_security_monitor_scan --due-now >> /var/log/wp-security-kit-cron.log 2>&1" >> "/etc/cron.d/$cron_name"
  chmod 644 "/etc/cron.d/$cron_name"
  echo "    Monitor cron: every 5 min as $site_user"
done

if (( DRY_RUN )); then
  echo "DRY-RUN: would register /etc/cron.d/wp-security-kit-relay and /etc/cron.d/wp-security-kit-guards"
else
  cat > /etc/cron.d/wp-security-kit-relay <<CRON
$CRON_PATH
# WP Security Kit: deliver alerts queued by the MU-plugins (sites cannot read the bot token)
* * * * * root timeout 55 python3 -I $KIT_DIR/wpsk-tg-relay.py >> /var/log/wp-security-kit-relay.log 2>&1
CRON
  cat > /etc/cron.d/wp-security-kit-guards <<CRON
$CRON_PATH
# WP Security Kit root guards (report only NEW findings, retry when Telegram fails)
*/15 * * * * root timeout 840 $KIT_DIR/guard-root-file.sh >/dev/null 2>&1
*/10 * * * * root timeout 540 $KIT_DIR/guard-user-persistence.sh >/dev/null 2>&1
17 * * * * root timeout 3000 $KIT_DIR/guard-checksum.sh >/dev/null 2>&1
CRON
  chmod 644 /etc/cron.d/wp-security-kit-relay /etc/cron.d/wp-security-kit-guards
  echo "Registered alert relay (every minute) and root guards (root-file 15 min, persistence 10 min, checksum hourly)"
fi
if [[ -x "$KIT_DIR/sync-sites.sh" ]]; then
  if [[ "$ROOT_DIR" != auto && -f /etc/cron.d/wp-security-kit-sync ]]; then
    # Installing/upgrading one site must not narrow the existing server-wide sync to that site.
    echo "Keeping existing /etc/cron.d/wp-security-kit-sync"
  elif (( DRY_RUN )); then
    echo "DRY-RUN: would register periodic sync-sites.sh at /etc/cron.d/wp-security-kit-sync"
  else
    printf '%s\n*/15 * * * * root %s/sync-sites.sh %s >> /var/log/wp-security-kit-sync.log 2>&1\n' "$CRON_PATH" "$KIT_DIR" "$ROOT_DIR" > /etc/cron.d/wp-security-kit-sync
    chmod 644 /etc/cron.d/wp-security-kit-sync
    echo "Registered periodic sync-sites.sh (every 15 min) at /etc/cron.d/wp-security-kit-sync"
  fi
fi

echo "Installation complete. Config: $CONFIG_FILE"
