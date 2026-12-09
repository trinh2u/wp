#!/usr/bin/env bash
# Shared helpers for WP Security Kit root scripts (sourced, not executed).
# - wpsk_list_sites      : WordPress webroots (same rules as install.sh / sync-sites.sh)
# - wpsk_site_user SITE  : Linux user PHP runs as for SITE (never root); empty if unknown
# - wpsk_spool_path SITE : per-site alert spool used by the MU-plugins when they cannot read the config
# - wpsk_report GUARD    : "report only NEW findings" with retry-on-failure state (see below)

WPSK_STATE_DIR="${WPSK_STATE_DIR:-/var/lib/wp-security-kit}"
WPSK_KIT_DIR="${WPSK_KIT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"

wpsk_list_sites() {
  local roots=() candidate
  if [[ -n "${1:-}" && "${1:-}" != auto ]]; then roots=("$1"); else
    for candidate in /www/wwwroot /home /var/www /srv/www /opt/www; do [[ -d "$candidate" ]] && roots+=("$candidate"); done
  fi
  for candidate in "${roots[@]}"; do
    find "$candidate" -type f -name wp-config.php \
      -not -path '*/wp-content/*' -not -path '*/backups/*' -not -path '*/backup/*' \
      -not -path '*/OLD/*' -not -path '*/old/*' -not -path '*/dup-installer/*' \
      -printf '%h\n' 2>/dev/null
  done | while IFS= read -r site; do
    [[ -f "$site/wp-load.php" && -d "$site/wp-admin" && -d "$site/wp-includes" ]] && printf '%s\n' "$site"
  done | sort -u
}

# PHP user of a site. Order: OpenLiteSpeed/CyberPanel vhost extUser -> owner of wp-config.php ->
# owner/group of the webroot. Never returns root/nobody/nogroup: running site code as root would let a
# compromised site take over the whole server (wp-cli also executes wp-cli.yml "require" files).
wpsk_site_user() {
  local site="${1%/}" u conf docroot
  for conf in /usr/local/lsws/conf/vhosts/*/vhost.conf; do
    [[ -f "$conf" ]] || continue
    docroot=$(awk '$1=="docRoot"{print $2; exit}' "$conf")
    # CyberPanel keeps vhRoot in httpd_config.conf; default is /home/<vhost name>
    local vhroot; vhroot=$(awk '$1=="vhRoot"{print $2; exit}' "$conf")
    [[ -z "$vhroot" ]] && vhroot="/home/$(basename "$(dirname "$conf")")"
    docroot=${docroot//\$VH_ROOT/$vhroot}; docroot=${docroot%/}
    if [[ -n "$docroot" && "$(realpath -m "$docroot")" == "$(realpath -m "$site")" ]]; then
      u=$(awk '$1=="extUser"{print $2; exit}' "$conf")
      [[ -n "$u" && "$u" != root ]] && id -u "$u" >/dev/null 2>&1 && { echo "$u"; return 0; }
    fi
  done
  for u in "$(stat -c %U "$site/wp-config.php" 2>/dev/null)" "$(stat -c %U "$site" 2>/dev/null)" \
           "$(stat -c %G "$site" 2>/dev/null)" "$(stat -c %U "$site/wp-content" 2>/dev/null)"; do
    case "$u" in ''|root|nobody|nogroup|www-data|UNKNOWN) continue;; esac
    id -u "$u" >/dev/null 2>&1 && { echo "$u"; return 0; }
  done
  return 1
}

# PHP CLI matching the PHP the web server really uses for SITE (OpenLiteSpeed/CyberPanel vhost
# "extprocessor ... path /usr/local/lsws/lsphpNN/bin/lsphp"). Running the monitor with another PHP
# version fatals on modern plugin syntax (PHP 7.4) or old core (PHP 8 vs __autoload).
wpsk_site_php() {
  local site="${1%/}" conf docroot vhroot bin
  for conf in /usr/local/lsws/conf/vhosts/*/vhost.conf; do
    [[ -f "$conf" ]] || continue
    docroot=$(awk '$1=="docRoot"{print $2; exit}' "$conf")
    vhroot=$(awk '$1=="vhRoot"{print $2; exit}' "$conf"); [[ -z "$vhroot" ]] && vhroot="/home/$(basename "$(dirname "$conf")")"
    docroot=${docroot//\$VH_ROOT/$vhroot}; docroot=${docroot%/}
    [[ -n "$docroot" && "$(realpath -m "$docroot")" == "$(realpath -m "$site")" ]] || continue
    bin=$(grep -oE '/usr/local/lsws/lsphp[0-9]+/bin/lsphp' "$conf" | head -1)
    [[ -n "$bin" && -x "${bin%lsphp}php" ]] && { echo "${bin%lsphp}php"; return 0; }
  done
  return 1
}

wpsk_site_hash() { printf '%s' "$(realpath -m "${1%/}")" | sha256sum | awk '{print $1}'; }
wpsk_spool_path() { echo "$WPSK_STATE_DIR/spool/$(wpsk_site_hash "$1")"; }

# Create/repair the spool dir for a site and record it in the root-only index used by the relay.
wpsk_prepare_spool() {
  local site="${1%/}" user="$2" dir
  dir=$(wpsk_spool_path "$site")
  install -d -m 711 -o root -g root "$WPSK_STATE_DIR" "$WPSK_STATE_DIR/spool"
  if [[ -L "$dir" ]]; then rm -f "$dir"; fi
  install -d -m 700 -o "$user" -g "$(id -gn "$user")" "$dir"
  touch "$WPSK_STATE_DIR/spool-index"; chmod 600 "$WPSK_STATE_DIR/spool-index"
  grep -v " $site\$" "$WPSK_STATE_DIR/spool-index" > "$WPSK_STATE_DIR/spool-index.new" || true
  printf '%s %s %s\n' "$(basename "$dir")" "$user" "$site" >> "$WPSK_STATE_DIR/spool-index.new"
  mv "$WPSK_STATE_DIR/spool-index.new" "$WPSK_STATE_DIR/spool-index"
}

# Send text (stdin) to Telegram through the relay's sender (token never appears in argv / ps output).
wpsk_tg_send() { python3 -I "$WPSK_KIT_DIR/wpsk-tg-relay.py" --send; }

# wpsk_report GUARD TITLE < findings
# findings: one per line "KEY<TAB>MESSAGE". Only keys not reported before are sent (one grouped message).
# State is updated ONLY after a successful send, so a failed send is retried on the next run; keys that
# disappear are forgotten, so a finding that comes back is reported again.
# WPSK_DRY_RUN=1: print what would be sent, change nothing.
# WPSK_SEED=1   : only after reviewing a dry-run by hand - mark current findings as known, send nothing.
wpsk_report() {
  local guard="$1" title="$2" state cur new_keys msg n
  install -d -m 700 "$WPSK_STATE_DIR/guard-state"
  state="$WPSK_STATE_DIR/guard-state/$guard.seen"; touch "$state"
  cur=$(mktemp); new_keys=$(mktemp)
  awk -F'\t' 'NF>=2 && $1!="" {print}' | sort -u -t$'\t' -k1,1 > "$cur"
  while IFS=$'\t' read -r key m; do
    grep -Fqx "$key" "$state" || printf '%s\t%s\n' "$key" "$m" >> "$new_keys"
  done < "$cur"
  if [[ -s "$new_keys" ]]; then
    n=$(wc -l < "$new_keys")
    msg="[wp-security-kit $guard] $(hostname) — $title ($n mới)"$'\n'"$(cut -f2- "$new_keys" | head -20 | sed 's/^/• /')"
    (( n > 20 )) && msg+=$'\n'"… và $((n-20)) phát hiện khác (xem log)."
    if [[ "${WPSK_SEED:-0}" == 1 ]]; then
      # after a MANUAL review: accept the current findings as known without sending
      printf -- '----- SEED: %s phát hiện hiện tại được ghi nhận là đã xem (không gửi) -----\n' "$n"
      cut -f1 "$cur" > "$state.new" && mv "$state.new" "$state"
    elif [[ "${WPSK_DRY_RUN:-0}" == 1 ]]; then
      printf -- '----- DRY-RUN (không gửi, không lưu trạng thái) -----\n%s\n' "$msg"
    elif printf '%s\n' "$msg" | wpsk_tg_send; then
      cut -f1 "$cur" > "$state.new" && mv "$state.new" "$state"
    else
      echo "$(date '+%F %T') [$guard] Telegram send FAILED, will retry next run" >&2
      # keep previously reported keys that are still present; do not add the unsent ones
      cut -f1 "$cur" | grep -Fxf "$state" > "$state.new" || true; mv "$state.new" "$state"
    fi
  elif [[ "${WPSK_DRY_RUN:-0}" != 1 ]]; then
    cut -f1 "$cur" > "$state.new" && mv "$state.new" "$state"
  fi
  rm -f "$cur" "$new_keys"
}
