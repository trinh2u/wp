#!/usr/bin/env bash
# Run WP-CLI for one site AS THE SITE'S OWN LINUX USER (never as root).
#   run-wp.sh [--wp-cli=PATH] SITE [WP-CLI arguments...]
# Running wp-cli as root inside a compromised webroot executes attacker code as root (MU-plugins,
# wp-config.php, wp-cli.yml "require"). Root callers are switched to the site's PHP user with runuser;
# if no non-root user can be determined the command is refused. A legacy "--allow-root" argument is
# dropped. The PHP binary that can load the site (system php or an lsphp build) is detected once, as
# the site user, and cached.
set -euo pipefail
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=wpsk-lib.sh
. "$KIT_DIR/wpsk-lib.sh"

WP_CLI_BIN="${WPSK_WP_CLI:-auto}"
if [[ "${1:-}" == --wp-cli=* ]]; then
  WP_CLI_BIN="${1#*=}"
  shift
fi
SITE="${1:-}"
[[ -n "$SITE" && -f "$SITE/wp-config.php" ]] || { echo "Usage: $0 [--wp-cli=PATH] SITE [WP-CLI arguments...]" >&2; exit 2; }
SITE="${SITE%/}"
shift
ARGS=()
for a in "$@"; do [[ "$a" == --allow-root ]] || ARGS+=("$a"); done

if [[ "$WP_CLI_BIN" == auto ]]; then
  WP_CLI_BIN="$(command -v wp || true)"
  [[ -n "$WP_CLI_BIN" ]] || {
    for candidate in /usr/local/bin/wp /usr/bin/wp /www/server/wp-cli.phar; do
      [[ -x "$candidate" ]] && WP_CLI_BIN="$candidate" && break
    done
  }
fi
[[ -n "$WP_CLI_BIN" && -x "$WP_CLI_BIN" ]] || { echo "WP-CLI not found" >&2; exit 3; }

AS=()
if [[ $EUID -eq 0 ]]; then
  RUN_USER="${WPSK_RUN_AS:-$(wpsk_site_user "$SITE" || true)}"
  if [[ -z "$RUN_USER" || "$RUN_USER" == root ]]; then
    echo "Refusing to run WP-CLI as root for $SITE (no site user found; set WPSK_RUN_AS)" >&2
    exit 5
  fi
  RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
  [[ -d "$RUN_HOME" ]] || RUN_HOME=/tmp
  AS=(runuser -u "$RUN_USER" -- env HOME="$RUN_HOME" WP_CLI_CACHE_DIR="/tmp/wp-cli-cache-$RUN_USER")
fi

STATE_DIR="/var/lib/wp-security-kit/php-map"
[[ $EUID -eq 0 ]] && mkdir -p "$STATE_DIR"
key="$(printf '%s' "$SITE" | sha256sum | awk '{print $1}')"
cache="$STATE_DIR/$key"

run_with() { # $1 = PHP binary or DIRECT
  if [[ "$1" == DIRECT ]]; then exec "${AS[@]}" "$WP_CLI_BIN" --path="$SITE" "${ARGS[@]}"; fi
  exec "${AS[@]}" "$1" -d memory_limit=512M "$WP_CLI_BIN" --path="$SITE" "${ARGS[@]}"
}

# 1) the PHP the web server uses for this site (authoritative, no guessing)
VHOST_PHP="$(wpsk_site_php "$SITE" || true)"
if [[ -n "$VHOST_PHP" ]]; then run_with "$VHOST_PHP"; fi

# 2) otherwise a cached/probed PHP that can load WordPress
if [[ -s "$cache" ]]; then
  PHP_BIN="$(head -1 "$cache")"
  if [[ "$PHP_BIN" == DIRECT || -x "$PHP_BIN" ]]; then run_with "$PHP_BIN"; fi
fi

probe() { timeout 30 "${AS[@]}" "$@" --path="$SITE" --skip-plugins --skip-themes core is-installed >/dev/null 2>&1; }
remember() { if [[ $EUID -eq 0 ]]; then printf '%s\n' "$1" > "$cache"; chmod 600 "$cache"; fi; }

mapfile -t PHP_CANDIDATES < <(compgen -G '/usr/local/lsws/lsphp*/bin/php' | sort -V -r)
for PHP_BIN in "${PHP_CANDIDATES[@]}"; do
  [[ -x "$PHP_BIN" ]] || continue
  if probe "$PHP_BIN" "$WP_CLI_BIN"; then remember "$PHP_BIN"; run_with "$PHP_BIN"; fi
done
if probe "$WP_CLI_BIN"; then remember DIRECT; run_with DIRECT; fi

echo "No compatible PHP CLI with WordPress database support found for $SITE" >&2
exit 4
