#!/usr/bin/env bash
# Phat hien cac dang tan cong ma guard-checksum.sh KHONG bat duoc:
# 1) File LA o thu muc GOC site (shell ten ngau nhien, wp-systems.php...): verify-checksums chi kiem
#    danh sach file core chinh thuc nen khong thay file moi ngoai danh sach.
# 2) File PHP LA nam ngay trong wp-content/ (vd wp-content/wp-media-5aea9968.php trong vu 12/2026):
#    Security Monitor chi hash plugins/themes/mu-plugins, Upload Guard chi quet uploads.
# 3) File "ANH" GIA: duoi anh nhung noi dung that la ZIP/PHP/executable (doc magic byte qua `file`).
#
# v2 (12/2026): tim site bang wp-config.php (truoc day chi /home/<x>/wp-config.php -> CyberPanel
# /home/<domain>/public_html bi bo qua hoan toan); chi bao phat hien MOI, gui hong thi lan sau bao lai;
# quet anh theo kieu tang dan (chi file moi/sua tu lan chay truoc) de khong ton CPU moi 15 phut.
set -u
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$KIT_DIR/wpsk-lib.sh"
LOG=/var/log/wp-security-kit-rootguard.log
exec 9>/run/wp-security-kit-rootguard.lock; flock -n 9 || exit 0
STAMPS="$WPSK_STATE_DIR/rootguard-stamps"; install -d -m 700 "$STAMPS"

# File hop le o ROOT site (core WP + file thuong gap). CO Y khong whitelist wp-config.php.bak*.
WHITELIST_REGEX='^(index\.php|index\.html|license\.txt|readme\.html|wp-activate\.php|wp-blog-header\.php|wp-comments-post\.php|wp-config\.php|wp-config-sample\.php|wp-cron\.php|wp-links-opml\.php|wp-load\.php|wp-login\.php|wp-mail\.php|wp-settings\.php|wp-signup\.php|wp-trackback\.php|xmlrpc\.php|robots\.txt|favicon\.ico|\.htaccess|bk\.htaccess|\.htaccess\.bak.*|\.htaccess\.bk|llms\.txt|llms-full\.txt|sitemap\.txt|\.user\.ini|\.maintenance|\.gitignore|\.gitattributes|sitemap\.xml|sitemap_index\.xml|sitemap-[a-z0-9_-]*\.xml|ads\.txt|app-ads\.txt|humans\.txt|BingSiteAuth\.xml|google[a-f0-9]+\.html|yandex_[a-f0-9]+\.html|SITE_BLUEPRINT\.md|[0-9]{3}\.html|wordfence-waf\.php|error_log)$'
# PHP hop le nam truc tiep trong wp-content/ (drop-in chinh chu cua WordPress)
WPCONTENT_PHP_OK='^(index\.php|advanced-cache\.php|object-cache\.php|db\.php|db-error\.php|sunrise\.php|maintenance\.php|php-error\.php|fatal-error-handler\.php|install\.php|blog-deleted\.php|blog-inactive\.php|blog-suspended\.php)$'

findings=$(mktemp)
known_del() { awk -F'\t' -v f="$1" '$1!=f' "$known" > "$known.tmp" && mv "$known.tmp" "$known"; }
while IFS= read -r root; do
  site="$root"
  # 1) file la o root
  while IFS= read -r f; do
    base=$(basename "$f")
    printf '%s' "$base" | grep -qiE "$WHITELIST_REGEX" && continue
    printf 'root|%s\t%s: file lạ ở gốc site: %s (%s bytes)\n' "$f" "$site" "$base" "$(stat -c %s "$f")" >> "$findings"
  done < <(find "$root" -maxdepth 1 -type f 2>/dev/null)
  # 2) PHP la ngay trong wp-content/
  while IFS= read -r f; do
    base=$(basename "$f")
    printf '%s' "$base" | grep -qE "$WPCONTENT_PHP_OK" && continue
    printf 'wpc|%s\t%s: file PHP lạ trong wp-content/: %s\n' "$f" "$site" "$base" >> "$findings"
  done < <(find "$root/wp-content" -maxdepth 1 -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' \) 2>/dev/null)
  # 3) anh gia - tang dan theo stamp cua tung site; findings cu duoc nho trong cache rieng
  key=$(wpsk_site_hash "$site"); stamp="$STAMPS/$key.stamp"; known="$STAMPS/$key.fake"
  touch "$known"; newstamp=$(mktemp)
  newer=(); [[ -f "$stamp" ]] && newer=(-newer "$stamp")
  imglist=$(mktemp)
  find "$root" -type f "${newer[@]}" -size +0 \( -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.bmp' -o -iname '*.webp' -o -iname '*.ico' \) \
    -not -path '*/wp-content/cache/*' -not -name $'*\t*' -not -name $'*\n*' 2>/dev/null > "$imglist"
  # one `file` process for the whole list (a process per image took >10 min on 30 sites)
  while IFS=$'\t' read -r f mime; do
    mime="${mime# }"
    case "$mime" in
      image/*) ;;
      application/zip|application/x-php|text/x-php|application/x-httpd-php|application/x-sh|text/x-shellscript|application/x-executable|application/x-elf|application/x-pie-executable|application/x-sharedlib|application/x-dosexec)
        awk -F'\t' -v f="$f" '$1==f{x=1} END{exit !x}' "$known" || printf '%s\t%s\n' "$f" "$mime" >> "$known" ;;
      *) echo "$(date '+%F %T') nghi-ngo-nhe $site: $f (mime=$mime)" >> "$LOG" ;;
    esac
  done < <([[ -s "$imglist" ]] && file -N --mime-type -F $'\t' -f "$imglist" 2>/dev/null)
  rm -f "$imglist"
  mv "$newstamp" "$stamp"
  while IFS=$'\t' read -r f mime; do
    [[ -e "$f" ]] || { known_del "$f"; continue; }
    printf 'img|%s\t%s: ẢNH GIẢ — đuôi ảnh nhưng thật là %s: %s\n' "$f" "$site" "$mime" "${f#"$root"/}" >> "$findings"
  done < "$known"
done < <(wpsk_list_sites)

cat "$findings" | cut -f2- | sed "s/^/$(date '+%F %T') /" >> "$LOG"
wpsk_report rootfile "file lạ ở gốc site / wp-content / ảnh giả" < "$findings" 2>>"$LOG"
[[ -s "$findings" ]] || echo "$(date '+%F %T') OK - khong phat hien file la" >> "$LOG"
rm -f "$findings"
exit 0
