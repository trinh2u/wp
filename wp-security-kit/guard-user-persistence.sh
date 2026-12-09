#!/usr/bin/env bash
# Phat hien backdoor BEN NGOAI WordPress cua user chay PHP tung site - loai ma MU-plugin khong the thay.
# Vu that 12/2026 (thegioigames.com): gsocket (binary ~/.config/htop/defunct) chay gia ten kernel
# "[kaluad]", tu bat lai bang crontab cua user site ("# DO NOT REMOVE THIS LINE. SEED PRNG.
# #defunct-kernel" + base64) va ~/.profile; ton tai 2,5 thang khong ai biet.
# Kiem tra cho tung user site:
#   - crontab: moi dong KHONG phai lenh wp-cron.php binh thuong
#   - ~/.profile ~/.bashrc ~/.bash_profile ~/.bash_login ~/.zshrc: dau hieu base64/curl/wget/gs/exec -a
#   - tien trinh: ten gia kernel "[...]", exe nam trong /home /tmp /var/tmp /dev/shm, hoac exe da bi xoa
#   - file ELF (binary) trong home (ngoai webroot) va trong /tmp /var/tmp /dev/shm thuoc user
# Chi bao phat hien MOI; gui hong thi lan sau bao lai (wpsk_report).
set -u
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$KIT_DIR/wpsk-lib.sh"
LOG=/var/log/wp-security-kit-persistence.log
exec 9>/run/wp-security-kit-persistence.lock; flock -n 9 || exit 0

declare -A USERS=()
while IFS= read -r site; do
  u=$(wpsk_site_user "$site" || true)
  [[ -n "$u" ]] && USERS["$u"]+="$site "
done < <(wpsk_list_sites)

is_elf() { [[ "$(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == 7f454c46 ]]; }
findings=$(mktemp)
for u in "${!USERS[@]}"; do
  uid=$(id -u "$u") || continue
  home=$(getent passwd "$u" | cut -d: -f6)
  label="$u (${USERS[$u]% })"
  # 1) crontab
  while IFS= read -r line; do
    [[ -z "${line// }" || "$line" == \#* ]] && continue
    [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && continue   # variable assignment (PHP=..., LOG=...)
    # normal site jobs: wp-cron.php or WP-CLI "wp ... cron event run" / "wp ... <command>" via a PHP binary
    if [[ ( "$line" =~ wp-cron\.php || "$line" =~ (/wp|wp-cli\.phar)\ [a-z] ) && ! "$line" =~ (base64|curl|wget|/tmp/|/dev/shm|\.config/|GS_ARGS|defunct|nohup|exec\ -a|\|\ *(ba)?sh) ]]; then continue; fi
    printf 'cron|%s|%s\t%s: crontab lạ: %s\n' "$u" "$(printf '%s' "$line" | sha256sum | cut -c1-16)" "$label" "$(printf '%s' "$line" | cut -c1-160)" >> "$findings"
  done < <(crontab -u "$u" -l 2>/dev/null)
  crontab -u "$u" -l 2>/dev/null | grep -q 'SEED PRNG' && printf 'cron|%s|seedprng\t%s: crontab có dòng gsocket "SEED PRNG"\n' "$u" "$label" >> "$findings"
  # 2) file khoi dong shell
  for f in .profile .bashrc .bash_profile .bash_login .zshrc .config/autostart; do
    p="$home/$f"; [[ -e "$p" ]] || continue
    if grep -rqsE 'base64 -d|base64 --decode|GS_ARGS|defunct|gs-netcat|curl .*\| *(ba)?sh|wget .*\| *(ba)?sh|/dev/tcp/|exec -a|nohup .*&' "$p"; then
      printf 'rc|%s|%s|%s\t%s: file khởi động shell bị cấy lệnh lạ: %s\n' "$u" "$f" "$(cat "$p" 2>/dev/null | sha256sum | cut -c1-16)" "$label" "$p" >> "$findings"
    fi
  done
  # 3) tien trinh
  for pid in $(pgrep -U "$uid" 2>/dev/null); do
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || continue
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-80)
    reason=""
    [[ "$cmd" == \[* ]] && reason="giả tên kernel"
    case "$exe" in
      *" (deleted)") reason="${reason:+$reason, }file chạy đã bị xoá" ;;
      /home/*|/tmp/*|/var/tmp/*|/dev/shm/*) reason="${reason:+$reason, }chạy từ $(dirname "$exe")" ;;
    esac
    [[ -z "$reason" ]] && continue
    printf 'proc|%s|%s\t%s: tiến trình lạ (%s): pid %s exe=%s cmd=%s\n' "$u" "${exe% (deleted)}" "$label" "$reason" "$pid" "$exe" "$cmd" >> "$findings"
  done
  # 4) binary ELF trong home (ngoai webroot) + thu muc tam
  while IFS= read -r f; do
    is_elf "$f" || continue
    printf 'elf|%s\t%s: file thực thi (ELF) trong thư mục của user site: %s (%s bytes)\n' "$f" "$label" "$f" "$(stat -c %s "$f")" >> "$findings"
  done < <( { [[ -d "$home" ]] && find "$home" -xdev -maxdepth 5 -type f -user "$u" -size +8k -not -path "$home/public_html/*" -not -path "$home/logs/*" -not -path "$home/mail/*" -not -path "$home/backup*" 2>/dev/null;
              find /tmp /var/tmp /dev/shm -xdev -type f -user "$u" -size +8k 2>/dev/null; } | head -2000)
done

cut -f2- "$findings" | sed "s/^/$(date '+%F %T') /" >> "$LOG"
wpsk_report persistence "backdoor ngoài WordPress của user site (crontab/.profile/tiến trình/binary)" < "$findings" 2>>"$LOG"
[[ -s "$findings" ]] || echo "$(date '+%F %T') OK - khong phat hien" >> "$LOG"
rm -f "$findings"
exit 0
