#!/usr/bin/env bash
# Duyet (approve) baseline cua Security Monitor cho 1 site SAU KHI da kiem tra site sach,
# de monitor chi bao thay doi MOI tu thoi diem nay. Chay bang user cua site (qua run-wp.sh).
#   approve-baseline.sh SITE            -> in thay doi so voi baseline (ca DB lan ma PHP)
#   approve-baseline.sh SITE --verify   -> nhu tren + verify-checksums plugin + quet chu ky webshell
#                                          tren file PHP moi/bi sua; exit 0 chi khi sach
#   approve-baseline.sh SITE --approve  -> chup LAI TOAN BO (gom ma PHP) lam baseline moi
# Luu y: wpsk_monitor_approve() chi duyet snapshot dang cho, ma snapshot cua lan quet DB (5 phut)
# mang theo phan ma PHP cu cua baseline -> duyet nhu vay de lai manifest ma cu, lan quet ma 6 gio
# sau se bao "Them PHP (hang tram file)" cho moi cap nhat tu truoc. --approve o day chup moi het.
set -euo pipefail
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
SITE="${1:?Usage: $0 SITE [--verify|--approve]}"; SITE="${SITE%/}"
MODE="${2:-}"

DIFF_PHP='$b=get_option(WPSK_MONITOR_BASELINE,array()); $p=get_option(WPSK_MONITOR_PENDING,array());
echo "pending DB sections: ".(empty($p["sections"])?"none":implode(",",(array)$p["sections"]))."\n";
$d=wpsk_monitor_code_diff($b["php_code"]??array(),wpsk_monitor_php_code());
foreach($d as $t=>$l){ $l=(array)$l; echo "code $t: ".count($l)."\n"; $g=array(); foreach($l as $f){ $f=is_scalar($f)?$f:json_encode($f); $k=implode("/",array_slice(explode("/",$f),0,3)); $g[$k]=($g[$k]??0)+1; } arsort($g); foreach(array_slice($g,0,8,true) as $k=>$n) echo "   $n  $k\n";
  if($t!=="removed") foreach($l as $f) if(is_scalar($f)) fwrite(STDERR,"FILE ".$f."\n"); }'

case "$MODE" in
  --approve)
    "$KIT_DIR/run-wp.sh" "$SITE" eval '$c=wpsk_monitor_snapshot(true); update_option(WPSK_MONITOR_BASELINE,$c,false); delete_option(WPSK_MONITOR_PENDING); update_option(WPSK_MONITOR_CODE_RUN,time(),false); if(function_exists("wpsk_monitor_history")) wpsk_monitor_history("baseline_approved","Security baseline re-captured (DB + PHP code) via approve-baseline.sh","info"); echo "approved full snapshot (".count((array)($c["php_code"]["files"]??array()))." PHP files)\n";'
    ;;
  --verify)
    files=$(mktemp)
    "$KIT_DIR/run-wp.sh" "$SITE" eval "$DIFF_PHP" 2> >(grep '^FILE ' | cut -c6- > "$files")
    sleep 1
    bad=0
    echo "-- plugin checksums:"
    out=$("$KIT_DIR/run-wp.sh" "$SITE" plugin verify-checksums --all 2>&1 || true)
    printf '%s\n' "$out" | grep -E "^Success|^Error" | tail -1
    if printf '%s\n' "$out" | grep -qE "Checksum does not match|File was added|File is missing"; then
      printf '%s\n' "$out" | grep -E "Checksum does not match|File was added" | head -10; bad=1; fi
    echo "-- webshell signatures in new/changed PHP files ($(wc -l < "$files")):"
    hits=$(cd "$SITE" && tr '\n' '\0' < "$files" | xargs -0 -r grep -lsE \
      'eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|\$_(GET|POST|REQUEST|COOKIE))|assert\s*\(\s*\$_|(shell_exec|passthru|proc_open|popen|system)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|\$_(COOKIE|REQUEST)\[[^]]{1,20}\]\s*\(|NxL4b|cdn-cookielaw|rpc\.adspect|WPR-OWNED|FEEDEX_VERSION|X-WP-Embed' 2>/dev/null || true)
    if [[ -n "$hits" ]]; then echo "$hits" | head -10; bad=1; else echo "none"; fi
    rm -f "$files"
    (( bad == 0 )) && echo "VERIFY: CLEAN" || { echo "VERIFY: NEEDS REVIEW"; exit 1; }
    ;;
  *)
    "$KIT_DIR/run-wp.sh" "$SITE" eval "$DIFF_PHP" 2>/dev/null
    ;;
esac
