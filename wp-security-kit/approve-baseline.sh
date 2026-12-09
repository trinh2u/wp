#!/usr/bin/env bash
# Duyet (approve) baseline cua Security Monitor cho 1 site SAU KHI da kiem tra site sach,
# de monitor chi bao thay doi MOI tu thoi diem nay. Chay bang user cua site (qua run-wp.sh).
#   approve-baseline.sh SITE            -> in tom tat thay doi dang cho duyet
#   approve-baseline.sh SITE --approve  -> duyet
set -euo pipefail
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
SITE="${1:?Usage: $0 SITE [--approve]}"
if [[ "${2:-}" == --approve ]]; then
  "$KIT_DIR/run-wp.sh" "$SITE" eval 'echo function_exists("wpsk_monitor_approve") && wpsk_monitor_approve("cli") ? "approved\n" : "nothing pending\n";'
else
  "$KIT_DIR/run-wp.sh" "$SITE" eval '$p=get_option("wpsk_security_monitor_pending",array()); if(empty($p["snapshot"])){echo "no pending changes\n";return;} echo "pending since ".date("Y-m-d H:i",(int)($p["time"]??0))." sections: ".implode(", ",(array)($p["sections"]??array()))."\n"; $d=(array)($p["details"]??array()); foreach($d as $k=>$v){ echo "== $k\n"; foreach(array_slice((array)$v,0,40) as $x) echo "  ".(is_scalar($x)?$x:json_encode($x))."\n"; }'
fi
