#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C TZ=UTC
seconds=60
step=2
count=$((seconds / step))
cyan='\033[38;5;73m'
red='\033[0;31m'
reset='\033[0m'

for tool in vmstat top awk nproc free; do
  if ! command -v "$tool" >/dev/null; then
    printf '%bСТОП: не найдена команда %s%b\n' "$red" "$tool" "$reset" >&2
    exit 1
  fi
done

cores=$(nproc)
model=$(awk -F ':[[:space:]]*' '/^model name[[:space:]]*:/ {print $2; exit}' /proc/cpuinfo)
virt=$(systemd-detect-virt 2>/dev/null || true)
read -r load1 load5 load15 _ </proc/loadavg
load_before="$load1 $load5 $load15"
printf '%bVPS CPU: пассивный замер %s сек. (UTC)%b\n' "$cyan" "$seconds" "$reset"
report=$(mktemp -d)
trap 'rm -f -- "$report/vmstat" "$report/top"; rmdir -- "$report"' EXIT

vmstat -n -y -t "$step" "$count" >"$report/vmstat" &
vmstat_pid=$!
if ! top -b -d "$step" -n "$((count + 1))" -o %CPU -w 120 |
  awk '/^top - / { rows = 0 } ++rows <= 20' >"$report/top"; then
  printf '%bВНИМАНИЕ: снимки top неполные%b\n' '\033[1;33m' "$reset"
fi
if ! wait "$vmstat_pid"; then
  printf '%bСТОП: ошибка vmstat%b\n' "$red" "$reset" >&2
  exit 1
fi

awk -v expected="$count" -v step="$step" -v cores="$cores" -v model="$model" -v virt="$virt" -v topfile="$report/top" -v load_before="$load_before" '
function clock_seconds(clock,   parts) {
  split(clock, parts, ":")
  return parts[1] * 3600 + parts[2] * 60 + parts[3]
}
function select_snapshot(target,   line, fields, frames, distance, best, keep, output) {
  best = 86400
  while ((getline line < topfile) > 0) {
    if (line ~ /^top - /) {
      split(line, fields, " ")
      distance = clock_seconds(fields[3]) - target
      if (distance < 0) distance = -distance
      if (distance > 43200) distance = 86400 - distance
      keep = (++frames > 1 && distance < best)
      if (keep) {
        best = distance
        output = ""
      }
    }
    if (keep) output = output line "\n"
  }
  close(topfile)
  if (output != "") printf "Top snapshot: %ds from the peak sample\n%s", best, output
  else printf "%sСнимок top недоступен%s\n", yellow, reset
}
$1 == "r" {
  for (i = 1; i <= NF; i++) col[$i] = i
  next
}
$1 ~ /^[0-9]+$/ && col["st"] && col["id"] && col["wa"] && col["us"] && col["sy"] && col["si"] && col["so"] {
  steal = $(col["st"]) + 0
  busy = $(col["us"]) + $(col["sy"])
  sum_steal += steal
  sum_busy += busy
  sum_user += $(col["us"])
  sum_system += $(col["sy"])
  sum_idle += $(col["id"])
  sum_wait += $(col["wa"])
  sum_run += $1
  swap += ($(col["si"]) + $(col["so"]) > 0)
  above5 += (steal >= 5)
  above10 += (steal >= 10)
  stamp = $(NF-1) " " $NF
  if (++n == 1) start = stamp
  if (n == 1 || steal > peak || (steal == peak && busy > peak_busy)) {
    peak = steal
    peak_busy = busy
    peak_at = stamp
    peak_clock = $NF
  }
}
END {
  cyan = "\033[38;5;73m"
  green = "\033[1;92m"
  yellow = "\033[1;33m"
  red = "\033[0;31m"
  reset = "\033[0m"
  if (n != expected) {
    printf "%sСТОП: замеров %d из %d%s\n", red, n, expected, reset
    exit 1
  }

  steal_avg = sum_steal / n
  busy_avg = sum_busy / n
  wait_avg = sum_wait / n
  run_avg = sum_run / n
  color = green
  status = "Норма за время замера"
  if (steal_avg >= 10 || above10 / n >= 0.2 || (busy_avg >= 90 && run_avg > cores) || wait_avg >= 20) {
    color = red
    status = "Высокие показатели, проверить причину"
  } else if (peak >= 5 || busy_avg >= 75 || wait_avg >= 5 || swap) {
    color = yellow
    status = "Повышенные показатели, наблюдать"
  }
  printf "\n%sКРАТКИЙ ИТОГ%s\n%s%s%s\n", cyan, reset, color, status, reset
  printf "%sSteal: %.1f%% в среднем / %d%% пик | CPU занят: %.1f%% | I/O wait: %.1f%%%s\n", color, steal_avg, peak, busy_avg, wait_avg, reset
  printf "\n%sДЛЯ ПОДДЕРЖКИ%s\n", cyan, reset
  printf "UTC: %s to %s | %d samples, %ds interval\n", start, stamp, n, step
  printf "vCPU: %d | CPU: %s | Virt: %s\n", cores, (model == "" ? "unknown" : model), (virt == "" ? "unknown" : virt)
  printf "CPU: busy %.1f%% (user %.1f%%, system %.1f%%), idle %.1f%%, iowait %.1f%%\n", busy_avg, sum_user / n, sum_system / n, sum_idle / n, wait_avg
  printf "Load before: %s | runnable avg %.1f | swap I/O %d/%d\n", load_before, run_avg, swap, n
  printf "CPU steal: avg %.1f%%, peak %d%% at %s UTC | >=5%%: %d/%d | >=10%%: %d/%d\n", steal_avg, peak, peak_at, above5, n, above10, n
  select_snapshot(clock_seconds(peak_clock))
}' "$report/vmstat"
read -r load1 load5 load15 _ </proc/loadavg
printf 'Load after: %s %s %s\n' "$load1" "$load5" "$load15"
free -m
