#!/bin/bash
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

patcher="${AGY_PATCHER_BIN:-$HOME/.local/bin/agy-patcher}"
target="${AGY_CLI_BIN:-$HOME/.local/bin/agy}"
log_dir="$HOME/Library/Logs/AgyAutopatch"
mkdir -p "$log_dir"
log_file="$log_dir/events.log"
error_state="$log_dir/last_error"

log() {
  local message
  message="$(date '+%Y-%m-%d %H:%M:%S') $*"
  printf '%s\n' "$message" >> "$log_file"
}

notify() {
  /usr/bin/osascript -e "display notification \"$1\" with title \"Antigravity Autopatch\"" >/dev/null 2>&1 || true
}

if [[ ! -x "$patcher" ]]; then
  log "Патчер не найден: $patcher"
  exit 1
fi
if [[ ! -f "$target" ]]; then
  exit 0
fi

output="$("$patcher" patch-cli "$target" 2>&1)"
status=$?
if [[ "$output" == *"Все поддерживаемые участки уже пропатчены"* ]]; then
  rm -f "$error_state"
  exit 0
fi
log "$output"
if (( status != 0 )); then
  if [[ ! -f "$error_state" ]] || [[ "$(<"$error_state")" != "$output" ]]; then
    notify "Новая версия agy пока не поддерживается. Файл не изменён."
  fi
  printf '%s\n' "$output" > "$error_state"
  exit "$status"
fi
rm -f "$error_state"

if ! version="$($target --version 2>&1)"; then
  log "Патч применён, но agy --version завершился ошибкой: $version"
  notify "Патч применён, но запуск agy не прошёл проверку."
  exit 1
fi
log "Проверен agy $version"
notify "Патч восстановлен для agy $version."
