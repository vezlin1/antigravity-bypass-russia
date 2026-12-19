#!/bin/bash
# Antigravity Bypass Russia: Automated One-Line Installer for Linux and macOS.
# Usage: curl -fsSL https://raw.githubusercontent.com/vezlin1/antigravity-bypass-russia/main/scripts/install.sh | bash
set -euo pipefail

REPO="vezlin1/antigravity-bypass-russia"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64) BIN_NAME="antigravity-bypass-linux-x64" ;;
      aarch64|arm64) BIN_NAME="antigravity-bypass-linux-arm64" ;;
      *)
        printf 'Error: Unsupported Linux architecture: %s\n' "$ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|x86_64) BIN_NAME="antigravity-bypass-macos.sh" ;;
      *)
        printf 'Error: Unsupported macOS architecture: %s\n' "$ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    printf 'Error: Unsupported OS: %s (on Windows download antigravity-bypass-windows.exe)\n' "$OS" >&2
    exit 1
    ;;
esac

printf '==> Antigravity Bypass Russia Installer\n'
printf 'Detected OS: %s, Architecture: %s\n' "$OS" "$ARCH"

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -qfsSL "$1" -o "$2" --proto '=https' --connect-timeout 10 --max-time 120
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --timeout=15 --tries=2 -qO "$2" "$1"
  else
    printf 'Error: curl or wget is required to download.\n' >&2
    exit 1
  fi
}

latest_release() {
  local url="$RELEASES/latest" location
  if command -v curl >/dev/null 2>&1; then
    location=$(curl -qfsSI --max-time 15 -o /dev/null -w '%{redirect_url}' "$url") || return 1
  else
    location=$(LC_ALL=C wget --spider --max-redirect=0 --timeout=15 --tries=1 -S "$url" 2>&1 || true)
    location=$(awk 'tolower($1) == "location:" { print $2; exit }' <<< "$location")
  fi
  [[ "$location" == "$RELEASES/tag/"* ]] || return 1
  printf '%s\n' "${location#"$RELEASES/tag/"}"
}

installed_version() {
  local output
  [[ -f "$1" && -x "$1" && ! -L "$1" ]] || return 1
  output=$(ABR_NO_UPDATE_CHECK=1 "$1" --version) || return 1
  [[ "$output" =~ ^antigravity-bypass-russia\ (v[0-9]+\.[0-9]+\.[0-9]+)$ ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}

update_linux() {
  local dir target backup current latest url digest
  if [[ $# -eq 1 && ( "$1" == --help || "$1" == -h ) ]]; then
    printf '%s\n' 'ag-update             Установить последний стабильный релиз' \
                  'ag-update --check     Проверить версию без установки' \
                  'ag-update --rollback  Вернуть предыдущую версию утилиты'
    exit 0
  fi
  if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --check && "$1" != --rollback ) ]]; then
    echo 'ag-update [--check | --rollback]' >&2
    exit 2
  fi
  dir=$(dirname -- "$(readlink -f -- "$0")")
  target="$dir/antigravity-bypass-russia"
  backup="$dir/.antigravity-bypass-russia.previous"
  exec 9<"$0"
  flock -n 9 || { echo 'Обновление уже выполняется.' >&2; exit 1; }
  elevate=()
  if [[ ! -w "$dir" && ${1:-} != --check ]]; then
    [[ "$dir" == /usr/local/bin ]] || { echo "Нет прав на запись в $dir" >&2; exit 1; }
    elevate=(sudo)
  fi
  if [[ ${1:-} == --rollback ]]; then
    [[ -f "$target" && ! -L "$target" ]] || exit 1
    current=$(installed_version "$backup") || { echo 'Нет рабочей резервной копии.' >&2; exit 1; }
    "${elevate[@]}" mv -fT -- "$backup" "$target"
    printf 'Восстановлена версия %s\n' "$current"
    exit 0
  fi
  if ! current=$(installed_version "$target"); then
    echo "Не удалось определить версию $target" >&2
    exit 1
  fi
  if ! latest=$(latest_release) || [[ ! "$latest" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'Не удалось определить последнюю стабильную версию на GitHub.' >&2
    exit 1
  fi
  printf 'Установлена %s · последняя %s\n' "$current" "$latest"
  if [[ $(printf '%s\n' "$current" "$latest" | sort -V | tail -1) == "$current" ]]; then
    echo 'Обновление не требуется.'
    exit 0
  fi
  if [[ ${1:-} == --check ]]; then
    echo 'Для обновления запусти ag-update.'
    exit 0
  fi

  TMP_DIR=$(mktemp -d)
  trap 'rm -rf -- "$TMP_DIR"' EXIT
  url="$RELEASES/download/$latest"
  download "$url/SHA256SUMS.txt" "$TMP_DIR/sums"
  digest=$(awk -v asset="$BIN_NAME" 'NF == 2 && $2 == asset { print $1 }' "$TMP_DIR/sums")
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "Ошибка в SHA256SUMS.txt для $BIN_NAME" >&2; exit 1; }
  download "$url/$BIN_NAME" "$TMP_DIR/new"
  (cd "$TMP_DIR" && printf '%s  new\n' "$digest" | sha256sum --check --status) ||
    { echo 'Не совпадает SHA-256. Обновление отменено.' >&2; exit 1; }
  chmod 755 "$TMP_DIR/new"
  [[ $(installed_version "$TMP_DIR/new") == "$latest" ]] ||
    { echo 'Новая сборка не прошла проверку версии.' >&2; exit 1; }

  STAGE=$("${elevate[@]}" mktemp -d "$dir/.ag-update.XXXXXXXX")
  trap 'rm -rf -- "$TMP_DIR"; "${elevate[@]}" rm -f -- "$STAGE/new" "$STAGE/previous"; "${elevate[@]}" rmdir -- "$STAGE"' EXIT
  "${elevate[@]}" install -m 755 -- "$TMP_DIR/new" "$STAGE/new"
  "${elevate[@]}" install -m 755 -- "$target" "$STAGE/previous"
  "${elevate[@]}" mv -fT -- "$STAGE/previous" "$backup"
  "${elevate[@]}" mv -fT -- "$STAGE/new" "$target"
  printf 'Обновлено до %s. Для отката — ag-update --rollback\n' "$latest"
}

RELEASES="https://github.com/$REPO/releases"
download "$RELEASES/latest/download/$BIN_NAME" "$TMP_DIR/antigravity-bypass-russia"

chmod +x "$TMP_DIR/antigravity-bypass-russia"

# Determine target install directory
if [[ -n "${AG_BYPASS_INSTALL_DIR:-}" ]]; then
  INSTALL_DIR="$AG_BYPASS_INSTALL_DIR"
  USE_SUDO=0
  mkdir -p "$INSTALL_DIR"
elif [[ -w "/usr/local/bin" ]]; then
  INSTALL_DIR="/usr/local/bin"
  USE_SUDO=0
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  INSTALL_DIR="/usr/local/bin"
  USE_SUDO=1
elif [[ "$(id -u)" -eq 0 ]]; then
  INSTALL_DIR="/usr/local/bin"
  USE_SUDO=0
else
  INSTALL_DIR="${HOME}/.local/bin"
  USE_SUDO=0
  mkdir -p "$INSTALL_DIR"
fi

TARGET="${INSTALL_DIR}/antigravity-bypass-russia"
ALIAS_TARGET="${INSTALL_DIR}/ag-bypass"

printf 'Installing to: %s\n' "$TARGET"
if [[ "$USE_SUDO" -eq 1 ]]; then
  sudo cp "$TMP_DIR/antigravity-bypass-russia" "$TARGET"
  sudo chmod 755 "$TARGET"
  sudo ln -sf "$TARGET" "$ALIAS_TARGET"
else
  cp "$TMP_DIR/antigravity-bypass-russia" "$TARGET"
  chmod 755 "$TARGET"
  ln -sf "$TARGET" "$ALIAS_TARGET"
fi

printf '\n\033[32m✔ Antigravity Bypass Russia успешно установлен!\033[0m\n'
printf 'Доступные команды:\n'
printf '  • antigravity-bypass-russia\n'
printf '  • ag-bypass\n'

if [[ "$OS" == Linux ]]; then
  updater="$INSTALL_DIR/ag-update"
  if [[ -L "$updater" || ( -e "$updater" && ! -f "$updater" ) ]] ||
     { [[ -f "$updater" ]] && ! grep -Fxq 'update_linux "$@"' "$updater"; }; then
    printf 'Пропускаю занятый путь %s\n' "$updater" >&2
  else
    {
      printf '#!/bin/bash\nset -euo pipefail\n'
      printf 'RELEASES=%q\nBIN_NAME=%q\n' "$RELEASES" "$BIN_NAME"
      declare -f download latest_release installed_version update_linux
      printf 'update_linux "$@"\n'
    } > "$TMP_DIR/ag-update"
    if [[ "$USE_SUDO" -eq 1 ]]; then
      sudo install -m 755 "$TMP_DIR/ag-update" "$updater"
    else
      install -m 755 "$TMP_DIR/ag-update" "$updater"
    fi
    printf '  • ag-update [--check | --rollback]\n'
  fi
fi
printf '\n'

# Check if INSTALL_DIR is in PATH
if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  printf '\033[33mПредупреждение: %s отсутствует в вашем $PATH.\033[0m\n' "$INSTALL_DIR"
  printf 'Добавьте в ~/.bashrc или ~/.zshrc:\n'
  printf '  export PATH="%s:$PATH"\n\n' "$INSTALL_DIR"
fi

printf 'Для запуска разблокировки выполните:\n'
printf '  ag-bypass\n'
