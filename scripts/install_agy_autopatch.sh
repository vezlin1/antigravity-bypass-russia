#!/bin/bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"

root="$(cd "$(dirname "$0")/.." && pwd)"
label="local.agypatcher"
bin_dir="$HOME/.local/bin"
agents_dir="$HOME/Library/LaunchAgents"
plist="$agents_dir/$label.plist"
uid="$(id -u)"

if [[ "${1:-}" == "--uninstall" ]]; then
  launchctl bootout "gui/$uid/$label" 2>/dev/null || true
  rm -f "$plist" "$bin_dir/agy-patcher" "$bin_dir/agy-autopatch"
  printf '%s\n' 'Автопатч отключён; резервные копии agy сохранены.'
  exit 0
fi

cargo build --locked --release --manifest-path "$root/Cargo.toml"
mkdir -p "$bin_dir" "$agents_dir" "$HOME/Library/Logs/AgyAutopatch"
cp "$root/target/release/antigravity-bypass-russia" "$bin_dir/agy-patcher"
cp "$root/scripts/agy-autopatch.sh" "$bin_dir/agy-autopatch"
chmod 755 "$bin_dir/agy-patcher" "$bin_dir/agy-autopatch"

cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key>
  <array><string>$bin_dir/agy-autopatch</string></array>
  <key>WatchPaths</key>
  <array><string>$HOME/.local/bin/agy</string></array>
  <key>StartInterval</key><integer>300</integer>
  <key>RunAtLoad</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/AgyAutopatch/launchd.out.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/AgyAutopatch/launchd.err.log</string>
</dict>
</plist>
PLIST
chmod 644 "$plist"
launchctl bootout "gui/$uid/$label" 2>/dev/null || true
launchctl bootstrap "gui/$uid" "$plist"
launchctl kickstart -k "gui/$uid/$label"
printf '%s\n' "Автопатч включён: $label"
