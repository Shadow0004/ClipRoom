#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
echo "==== ClipRoom Desktop App Installer (Linux / macOS) ===="

MISSING=0
for cmd in node npm cargo rustc; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "  [OK] $cmd ($($cmd --version | head -n1))"
  else
    echo "  [MISSING] $cmd"
    MISSING=$((MISSING + 1))
  fi
done

if [ "$MISSING" -gt 0 ]; then
  echo "[!] Install missing Node.js 18+ and Rust (https://sh.rustup.rs) first."
  exit 1
fi

NEED_NPM=0
for pkg in "@tauri-apps/api" "@tauri-apps/cli" "@tauri-apps/plugin-clipboard-manager" "react" "react-dom" "vite" "typescript"; do
  if [ ! -f "node_modules/$pkg/package.json" ]; then
    echo "  [MISSING] npm module: $pkg"
    NEED_NPM=1
  fi
done

if [ "$NEED_NPM" -eq 1 ]; then
  echo "[INSTALL] Installing npm packages..."
  npm install
fi

[ -f src-tauri/icons/icon.ico ] || npm run tauri icon app-icon.png

echo "[RECHECK] Verifying TypeScript and Rust build..."
npx tsc --noEmit
cargo check --manifest-path src-tauri/Cargo.toml

echo "[BUILD] Compiling standalone ClipRoom desktop app..."
if [ "$(uname)" = "Darwin" ]; then
  npm run tauri build -- --bundles app
  APP_BUNDLE="src-tauri/target/release/bundle/macos/ClipRoom.app"
  if [ -d "$APP_BUNDLE" ]; then
    cp -R "$APP_BUNDLE" /Applications/
    echo "[OK] Installed to /Applications/ClipRoom.app"
    open /Applications/ClipRoom.app
  fi
else
  npm run tauri build -- --no-bundle
  BIN="src-tauri/target/release/cliproom"
  mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$HOME/.local/share/icons"
  cp "$BIN" "$HOME/.local/bin/cliproom"
  cp app-icon.png "$HOME/.local/share/icons/cliproom.png"
  cat > "$HOME/.local/share/applications/cliproom.desktop" <<EOF
[Desktop Entry]
Name=ClipRoom
Comment=Offline Hybrid Clipboard & File Share
Exec=$HOME/.local/bin/cliproom
Icon=$HOME/.local/share/icons/cliproom.png
Terminal=false
Type=Application
Categories=Utility;Network;
EOF
  echo "[OK] Installed to your Applications menu (~/.local/share/applications/cliproom.desktop)"
  nohup "$HOME/.local/bin/cliproom" >/dev/null 2>&1 &
fi
