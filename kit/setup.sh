#!/usr/bin/env bash
# GadgetLens setup for macOS and Linux. Safe to run again: it repairs and upgrades in place.
#
#   bash setup.sh                     interactive (asks about Ghidra)
#   bash setup.sh --yes --ghidra no   no questions (what an AI agent uses when it sets this up)
#   bash setup.sh --doctor            only check the install
#   bash setup.sh --uninstall         remove GadgetLens
#   bash setup.sh --help              every option
#
# This script only makes sure a private Python 3.13 exists (it uses yours if you have 3.13,
# otherwise it fetches one with uv into the GadgetLens folder; nothing system-wide, no sudo),
# then hands over to tools/install_unix.py, which does the rest.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="$HOME/GadgetLens"
argv=("$@")
for ((i = 0; i < ${#argv[@]}; i++)); do
  case "${argv[$i]}" in
    --install-dir) INSTALL_DIR="${argv[$((i + 1))]:-$INSTALL_DIR}" ;;
    --install-dir=*) INSTALL_DIR="${argv[$i]#*=}" ;;
  esac
done
mkdir -p "$INSTALL_DIR"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"

if [ ! -f "$SRC/tools/install_unix.py" ]; then
  echo "The setup files are not next to setup.sh. Unzip the WHOLE GadgetLens zip, then run setup.sh from that folder."
  exit 1
fi

# --- pinned uv (only downloaded when no usable Python 3.13 is found) -------------------------
UV_VERSION="0.13.7"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)               UV_TARGET="x86_64-unknown-linux-musl";  UV_SHA256="287491da03f2a785c70fa75b13e1f849918c2f2b5415fe84876b8214eeb792f9" ;;
  Linux-aarch64|Linux-arm64)  UV_TARGET="aarch64-unknown-linux-musl"; UV_SHA256="2d3ec076a0c4c0e8250bb6418c44080828b544f1a3be0b6e46adf9fb6923de45" ;;
  Darwin-x86_64)              UV_TARGET="x86_64-apple-darwin";        UV_SHA256="20c47e4c1f630b8abaff8c291fa9b9aa300fef92c4fbff95adf198b55287cda7" ;;
  Darwin-arm64)               UV_TARGET="aarch64-apple-darwin";       UV_SHA256="81b811b57e4624df7ed3aac148e0359100d9962f3d9dce00aec533dc2e086731" ;;
  *) echo "GadgetLens supports 64-bit macOS and Linux (x86_64 or arm64). This computer is: $(uname -sm)"; exit 1 ;;
esac

good_python() {  # a Python 3.13 that can build venvs
  [ -n "$1" ] && [ -x "$1" ] && "$1" -I -c 'import sys, venv, ensurepip; sys.exit(sys.version_info[:2] != (3, 13))' >/dev/null 2>&1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

download() {  # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --retry-delay 5 -sS -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    echo "Neither curl nor wget is installed. Install one (Debian/Ubuntu: sudo apt install curl), then run setup.sh again."
    exit 1
  fi
}

PY=""
export UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/python" UV_CACHE_DIR="$INSTALL_DIR/cache/uv-cache" UV_PYTHON_INSTALL_BIN=0 UV_NO_CONFIG=1
# One GadgetLens fetched on an earlier run. The first match is uv's stable "cpython-3.13-..." link, the
# same path `uv python find` gave last time, so the tool environments aren't rebuilt for nothing.
for c in "$INSTALL_DIR"/python/cpython-3.13*/bin/python3.13; do
  if good_python "$c"; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  candidates="python3.13"
  # On a Mac, /usr/bin/python3 is a stub that pops up an Xcode install dialog: never call it.
  [ "$(uname -s)" = "Linux" ] && candidates="$candidates python3"
  for c in $candidates; do
    p="$(command -v "$c" 2>/dev/null || true)"
    if good_python "$p"; then PY="$p"; break; fi
  done
fi
if [ -z "$PY" ]; then
  echo "== Getting a private Python 3.13 for GadgetLens (uv $UV_VERSION, about 40 MB; nothing system-wide)"
  UV_DIR="$INSTALL_DIR/cache/uv"
  mkdir -p "$UV_DIR"
  tgz="$UV_DIR/uv-$UV_TARGET.tar.gz"
  if [ ! -f "$tgz" ] || [ "$(sha256_of "$tgz")" != "$UV_SHA256" ]; then
    download "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$UV_TARGET.tar.gz" "$tgz"
  fi
  if [ "$(sha256_of "$tgz")" != "$UV_SHA256" ]; then
    rm -f "$tgz"
    echo "SETUP STOPPED: the uv download does not match its published SHA-256 fingerprint. It was deleted; try again later."
    exit 1
  fi
  tar -xzf "$tgz" -C "$UV_DIR"
  UV="$UV_DIR/uv-$UV_TARGET/uv"
  "$UV" python install 3.13 --no-bin >/dev/null 2>&1 || "$UV" python install 3.13
  PY="$("$UV" python find 3.13 --managed-python 2>/dev/null || true)"
  if ! good_python "$PY"; then
    echo "SETUP STOPPED: could not set up Python 3.13 (got: ${PY:-nothing}). Check the internet connection and run setup.sh again."
    exit 1
  fi
fi

exec "$PY" -I "$SRC/tools/install_unix.py" --python "$PY" "$@"
