#!/usr/bin/env bash
# GadgetLens one-line installer for macOS and Linux:
#   curl -fsSL https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.sh | bash
# Setup options go after "bash -s --", for example:
#   curl -fsSL https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.sh | bash -s -- --yes --ghidra no
#
# Downloads the newest release zip, checks it against the SHA-256 published with the release, unpacks it
# to a temporary folder and runs its setup.sh, which copies GadgetLens to ~/GadgetLens (no sudo). The
# temporary folder is deleted afterwards. Run it again to upgrade.
#
# To install a specific zip instead (a mirror, an older version, a local file), set GADGETLENS_ZIP to its
# URL or path first; its SHA-256 is then read from the same location + ".sha256".
#
# Everything runs inside main(), so bash has read the whole script before any of it executes.

set -eo pipefail

main() {
  local zip_src="${GADGETLENS_ZIP:-https://github.com/tccsgdev/gadgetlens/releases/latest/download/GadgetLens.zip}"
  case "$(uname -s)" in
    Darwin | Linux) ;;
    *)
      echo "This installer is for macOS and Linux. On Windows, run this in PowerShell:"
      echo "  irm https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.ps1 | iex"
      exit 1
      ;;
  esac

  WORK="$(mktemp -d "${TMPDIR:-/tmp}/gadgetlens.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  local zip="$WORK/GadgetLens.zip"

  echo "Downloading GadgetLens from $zip_src ..."
  fetch "$zip_src" "$zip"
  fetch "$zip_src.sha256" "$zip.sha256"
  local expected actual
  expected="$(cut -d ' ' -f 1 <"$zip.sha256" | tr -d '\r\n' | tr 'A-F' 'a-f')"
  actual="$(sha256_of "$zip" | tr 'A-F' 'a-f')"
  if [ "${#expected}" -ne 64 ] || [ "$expected" != "$actual" ]; then
    echo "SETUP STOPPED: the download does not match its published SHA-256"
    echo "(expected ${expected:-nothing}, got $actual). Nothing was installed."
    exit 1
  fi
  echo "SHA-256 OK ($actual)"

  if command -v unzip >/dev/null 2>&1; then
    unzip -q "$zip" -d "$WORK"
  elif [ "$(uname -s)" = Darwin ]; then
    ditto -x -k "$zip" "$WORK"
  elif command -v bsdtar >/dev/null 2>&1; then
    bsdtar -xf "$zip" -C "$WORK"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m zipfile -e "$zip" "$WORK"
  else
    echo "SETUP STOPPED: GadgetLens needs 'unzip' to unpack the download (Debian/Ubuntu: sudo apt install unzip)."
    exit 1
  fi

  local setup="" candidate
  for candidate in "$WORK"/GadgetLens-*/setup.sh; do
    [ -f "$candidate" ] && setup="$candidate" && break
  done
  if [ -z "$setup" ]; then
    echo "SETUP STOPPED: setup.sh was not found in the downloaded zip."
    exit 1
  fi

  # Setup may ask questions. Piped through "curl | bash", stdin is this script, so answers come from the
  # terminal instead; with no terminal at all, setup needs --yes (it says so if it has to ask).
  local code=0
  if [ -t 0 ]; then
    bash "$setup" "$@" || code=$?
  elif (exec </dev/tty) 2>/dev/null; then
    bash "$setup" "$@" </dev/tty || code=$?
  else
    bash "$setup" "$@" </dev/null || code=$?
  fi
  if [ "$code" -eq 4 ]; then
    echo "Claude will finish connecting the tools (see the message above)."
  fi
  exit "$code"
}

fetch() { # fetch SOURCE DEST: SOURCE is a URL or a local path
  case "$1" in
    http://* | https://*)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
      else
        echo "SETUP STOPPED: GadgetLens needs curl or wget to download."
        exit 1
      fi
      ;;
    *) cp "$1" "$2" ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

main "$@"
