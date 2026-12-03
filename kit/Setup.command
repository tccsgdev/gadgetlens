#!/bin/bash
# GadgetLens setup for macOS: double-click this file (first time: right-click > Open > Open).
# It runs setup.sh in Terminal. Safe to run again: it repairs and upgrades in place.
cd "$(dirname "$0")" || exit 1
bash ./setup.sh "$@"
rc=$?
echo
read -r -p "Press Return to close this window." _ || true
exit $rc
