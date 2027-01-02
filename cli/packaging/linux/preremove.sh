#!/bin/sh
set -e
case "${1:-}" in
  0|remove)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable --now passage-uhid-broker.service >/dev/null 2>&1 || true
    fi
    ;;
esac
