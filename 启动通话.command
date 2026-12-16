#!/bin/zsh
set -eu
cd "$(dirname "$0")"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
if ! command -v node >/dev/null && command -v fnm >/dev/null; then
  eval "$(fnm env --shell zsh)"
  fnm use default
fi
exec node server.js
