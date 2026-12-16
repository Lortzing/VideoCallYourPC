#!/bin/zsh
set -eu
cd "$(dirname "$0")"
umask 077
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
if ! command -v node >/dev/null && command -v fnm >/dev/null; then
  eval "$(fnm env --shell zsh)"
  fnm use default
fi
mkdir -p .local
if [[ ! -x .local/menu || Menu.swift -nt .local/menu ]]; then
  swiftc Menu.swift -o .local/menu
fi
exec .local/menu "$(command -v node)"
