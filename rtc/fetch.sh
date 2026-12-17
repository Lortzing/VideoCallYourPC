#!/bin/bash
# Optional N04 research dependencies. Only verified files are promoted.
set -euo pipefail
cd "$(dirname "$0")/.."
version=150.7871.10
out=.local/rtc
mkdir -p "$out/$version"
cd "$out"
fetch() {
  local file=$1 bytes=$2 sha=$3 url=$4
  if [[ -e "$version/$file" ]]; then
    printf '%s  %s\n' "$sha" "$version/$file" | shasum -a 256 -c -
    return
  fi
  if [[ ! -e "$file" || $(wc -c < "$file") -lt $bytes ]]; then
    # Start a fresh curl process on retries. Built-in --retry can truncate
    # the output back to the offset from the first attempt on a timeout.
    local attempt status
    for attempt in 1 2 3; do
      if curl --http1.1 --proto '=https' --fail --show-error --silent --location --continue-at - \
          --connect-timeout 25 --max-time "${RTC_FETCH_SECONDS:-900}" --output "$file" "$url"; then
        break
      else
        status=$?
      fi
      case "$status" in
        6|7|18|28|56|92) [[ $attempt -lt 3 ]] || return "$status" ;;
        *) return "$status" ;;
      esac
      sleep 3
    done
  fi
  printf '%s  %s\n' "$sha" "$file" | shasum -a 256 -c -
  unzip -tq "$file"
  mv "$file" "$version/"
}
case "${1:-all}" in
  all|android|apple) ;;
  *) echo 'Usage: rtc/fetch.sh [android|apple|all]' >&2; exit 2 ;;
esac
if [[ ${1:-all} != apple ]]; then
  fetch maven.aar 49295056 a7fce0bd117e52e7dcf5f89a8a706ff4b7c03fb54f496fb404a03f87b215e343 \
    "https://repo.maven.apache.org/maven2/io/github/webrtc-sdk/android/$version/android-$version.aar"
fi
if [[ ${1:-all} != android ]]; then
  fetch WebRTC.zip 687249916 932388d130d5ff97adcee4a03f217a66f5ed24826d498e41bf4f45875e3bd572 \
    "https://github.com/webrtc-sdk/Specs/releases/download/$version/WebRTC.xcframework.zip"
fi
