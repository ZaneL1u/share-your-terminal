#!/bin/sh
# Trusted local primitive: authenticate downloaded script data before interpretation.
set -eu
PATH=/usr/bin:/bin; export PATH
syt_locale_all_set=${LC_ALL+x}; syt_locale_all_value=${LC_ALL-}
LC_ALL=C; export LC_ALL
[ "$#" -ge 2 ] || exit 1
script=$1; expected=$2; shift 2
case "$expected" in *[!0-9a-f]*|'') exit 1;; esac
[ "${#expected}" -eq 64 ] && [ -f "$script" ] && [ ! -L "$script" ] || exit 1
[ "$(wc -c < "$script")" -le 65536 ] || exit 1
if [ "$(uname -s)" = Darwin ]; then
 actual=$(/usr/bin/shasum -a 256 "$script")
else
 command -v sha256sum >/dev/null 2>&1 || exit 1
 actual=$(sha256sum "$script")
fi
actual=${actual%% *}
[ "$actual" = "$expected" ] || exit 1
if [ "$syt_locale_all_set" = x ]; then LC_ALL=$syt_locale_all_value; export LC_ALL; else unset LC_ALL; fi
exec /bin/sh "$script" "$@"
