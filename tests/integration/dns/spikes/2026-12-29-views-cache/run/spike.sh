#!/bin/bash
# Views-cache spike: restart both daemons fresh, run one query ordering.
# va = 127.0.0.1 (has an RPZ blocking blocked.test), vb = ::1 (no RPZ).
set -u
cd "$(dirname "$0")"
[ -f resolver.pid ] && kill "$(cat resolver.pid)" 2>/dev/null
[ -f upstream.pid ] && kill "$(cat upstream.pid)" 2>/dev/null
sleep 1
# Render the templates: the daemons cannot run from a checkout directory that
# may disappear, and checkconf refuses a chdir into a literal RUNDIR.
for conf in upstream resolver; do
  sed -e "s#RUNDIR#$PWD#g" "$conf.conf" > "$conf.rendered"
  unbound-checkconf "$conf.rendered" >/dev/null
done
rm -f resolver.log upstream.log
unbound -d -c upstream.rendered >/dev/null 2>&1 &
sleep 1
unbound -d -c resolver.rendered >/dev/null 2>&1 &
sleep 1

q() {  # $1 = address, $2 = name
  local out status answer
  out=$(dig @"$1" -p 5399 "$2" A +time=2 +tries=1 +noall +comments +answer 2>/dev/null)
  status=$(printf '%s\n' "$out" | sed -n 's/.*, status: \([A-Z]*\),.*/\1/p' | head -1)
  answer=$(printf '%s\n' "$out" | awk '/IN[[:space:]]+A[[:space:]]/{print $NF; exit}')
  printf '%-11s %-16s %-9s %s\n' "$1" "$2" "${status:-TIMEOUT}" "${answer:--}"
}

echo "ordering: $1"
case "$1" in
  A-first)
    q 127.0.0.1 blocked.test;   q ::1 blocked.test
    q 127.0.0.1 unblocked.test; q ::1 unblocked.test ;;
  B-first)
    q ::1 unblocked.test; q ::1 blocked.test
    q 127.0.0.1 blocked.test; q 127.0.0.1 unblocked.test ;;
esac
echo "queries the upstream saw:"
grep 'info: 127.0.0.1' upstream.log | awk '{print $4}' | sort | uniq -c
