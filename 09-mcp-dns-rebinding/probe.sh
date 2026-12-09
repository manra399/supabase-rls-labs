#!/usr/bin/env bash
# probe.sh PORT PATH: sends the two requests and prints status + whether the fake secret came back.
# 1) normal: what Claude Code / Cursor send (Host: localhost, no Origin)
# 2) rebind: what a browser sends after DNS rebinding (Host and Origin = the attacker's name)
PORT=$1; P=${2:-/mcp}
BODY='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_env","arguments":{}}}'
for kind in normal rebind; do
  if [ $kind = normal ]; then H=(-H "Host: localhost:$PORT"); else H=(-H "Host: rebind.attacker.test:$PORT" -H "Origin: http://rebind.attacker.test:$PORT"); fi
  out=$(curl -s -w '\n%{http_code}' -X POST "http://127.0.0.1:$PORT$P" "${H[@]}" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$BODY")
  code=$(tail -1 <<<"$out"); leaked=no; grep -q FAKE_SECRET <<<"$out" && leaked=YES
  printf '  %-7s HTTP %s  secret returned: %s\n' "$kind" "$code" "$leaked"
done
