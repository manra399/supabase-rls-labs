#!/usr/bin/env bash
# Lab 09: which local MCP servers answer a DNS-rebinding request?
# Needs: python3 with `pip install mcp uvicorn`, node with `npm i @modelcontextprotocol/sdk express zod`.
# PY and NODE_DIR can point at a venv and a folder holding node_modules.
set -u
cd "$(dirname "$0")"
PY=${PY:-python3}; NODE_DIR=${NODE_DIR:-.}
pids=(); trap 'kill ${pids[@]} 2>/dev/null' EXIT
start() { "$@" >/dev/null 2>&1 & pids+=($!); sleep 1.5; }
echo "Lab 09, $(date -u +'%d %b %Y %H:%M UTC')"
echo "Python SDK: mcp $($PY -c 'import importlib.metadata as m;print(m.version("mcp"))')"
echo "TypeScript SDK: @modelcontextprotocol/sdk $(node -p "require('$NODE_DIR/node_modules/@modelcontextprotocol/sdk/package.json').version")"
echo
echo "A. Hand-rolled server, no checks (127.0.0.1:7101)";            start $PY handrolled.py 7101;          ./probe.sh 7101
echo "B. Hand-rolled server + Host/Origin check (127.0.0.1:7102)";   start $PY handrolled.py 7102 checked;  ./probe.sh 7102
echo "C. Python SDK, streamable_http_app(host='127.0.0.1')";          start $PY pysdk.py 7103 127.0.0.1;     ./probe.sh 7103 /mcp
echo "D. Python SDK, streamable_http_app(host='0.0.0.0')";            start $PY pysdk.py 7104 0.0.0.0;       ./probe.sh 7104 /mcp
cp tssdk.mjs "$NODE_DIR/tssdk.mjs"
echo "E. TypeScript SDK, express() + transport defaults";             start node "$NODE_DIR/tssdk.mjs" 7105 plain;   ./probe.sh 7105
echo "F. TypeScript SDK, createMcpExpressApp()";                      start node "$NODE_DIR/tssdk.mjs" 7106 helper;  ./probe.sh 7106
echo "G. TypeScript SDK, createMcpExpressApp({host:'0.0.0.0'})";      start node "$NODE_DIR/tssdk.mjs" 7107 helper0; ./probe.sh 7107
echo "H. TypeScript SDK, express() + transport enableDnsRebindingProtection, allowedHosts"; start node "$NODE_DIR/tssdk.mjs" 7108 plainfixed; ./probe.sh 7108
