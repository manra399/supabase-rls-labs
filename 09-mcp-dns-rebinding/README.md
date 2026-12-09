# Lab 09: does your local MCP server answer a DNS-rebinding request?

A web page you open can rename its own domain to 127.0.0.1 (DNS rebinding) and then call a server on your laptop as if it were the same site. If that server is an MCP server with tools that read files, env vars or a database, the page gets the result. Dark Reading reported on 8 Dec 2026 that Pluto Security found more than 100 flaws in widely used MCP servers, with DNS rebinding the most common.

This lab starts eight small MCP servers on 127.0.0.1 and sends each two requests:

- **normal**: what Claude Code or Cursor sends (`Host: localhost:PORT`, no `Origin`)
- **rebind**: what a browser sends after the rebind (`Host` and `Origin` are the attacker's name)

Each server has one tool, `read_env`, that returns a fake `DATABASE_URL`. We did not run a rebinding DNS server: the second request carries the exact headers a rebound browser page sends, which is what the server sees.

## Result (9 Dec 2026, mcp 2.3.0, @modelcontextprotocol/sdk 1.32.2)

| Server | rebind request |
|---|---|
| A. Hand-rolled, no checks | 200, secret returned |
| B. Hand-rolled + Host/Origin allowlist | 421, blocked |
| C. Python SDK `streamable_http_app(host="127.0.0.1")` (default) | 421, blocked |
| D. Python SDK `streamable_http_app(host="0.0.0.0")` | 200, secret returned |
| E. TypeScript SDK `express()` + `StreamableHTTPServerTransport` defaults | 200, secret returned |
| F. TypeScript SDK `createMcpExpressApp()` (default host) | 403, blocked |
| G. TypeScript SDK `createMcpExpressApp({ host: "0.0.0.0" })` | 200, secret returned (prints a warning) |
| H. TypeScript SDK `express()` + transport `enableDnsRebindingProtection` + `allowedHosts` | 403, blocked |

Full output: [lab-output.txt](lab-output.txt).

The pattern: both official SDKs protect you only when they know you are on localhost. Tell them `0.0.0.0` (common in Docker and tutorials) or build the Express app yourself, and the check is off. A hand-rolled server has none unless you write it.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install mcp uvicorn
mkdir -p node && (cd node && npm init -y >/dev/null && npm i @modelcontextprotocol/sdk express zod)
PY=.venv/bin/python NODE_DIR=node ./lab.sh
```

Everything binds to 127.0.0.1. The "secret" is a fake string.

Guide: https://patchlabs.dev/learn/mcp-server-dns-rebinding
