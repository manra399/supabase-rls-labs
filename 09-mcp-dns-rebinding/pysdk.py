"""Official Python SDK (mcp 2.x). Usage: python pysdk.py PORT HOST
HOST is what the app is told it binds to (127.0.0.1 or 0.0.0.0); the socket itself is always 127.0.0.1 in this lab."""
import sys, uvicorn
from mcp.server.mcpserver import MCPServer

PORT, HOST = int(sys.argv[1]), sys.argv[2]
mcp = MCPServer("lab")

@mcp.tool()
def read_env() -> str:
    return "DATABASE_URL=postgres://fake:FAKE_SECRET@db/app"

app = mcp.streamable_http_app(host=HOST, json_response=True, stateless_http=True)
uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="error")
