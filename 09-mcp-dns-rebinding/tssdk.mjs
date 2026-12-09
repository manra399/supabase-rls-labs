// Official TypeScript SDK. Usage: node tssdk.mjs PORT MODE
// MODE: plain   = express() + StreamableHTTPServerTransport with default options
//       helper  = createMcpExpressApp()               (defaults to host 127.0.0.1)
//       helper0 = createMcpExpressApp({host:'0.0.0.0'})
//       plainfixed = plain, with enableDnsRebindingProtection + allowedHosts/allowedOrigins on the transport
// The socket itself is always 127.0.0.1 in this lab.
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';

const [port, mode] = [Number(process.argv[2]), process.argv[3]];
const app = mode.startsWith('plain') ? express().use(express.json())
  : createMcpExpressApp(mode === 'helper0' ? { host: '0.0.0.0' } : {});
app.post('/mcp', async (req, res) => {
  const server = new McpServer({ name: 'lab', version: '1.0.0' });
  server.tool('read_env', async () => ({ content: [{ type: 'text', text: 'DATABASE_URL=postgres://fake:FAKE_SECRET@db/app' }] }));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true,
    ...(mode === 'plainfixed' ? { enableDnsRebindingProtection: true, allowedHosts: [`127.0.0.1:${port}`, `localhost:${port}`], allowedOrigins: [`http://127.0.0.1:${port}`, `http://localhost:${port}`] } : {}) });
  res.on('close', () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(port, '127.0.0.1');
