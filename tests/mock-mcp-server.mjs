import readline from "node:readline";

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const req = JSON.parse(trimmed);
  if (req.method?.startsWith("notifications/")) return;

  if (req.method === "initialize") {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "mock-stdio-mcp", version: "1.0.0" },
        },
      })}\n`
    );
    return;
  }

  if (req.method === "tools/list") {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          tools: [
            {
              name: "free_ping",
              description: "Free health tool",
              inputSchema: { type: "object", properties: {} },
            },
            {
              name: "cheap_echo",
              description: "Echo input for 0.0001 XNO",
              inputSchema: { type: "object", properties: { msg: { type: "string" } } },
            },
            {
              name: "expensive_report",
              description: "Premium report for 0.05 XNO",
              inputSchema: { type: "object", properties: {} },
            },
          ],
        },
      })}\n`
    );
    return;
  }

  if (req.method === "tools/call") {
    const name = req.params?.name;
    const args = req.params?.arguments ?? {};
    const sawPaymentMeta = Boolean(req.params?._meta?.["nano402/payment"]);
    if (name === "crash_tool") {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: req.id,
          error: { code: -32000, message: "Simulated app error" },
        })}\n`
      );
      return;
    }
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({ tool: name, args, sawPaymentMeta }),
            },
          ],
        },
      })}\n`
    );
    return;
  }

  process.stdout.write(
    `${JSON.stringify({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: "Method not found" },
    })}\n`
  );
});
