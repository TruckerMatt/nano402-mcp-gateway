# @nano402/mcp-gateway

Drop-in **Nano402 (`x402` v2) paywall proxy** for *any* stdio or HTTP MCP server, plus a **policy-capped Nano (XNO) spending wallet MCP server** for AI agents (Claude Desktop, Cursor, Antigravity, or custom loops).

Zero gas, zero API keys, zero accounts—fractions of a cent per tool call with hard prompt-injection spend guardrails.

## 1. Monetize Any MCP Server in 1 Command (`proxy`)

Wrap any existing stdio (`--upstream-cmd`) or HTTP (`--upstream-url`) MCP server behind feeless Nano payments:

```bash
export NANO402_SESSION_SECRET=$(openssl rand -hex 32)

npx @nano402/mcp-gateway proxy \
  --upstream-cmd node \
  --upstream-arg ./my-mcp-server.js \
  --pay-to nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d \
  --price 0.0001 \
  --tool-price deep_research=0.005 \
  --free-tools ping,status \
  --ledger-file ./gateway-ledger.json
```

What you get automatically:
- **Free discovery:** `initialize`, `ping`, `resources/*`, `prompts/*`, and `tools/list` (automatically annotated with `_meta.nano402` pricing metadata).
- **Per-tool pricing & cross-tool replay protection:** Challenges are bound to `POST /mcp#tool:<name>`, so a cheap tool payment can never unlock an expensive tool.
- **2-step prepaid sessions:** `/sessions/topup/intent`, `/sessions/topup`, and `/sessions/balance` for 0ms-latency agent bursts with **automatic refund** if the upstream MCP throws or times out.
- **Hardened security:** `shell: false` spawning, sanitized child env (never leaks `NANO402_SESSION_SECRET` or `NANO_AGENT_SEED`), DNS-rebinding `Host` checks on loopback, atomic `0600` ledger persistence, and 256 KB streaming body caps.

## 2. Give Any AI Agent a Safe Pocket-Change Wallet (`wallet`)

Add the wallet MCP server to your Claude Desktop, Cursor, or Antigravity config (**the LLM never sees your seed phrase or private key**):

```json
{
  "mcpServers": {
    "nano-wallet": {
      "command": "npx",
      "args": [
        "@nano402/mcp-gateway",
        "wallet",
        "--max-per-call", "0.005",
        "--max-per-day", "0.05",
        "--allow-hosts", "api.example.com,mcp.example.com",
        "--ledger-file", "/path/to/agent-spend.json"
      ],
      "env": {
        "NANO_AGENT_SEED": "<64-hex legacy seed or 128-hex BIP39 seed>"
      }
    }
  }
}
```

### Exposed Agent Wallet Tools
- `nano_wallet_info` — public address, balance, receivable, and active caps
- `nano_receive_pending` — pocket pending XNO sends into the wallet
- `nano_send` — send XNO subject to per-call, rolling 24h, and recipient allowlist caps
- `nano_fetch_402` — fetch any allowed HTTP/HTTPS URL and auto-pay `402` challenges within policy
- `nano_call_paid_mcp` — call a tool on any remote `nano402-mcp proxy` server with automatic `402` payment
- `nano_policy_status` — inspect rolling 24h usage, allowlists, and recent payments

### Built-In Prompt-Injection & SSRF Guardrails
- **Hard spend caps:** Atomic mutex + **WAL-persisted pending reservations** (`mode: 0600`) prevent concurrent race bypasses and crash-window overspending.
- **Allowlists:** `--allow-hosts` and `--allow-recipients` restrict where funds can go; add `--dry-run` to simulate payments without broadcasting.
- **Network & origin checks:** Verifies `accepted.network`, `expiresAt`, and `resource.url` origin before signing any block.
- **Strict SSRF protection:** Blocks `file://`, RFC1918 private LANs, `fe80::/10`, `fc00::/7`, IPv4-compatible/NAT64 IPv6, trailing-dot FQDNs, DNS-resolved private IPs, and cloud metadata (`169.254.169.254`) even when `--allow-localhost` is enabled.

## Ecosystem Links

- **Nano402 (HTTP 402 / `x402` v2 middleware):** https://github.com/TruckerMatt/nano402
- **nano-devnet (Local Block-Lattice Simulator):** https://github.com/TruckerMatt/nano-devnet
- **WebNano (Extension, PWA & Android APK):** https://github.com/TruckerMatt/webnano
- **NanoPlace (1000×1000 Feeless Canvas):** https://github.com/TruckerMatt/nano-place

## License

MIT © TruckerMatt
