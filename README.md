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
- **Free discovery:** `initialize`, `ping`, listing and reading resources and prompts, `completion/complete`, and `tools/list` (automatically annotated with `_meta.nano402` pricing metadata).
- **Per-tool pricing & cross-tool replay protection:** Challenges are bound to `POST /mcp#tool:<name>`, so a cheap tool payment can never unlock an expensive tool.
- **2-step prepaid sessions:** `/sessions/topup/intent`, `/sessions/topup`, and `/sessions/balance` for 0ms-latency agent bursts and `/sessions/renew` for recently expired tokens.
- **Failed calls are handled safely:** see [below](#when-a-paid-call-fails).
- **Hardened security:** `shell: false` spawning, sanitized child env (never leaks `NANO402_SESSION_SECRET` or `NANO_AGENT_SEED`), DNS-rebinding `Host` checks on loopback, atomic `0600` ledger persistence, and 256 KB streaming body caps.

### Behind a reverse proxy

Set `--public-url https://mcp.example.com` (with or without `/mcp`). It is used in the invoices and is the only non-local `Host` that is accepted. Without it, clients refuse to pay, because the invoice names another address than the one they called. If the proxy sets `X-Forwarded-For`, add `--trust-proxy` so that the rate limit applies per client.

### Payments

- **Give each gateway its own session secret.** Invoices also carry a name, `--audience` (default: the `--public-url`), and are accepted only by a gateway with the same name. Set it if there is no public URL, or if that may change. An old secret that is an example or shorter than 16 characters is refused; replacing it makes all session tokens invalid, so let customers use up their balances first.
- **Use a separate Nano address for each service.** Invoice amounts carry a random raw offset that ties a payment to its invoice, but only a separate address rules out that two services see the same payment.
- **Invoices use the exact raw amount.** Wallets that round to 6 decimals cannot pay them. The former `--invoice-mode wallet` was removed, because strangers could guess its amounts and claim other people's payments.
- **Several RPC nodes must agree.** With more than one `--rpc-url`, two of them must return the same confirmed block (`--min-agreement`). Until then the caller gets `503` with `Retry-After` and sends the same proof again. With a single node you trust that node about confirmation and time; destination and amount are always checked against the block hashes. Payments that directly follow an old "legacy" block are refused.

### When a paid call fails

| What happened | HTTP | Payment |
|---|---|---|
| The tool certainly did not run (server not running, connection refused, HTTP 3xx/4xx) | 502, `outcome: "not_executed"` | Session money is returned; a single payment works once more with the same `PAYMENT-SIGNATURE` |
| The server refused the request (JSON-RPC errors -32700, -32600, -32601, -32602) | 200 or 502 | Same as above |
| It may have run (timeout, crash, lost connection, HTTP 5xx) | 504, `outcome: "unknown"` | Charged; not refunded and not run again |
| The tool ran and reported an error | 200 | Charged |

If the gateway itself is killed during a call, that payment counts as used.

A tool may run for 30 seconds (`--tool-timeout <seconds>`). Clients have to wait longer than that, or they lose results that they paid for. The wallet below waits 90 seconds (`--request-timeout`), so raise both if your tools need more time.

### Sessions

Tokens last 24 hours. For 30 days after that, `POST /sessions/renew` with the old token gives a new one for the same balance. `ledger.revokeSession(sessionId)` blocks a session for good; a changed `NANO402_SESSION_SECRET` invalidates all of them.

### Other limits

- Unpaid requests are limited to 120 per minute and client address (`--rate-limit`, 0 = off). The counters are in memory.
- All callers share one connection to the MCP server. Methods that could disturb others, such as `notifications/cancelled`, `logging/setLevel` or subscriptions, are refused, and messages from the server to the client are not passed on.
- A ledger file belongs to one process. A second one, or a damaged file, is refused at startup. The lock that a crashed process or a removed container leaves behind is taken over after 15 seconds without a sign of life. A process that was suspended for longer and replaced meanwhile refuses to write and has to be restarted. Without `--ledger-file`, balances and used payments are lost on restart.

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

Codes in failed results:

| `code` | Meaning |
|---|---|
| `PAYMENT_UNKNOWN` | It is not clear whether the payment was made. Repeat the same call; it does not pay again |
| `RESULT_LOST` | The paid call most likely ran, but its answer did not arrive. Repeating it pays again |
| `DUPLICATE_BLOCK` | The nodes show an old state of the wallet, in which this payment would be the block of an earlier one that was made. Nothing was sent; try again in a moment |
| `WALLET_BUSY` | No node says what became of an earlier block, or the nodes contradict each other about it. Nothing was sent; repeat the call when the RPC nodes answer again. Contradictions end by themselves 24 hours after the earlier block was signed, except when the call repeats an unknown payment that is older than that: then the nodes have to agree first |
| `INSUFFICIENT_BALANCE` | The balance is too low. With `earlierTxHash`, an earlier payment that is not confirmed yet needs part of it. Nothing was sent |

**Repeat or new payment?** A `nano_send` with the same recipient and amount as an earlier one is a *repeat* if the earlier call ended with `PAYMENT_UNKNOWN`: it goes on with that payment and answers `repeated: true`. It is a *new payment* if the earlier one was reported as `sent: true`, or if it was signed over 24 hours ago and the nodes do not have it. After 24 hours the wallet only looks the old payment up, however long ago it was; if the nodes do not answer or contradict each other, it sends nothing (`WALLET_BUSY`). For this, a payment with an unknown outcome stays in the ledger file until its call is repeated or it is released: none is dropped by age, and with 1000 of them the wallet refuses new `nano_send` payments instead of forgetting one.

After `sent: true, confirmed: false`, do not repeat the call to confirm the payment, because that pays again. Check `nano_policy_status` or look up the hash.

Further fields in results: `confirmed: false` when only one RPC node says that it has the payment; `alsoOffered` for earlier payments that this call gave to the nodes again (see below); `notSent` for earlier payments that had been reported with `confirmed: false` but turned out not to be made; `replacedNote` when the block of an earlier payment that was never made now pays for this call.

### Built-In Prompt-Injection & SSRF Guardrails
- **Hard spend caps:** Atomic mutex + **WAL-persisted pending reservations** (`mode: 0600`) prevent concurrent race bypasses and crash-window overspending.
- **A signed payment always counts:** once a signed block has been given to any RPC node, its amount counts towards the caps for 24 hours after it was last offered, even if every node says it refused the block. Nodes can be wrong or lie, and whoever has the block can publish it.
- **One call makes at most one new payment:** it may also give earlier payments to the nodes again that had already been reported as sent, and names them in `alsoOffered` (see below). Apart from that, a payment is given to the nodes only for the call that asked for it, or for a repeat of that call. If its outcome is unclear, the error has the code `PAYMENT_UNKNOWN` and the `txHash`, and the same call offers the identical block again. This ends for good when its invoice has expired, when another block has its place, when the wallet has given it up, or 24 hours after it was signed. With `--ledger-file` all of this also holds after a restart, and payments whose result never arrived are used by the next call.
- **An unclear payment does not lock the wallet:** a different payment is signed for the same place in the account, so at most one of the two can be confirmed; both count. A new payment with the same recipient and amount would be the very same block, so it takes that block over: the earlier payment gives it up in the same write to the ledger file, and it counts once. (Until then both are reserved, so the cap needs room for both.) If the earlier payment turns out to be made, the new one gets a block of its own.
- **One node's word is not enough:** with two or more `--rpc-url`, a payment counts as made when two nodes have it, or when one has it and the others do not answer (`confirmed: false`). Before the next payment the wallet looks such blocks up again. If a node does not have them, they are given to the nodes once more together with the next block, which is built on them, but not later than 24 hours after they were signed; the answer lists them under `alsoOffered`. If the nodes have another chain, the wallet goes on from that one and lists the lost payments under `notSent`.
- **One block is one payment:** a hash that was reported as sent is not reported for another payment while the earlier one can still be made.
- **Nodes are not trusted with the balance:** balance and representative come from the wallet's own last block, checked by hash and signature. Epoch (network upgrade) blocks are accepted only from the main network's epoch signers and if they change nothing. Library users on a test network set `epochSigners`.
- **Allowlists:** `--allow-hosts` and `--allow-recipients` restrict where funds can go; add `--dry-run` to simulate payments without broadcasting.
- **Network & origin checks:** Verifies `accepted.network`, `expiresAt`, and `resource.url` origin before signing any block.
- **Strict SSRF protection:** Blocks `file://`, RFC1918 private LANs, `fe80::/10`, `fec0::/10`, `fc00::/7`, IPv4-compatible/IPv4-translated/NAT64 IPv6, trailing-dot FQDNs, DNS-resolved private IPs, and cloud metadata (`169.254.169.254`) even when `--allow-localhost` is enabled.

### If a payment stays unresolved

`nano_policy_status` lists payments that were signed but not proven; `givenUp: true` means that the wallet never offers the block again. They stop counting 24 hours after they were last offered (`countsTowardsCap: false`); a `nano_send` stays listed after that until its call is repeated. To stop counting one earlier, stop the wallet and run:

```bash
npx @nano402/mcp-gateway release-payment --ledger-file /path/to/agent-spend.json --hash <hash> --force
```

A payment that was made cannot be released. If a single node said so and you know that it was wrong, add `--unconfirmed`.

**Warning:** if someone publishes that block afterwards, the wallet has spent more than its caps allow. The agent has no tool for this.

### Wallet limits

- The caps are kept per ledger file. Without `--ledger-file` they, and the memory of unresolved payments, start over on restart. Two wallets with the same seed do not know about each other's spending.
- A tight cap can refuse a payment that is identical to a lost one for up to about 48 hours, because both amounts are reserved for a moment and the lost one counts until 24 hours after it was last offered.
- A node that kept an old block could still publish it after 24 hours, when it no longer counts, as long as no other block has its place.
- A node that lies can delay payments, or hide incoming ones. If it is the only one, it can also make the wallet report the same hash for two payments, or pay again for a payment that was made. Use two or more independent `--rpc-url` nodes.
- An old account whose last block is a "legacy" block (or an epoch block directly after one) cannot be verified and is refused. Make one ordinary transaction with another wallet first.
- The wallet waits up to 90 seconds for each HTTP response (`--request-timeout <seconds>`). Programs that run MCP servers often have a time limit of their own for tool calls; set that one higher still.
- Responses over 1 MB are cut off and marked `truncated`.

## Ecosystem Links

- **Nano402 (HTTP 402 / `x402` v2 middleware):** https://github.com/TruckerMatt/nano402
- **nano-devnet (Local Block-Lattice Simulator):** https://github.com/TruckerMatt/nano-devnet
- **WebNano (Extension, PWA & Android APK):** https://github.com/TruckerMatt/webnano
- **NanoPlace (1000×1000 Feeless Canvas):** https://github.com/TruckerMatt/nano-place

## License

MIT © TruckerMatt
