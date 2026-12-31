import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { isPlaceholderSecret } from "./nano402/session";
import { rawToXno, type NanoNetwork } from "./nano402/x402";
import { createMcpPaywallServer, PLACEHOLDER_SECRET_ERROR } from "./paywall-server";
import { AgentSpendPolicy } from "./policy";
import { NanoAgentSigner } from "./signer";
import { HttpMcpUpstream, StdioMcpUpstream } from "./upstream";
import { AgentWalletMcpServer } from "./wallet-mcp";

const VERSION = "0.1.0";
const DEFAULT_RPC_URL =
  "https://rainstorm.city/api,https://app.natrium.io/api,https://rpc.nano.to";

function printHelp(): void {
  console.error(`
nano402-mcp v${VERSION} — Nano402 MCP Paywall Proxy & AI Agent Spending Wallet

USAGE:
  nano402-mcp proxy [options]    Wrap any stdio or HTTP MCP server behind feeless XNO payments
  nano402-mcp wallet [options]   Run a policy-capped Nano spending wallet MCP server over stdio

  nano402-mcp release-payment --ledger-file <path> --hash <hash> --force [--unconfirmed]
                                 Stop counting a signed but unproven wallet payment (dangerous).
                                 --unconfirmed: also one that a single node reported as made

PROXY OPTIONS:
  --upstream-cmd <bin>       Upstream stdio MCP binary (spawned with shell: false)
  --upstream-arg <arg>       Repeatable argument for --upstream-cmd
  --upstream-url <url>       Upstream HTTP MCP endpoint URL
  --pay-to <nano_addr>       Merchant Nano address (required)
  --price <xno>              Default price per tool call (default: 0.0001)
  --tool-price <name=xno>    Repeatable per-tool price override
  --free-tools <a,b>         Comma-separated list of free tools
  --rpc-url <urls>           Comma-separated Nano RPC URL(s)
  --min-agreement <n>        RPC nodes that must confirm a payment (default: 2 when several are set)
  --ws-url <url>             Optional Nano WebSocket URL advertised in 402s
  --network <id>             nano:mainnet (default) | nano:test | nano:beta
  --port <n>                 Listen port (default: 4020)
  --host <addr>              Listen host (default: 127.0.0.1)
  --public-url <url>         Public address of this proxy, e.g. https://mcp.example.com (required
                             behind a reverse proxy; used in 402 responses and the Host check)
  --rate-limit <n>           Unpaid requests per minute and client address (default: 120, 0 = off)
  --trust-proxy              Take the client address from the last X-Forwarded-For entry
  --session-secret <hex>     Or set NANO402_SESSION_SECRET env var
  --ledger-file <path>       Persist sessions & claimed blocks across restarts
  --cors <origin>            Explicit Access-Control-Allow-Origin
  --audience <name>          Fixed name of this gateway (default: the public URL). Invoices are
                             only accepted by the gateway that issued them
  --tool-timeout <s>         Longest run time of a tool call (default: 30). Wallets must wait
                             longer than this, see --request-timeout

WALLET OPTIONS (reads NANO_AGENT_SEED from env — NEVER passed on CLI!):
  --rpc-url <urls>           Comma-separated Nano RPC URL(s)
  --work-url <url>           Optional PoW work_generate URL
  --max-per-call <xno>       Max spend per call (default: 0.01)
  --max-per-day <xno>        Rolling 24h max spend (default: 0.1)
  --allow-hosts <a,b>        Comma-separated allowed target hostnames
  --allow-recipients <a,b>   Comma-separated allowed nano_ recipient addresses
  --allow-localhost          Permit loopback URLs (still blocks 169.254.169.254 & LAN)
  --dev-pow                  Fallback to lightweight local dev PoW (for nano-devnet)
  --dry-run                  Simulate payments without broadcasting blocks
  --ledger-file <path>       Persist rolling 24h spend log across restarts
  --request-timeout <s>      Longest wait for one HTTP response (default: 90). Keep it well above
                             the --tool-timeout of the gateways you call
`);
}

function parseFlagValue(argv: string[], i: number): { key: string; val: string; nextIdx: number } {
  const raw = argv[i];
  const eq = raw.indexOf("=");
  if (eq >= 0) {
    const key = raw.slice(0, eq);
    const val = raw.slice(eq + 1);
    if (!val) throw new Error(`Missing value for ${key}`);
    return { key, val, nextIdx: i };
  }
  const val = argv[i + 1];
  if (val === undefined || val === "") throw new Error(`Missing value for ${raw}`);
  return { key: raw, val, nextIdx: i + 1 };
}

function parseCount(key: string, val: string): number {
  if (!/^\d{1,9}$/.test(val)) throw new Error(`${key} must be a whole number`);
  return Number(val);
}

function parseSeconds(key: string, val: string): number {
  const seconds = parseCount(key, val);
  if (seconds < 1 || seconds > 86_400) throw new Error(`${key} must be 1 to 86400 seconds`);
  return seconds * 1000;
}

async function runProxy(argv: string[]): Promise<void> {
  let upstreamCmd: string | undefined;
  const upstreamArgs: string[] = [];
  let upstreamUrl: string | undefined;
  let payTo = "";
  let defaultPriceXno = "0.0001";
  const toolPrices: Record<string, string> = {};
  const freeTools: string[] = [];
  let rpcUrl = DEFAULT_RPC_URL;
  let wsUrl: string | undefined;
  let network: NanoNetwork = "nano:mainnet";
  let port = 4020;
  let host = "127.0.0.1";
  let publicUrl: string | undefined;
  let audience: string | undefined;
  let sessionSecret = process.env.NANO402_SESSION_SECRET;
  delete process.env.NANO402_SESSION_SECRET;
  let ledgerFile: string | undefined;
  let corsOrigin: string | undefined;
  let minAgreement: number | undefined;
  let rateLimitPerMinute: number | undefined;
  let trustProxy = false;
  let timeoutMs: number | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return;
    }
    if (arg === "--trust-proxy") {
      trustProxy = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlagValue(argv, i);
    i = nextIdx;
    switch (key) {
      case "--upstream-cmd":
        upstreamCmd = val;
        break;
      case "--upstream-arg":
        upstreamArgs.push(val);
        break;
      case "--upstream-url":
        upstreamUrl = val;
        break;
      case "--pay-to":
        payTo = val;
        break;
      case "--price":
        defaultPriceXno = val;
        break;
      case "--tool-price": {
        const eq = val.indexOf("=");
        if (eq <= 0 || eq === val.length - 1) {
          throw new Error("--tool-price must be in format toolName=0.001");
        }
        toolPrices[val.slice(0, eq)] = val.slice(eq + 1);
        break;
      }
      case "--free-tools":
        freeTools.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
        break;
      case "--rpc-url":
        rpcUrl = val;
        break;
      case "--min-agreement":
        minAgreement = parseCount(key, val);
        break;
      case "--rate-limit":
        rateLimitPerMinute = parseCount(key, val);
        break;
      case "--tool-timeout":
        timeoutMs = parseSeconds(key, val);
        break;
      case "--ws-url":
        wsUrl = val;
        break;
      case "--network":
        if (val !== "nano:mainnet" && val !== "nano:test" && val !== "nano:beta") {
          throw new Error("--network must be nano:mainnet, nano:test, or nano:beta");
        }
        network = val;
        break;
      case "--port": {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 0 || n > 65535) {
          throw new Error("--port must be an integer 0..65535");
        }
        port = n;
        break;
      }
      case "--host":
        host = val;
        break;
      case "--public-url":
        publicUrl = val;
        break;
      case "--audience":
        audience = val;
        break;
      case "--session-secret":
        console.error(
          "[nano402-mcp] Warning: passing --session-secret on CLI may expose it in process listings; prefer NANO402_SESSION_SECRET env var."
        );
        sessionSecret = val;
        break;
      case "--ledger-file":
        ledgerFile = val;
        break;
      case "--invoice-mode":
        if (val === "wallet") {
          throw new Error(
            "--invoice-mode wallet was removed: its amounts could be guessed, so a stranger could use someone else's payment. Invoices always use raw amounts now."
          );
        }
        if (val !== "raw") throw new Error("--invoice-mode only supports raw");
        break;
      case "--cors":
        corsOrigin = val;
        break;
      default:
        throw new Error(`Unknown proxy option: ${key}`);
    }
  }

  if (!payTo) throw new Error("--pay-to <nano_address> is required");
  if ((upstreamCmd && upstreamUrl) || (!upstreamCmd && !upstreamUrl)) {
    throw new Error("Specify exactly one of --upstream-cmd or --upstream-url");
  }
  if (!sessionSecret) {
    sessionSecret = randomBytes(32).toString("hex");
    console.error("[nano402-mcp] Generated ephemeral SESSION_SECRET (set NANO402_SESSION_SECRET for restarts).");
  }

  if (isPlaceholderSecret(sessionSecret)) throw new Error(PLACEHOLDER_SECRET_ERROR);

  const upstream = upstreamCmd
    ? new StdioMcpUpstream({ command: upstreamCmd, args: upstreamArgs, timeoutMs })
    : new HttpMcpUpstream({ url: upstreamUrl!, timeoutMs });

  if (!ledgerFile) {
    console.error("[nano402-mcp] Warning: running without --ledger-file; sessions and replay markers reset on restart.");
  }

  const server = await createMcpPaywallServer({
    upstream,
    payTo,
    defaultPriceXno,
    toolPrices,
    freeTools,
    rpcUrl,
    wsUrl,
    network,
    sessionSecret,
    ledgerFile,
    host,
    port,
    publicUrl,
    audience,
    corsOrigin,
    minAgreement,
    rateLimitPerMinute,
    trustProxy,
  });

  console.error(`[nano402-mcp] Paywall proxy listening on ${server.mcpUrl}`);
  console.error(`[nano402-mcp] Merchant: ${server.payTo} | Default: ${defaultPriceXno} XNO | Network: ${server.network}`);

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    try {
      await server.close();
    } finally {
      process.exit(0);
    }
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

function runWallet(argv: string[]): void {
  let rpcUrl = DEFAULT_RPC_URL;
  let workUrl: string | undefined;
  let maxPerCallXno = "0.01";
  let maxPerDayXno = "0.1";
  let allowedHosts: string[] = [];
  let allowedRecipients: string[] = [];
  let allowLocalhost = false;
  let devPow = false;
  let dryRun = false;
  let ledgerFile: string | undefined;
  let timeoutMs: number | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return;
    }
    if (arg === "--allow-localhost") {
      allowLocalhost = true;
      continue;
    }
    if (arg === "--dev-pow") {
      devPow = true;
      continue;
    }
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlagValue(argv, i);
    i = nextIdx;
    switch (key) {
      case "--rpc-url":
        rpcUrl = val;
        break;
      case "--request-timeout":
        timeoutMs = parseSeconds(key, val);
        break;
      case "--work-url":
        workUrl = val;
        break;
      case "--max-per-call":
        maxPerCallXno = val;
        break;
      case "--max-per-day":
        maxPerDayXno = val;
        break;
      case "--allow-hosts":
        allowedHosts = val.split(",").map((s) => s.trim()).filter(Boolean);
        break;
      case "--allow-recipients":
        allowedRecipients = val.split(",").map((s) => s.trim()).filter(Boolean);
        break;
      case "--ledger-file":
        ledgerFile = val;
        break;
      default:
        throw new Error(`Unknown wallet option: ${key}`);
    }
  }

  const seed = process.env.NANO_AGENT_SEED;
  delete process.env.NANO_AGENT_SEED;
  if (!seed) {
    throw new Error(
      "Missing NANO_AGENT_SEED environment variable (64-hex legacy seed or 128-hex BIP39 seed)"
    );
  }

  const signer = new NanoAgentSigner({ seed, rpcUrl, workUrl, devPow });
  const policy = new AgentSpendPolicy({
    maxPerCallXno,
    maxPerDayXno,
    allowedHosts,
    allowedRecipients,
    allowLocalhost,
    dryRun,
    ledgerFile,
  });

  if (!dryRun && (allowedHosts.length === 0 || allowedRecipients.length === 0)) {
    console.error(
      "[nano402-mcp] Warning: running with open host/recipient allowlists. Set --allow-hosts and/or --allow-recipients to mitigate prompt-injection spend risk."
    );
  }

  if (!ledgerFile) {
    console.error("[nano402-mcp] Warning: running wallet without --ledger-file; daily spend caps reset on restart.");
  }

  const server = new AgentWalletMcpServer({ signer, policy, timeoutMs });
  console.error(
    `[nano402-mcp] Agent wallet ready on stdio: ${signer.address} (cap: ${maxPerCallXno}/call, ${maxPerDayXno}/day, dryRun=${dryRun})`
  );
  server.startStdio();
}

/** Deliberately not a wallet tool: an AI agent must not be able to do this. */
function runReleasePayment(argv: string[]): void {
  let ledgerFile: string | undefined;
  let hash: string | undefined;
  let force = false;
  let unconfirmed = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--unconfirmed") {
      unconfirmed = true;
      continue;
    }
    if (argv[i] === "--force") {
      force = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlagValue(argv, i);
    i = nextIdx;
    if (key === "--ledger-file") ledgerFile = val;
    else if (key === "--hash") hash = val;
    else throw new Error(`Unknown release-payment option: ${key}`);
  }
  if (!ledgerFile || !hash) throw new Error("--ledger-file and --hash are required");
  if (!existsSync(ledgerFile)) throw new Error(`No such ledger file: ${ledgerFile}`);
  console.error(
    "[nano402-mcp] WARNING: anyone who has this signed block can still publish it. If that happens after the release, the wallet spends MORE than its caps allow."
  );
  if (!force) throw new Error("Nothing was changed. Add --force to release the payment anyway.");
  const policy = new AgentSpendPolicy({ ledgerFile });
  try {
    const released = policy.forceReleasePayment(hash, { force: true, unconfirmed });
    console.error(
      `[nano402-mcp] Released ${released.txHash}: ${rawToXno(released.amountRaw)} XNO to ${released.to} no longer counts.`
    );
  } finally {
    policy.close();
  }
}

async function main() {
  const [sub, ...rest] = process.argv.slice(2);
  if (!sub || sub === "-h" || sub === "--help") {
    printHelp();
    return;
  }
  if (sub === "-v" || sub === "--version") {
    console.log(VERSION);
    return;
  }
  if (sub === "proxy") {
    await runProxy(rest);
    return;
  }
  if (sub === "wallet") {
    runWallet(rest);
    return;
  }
  if (sub === "release-payment") {
    runReleasePayment(rest);
    return;
  }
  throw new Error(`Unknown subcommand "${sub}" (expected "proxy" or "wallet")`);
}

main().catch((err) => {
  console.error(`[nano402-mcp] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
