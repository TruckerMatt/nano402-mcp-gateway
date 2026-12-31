import { randomBytes } from "node:crypto";
import { block as nanoBlock, wallet as nanoWallet } from "../src/nano-web";
import { computeStateBlockHash } from "../src/nano402/blake2b";
import type { NanoRpcClient, NanoSignedStateBlock } from "../src/nano402/rpc";
import { nanoAddressToKeyHex } from "../src/nano402/x402";
import type { AgentWalletMcpServer } from "../src/wallet-mcp";

export const MERCHANT = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
export const AGENT_SEED = "0".repeat(62) + "42";
export const SENDER_SEED = "0".repeat(62) + "43";
const WORK = "0123456789abcdef";
const ZERO = "0".repeat(64);

export function account(seed: string) {
  return nanoWallet.legacyAccounts(seed, 0, 0)[0];
}

export interface RpcBody {
  action: string;
  hash?: string;
  account?: string;
  block?: NanoSignedStateBlock;
}
export type Fault = Record<string, unknown> | Response | "drop";

/** A small in-memory Nano ledger that speaks the node's HTTP RPC. Nothing touches the network. */
export class FakeNano {
  readonly blocks = new Map<string, NanoSignedStateBlock>();
  readonly frontiers = new Map<string, string>();
  readonly receivable = new Map<string, string[]>();
  /** Every block that "process" added to the ledger, in order. */
  readonly processed: string[] = [];
  /** Every distinct block that any node was given, whatever it answered. */
  readonly offered = new Map<string, NanoSignedStateBlock>();
  /** Replaces an answer before (`before`) or after (`after`) the node did its work. */
  before: (body: RpcBody, url: string) => Fault | undefined = () => undefined;
  after: (body: RpcBody, url: string, answer: Record<string, unknown>) => Fault | undefined = () =>
    undefined;
  nowSeconds = Math.floor(Date.now() / 1000);

  private add(b: NanoSignedStateBlock): string {
    const hash = computeStateBlockHash(b)!;
    this.blocks.set(hash, b);
    this.frontiers.set(nanoAddressToKeyHex(b.account)!, hash);
    return hash;
  }

  frontier(address: string): string {
    return this.frontiers.get(nanoAddressToKeyHex(address)!) ?? ZERO;
  }

  balance(address: string): bigint {
    return BigInt(this.blocks.get(this.frontier(address))?.balance ?? "0");
  }

  open(seed: string, balanceRaw: bigint): string {
    const a = account(seed);
    return this.add(
      nanoBlock.receive(
        {
          walletBalanceRaw: "0",
          toAddress: a.address,
          representativeAddress: a.address,
          frontier: ZERO,
          transactionHash: randomBytes(32).toString("hex").toUpperCase(),
          amountRaw: balanceRaw.toString(),
          work: WORK,
        },
        a.privateKey
      ) as NanoSignedStateBlock
    );
  }

  /** Sends from `seed` and lists the block as receivable for `to`. */
  sendTo(seed: string, to: string, amountRaw: bigint): string {
    const a = account(seed);
    const hash = this.add(
      nanoBlock.send(
        {
          walletBalanceRaw: this.balance(a.address).toString(),
          fromAddress: a.address,
          toAddress: to,
          representativeAddress: a.address,
          frontier: this.frontier(a.address),
          amountRaw: amountRaw.toString(),
          work: WORK,
        },
        a.privateKey
      ) as NanoSignedStateBlock
    );
    const key = nanoAddressToKeyHex(to)!;
    this.receivable.set(key, [...(this.receivable.get(key) ?? []), hash]);
    return hash;
  }

  private answer(body: RpcBody): Record<string, unknown> {
    switch (body.action) {
      case "work_generate":
        return { work: WORK };
      case "account_info":
      case "account_balance": {
        const frontier = this.frontier(body.account!);
        if (frontier === ZERO) return { error: "Account not found" };
        const { balance, representative } = this.blocks.get(frontier)!;
        return { frontier, balance, representative, receivable: "0" };
      }
      case "receivable": {
        const hashes = this.receivable.get(nanoAddressToKeyHex(body.account!)!) ?? [];
        return { blocks: Object.fromEntries(hashes.map((h) => [h, "1"])) };
      }
      case "block_info": {
        const found = this.blocks.get(body.hash!.toUpperCase());
        if (!found) return { error: "Block not found" };
        return {
          block_account: found.account,
          confirmed: "true",
          subtype: "send",
          local_timestamp: String(this.nowSeconds),
          contents: found,
        };
      }
      case "process":
        return this.publish(body.block!);
      default:
        return { error: "Unknown command" };
    }
  }

  /** What an honest network does with a block. */
  publish(b: NanoSignedStateBlock): { hash: string } | { error: string } {
    const hash = computeStateBlockHash(b)!;
    if (this.blocks.has(hash)) return { error: "Old block" };
    const previous = b.previous.toUpperCase();
    if (previous !== this.frontier(b.account)) {
      return { error: this.blocks.has(previous) ? "Fork" : "Gap previous block" };
    }
    this.add(b);
    this.processed.push(hash);
    return { hash };
  }

  readonly fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body)) as RpcBody;
    if (body.block) this.offered.set(computeStateBlockHash(body.block)!, body.block);
    const reply = (value: Fault): Response => {
      if (value === "drop") throw new TypeError("connection reset");
      return value instanceof Response ? value : Response.json(value);
    };
    const early = this.before(body, url);
    if (early !== undefined) return reply(early);
    const answer = this.answer(body);
    return reply(this.after(body, url, answer) ?? answer);
  }) as typeof fetch;

  /** The same ledger as seen by a merchant's node. */
  readonly merchantRpc: NanoRpcClient = {
    process: async (b) => this.publish(b),
    blockInfo: async (hash) => this.answer({ action: "block_info", hash }),
  };
}

export async function callTool(
  server: AgentWalletMcpServer,
  name: string,
  args: Record<string, unknown> = {}
): Promise<Record<string, any>> {
  const res = await server.handleJsonRpc({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  const result = res!.result as { content: Array<{ text: string }>; isError?: boolean };
  return { ...JSON.parse(result.content[0].text), isError: result.isError === true };
}
