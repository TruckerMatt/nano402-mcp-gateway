import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { xnoToRaw } from "../src/nano402/x402";
import { AgentSpendPolicy } from "../src/policy";

const MERCHANT =
  "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const OTHER =
  "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("AgentSpendPolicy", () => {
  it("enforces per-call cap, rolling 24h cap, and serializes concurrent reservations", async () => {
    let now = 1_750_000_000_000;
    const policy = new AgentSpendPolicy({
      maxPerCallXno: "0.006",
      maxPerDayXno: "0.01",
      nowMs: () => now,
    });

    await expect(
      policy.reserveSpend(xnoToRaw("0.007"), { to: MERCHANT })
    ).rejects.toThrow(/per-call cap/i);

    // Two concurrent 0.006 reservations against 0.01 daily cap: strictly ONE succeeds!
    const results = await Promise.allSettled([
      policy.reserveSpend(xnoToRaw("0.006"), { to: MERCHANT }),
      policy.reserveSpend(xnoToRaw("0.006"), { to: MERCHANT }),
    ]);
    const ok = results.filter((r) => r.status === "fulfilled");
    const err = results.filter((r) => r.status === "rejected");
    expect(ok.length).toBe(1);
    expect(err.length).toBe(1);

    if (ok[0].status === "fulfilled") {
      ok[0].value.commit("A".repeat(64));
    }

    // Still within 24h window -> blocked
    await expect(
      policy.reserveSpend(xnoToRaw("0.005"), { to: MERCHANT })
    ).rejects.toThrow(/rolling 24h cap/i);

    // After 24h + 1ms -> window rolls off and spend succeeds
    now += 24 * 60 * 60 * 1000 + 1;
    const next = await policy.reserveSpend(xnoToRaw("0.005"), { to: MERCHANT });
    next.rollback();
  });

  it("blocks SSRF private IPs, schemes, and cloud metadata even with allowLocalhost", () => {
    const strict = new AgentSpendPolicy({ allowLocalhost: false });
    expect(() => strict.assertHostAllowed("file:///etc/passwd")).toThrow(/scheme/i);
    expect(() => strict.assertHostAllowed("http://127.0.0.1:4020/mcp")).toThrow(/SSRF/i);
    expect(() => strict.assertHostAllowed("http://localhost:7076")).toThrow(/SSRF/i);
    expect(() => strict.assertHostAllowed("http://169.254.169.254/latest/meta-data")).toThrow(/SSRF/i);
    expect(() => strict.assertHostAllowed("http://10.0.0.1")).toThrow(/SSRF/i);
    expect(() => strict.assertHostAllowed("http://192.168.1.5")).toThrow(/SSRF/i);
    expect(strict.assertHostAllowed("https://api.example.com/mcp").hostname).toBe(
      "api.example.com"
    );

    const localOk = new AgentSpendPolicy({ allowLocalhost: true });
    expect(localOk.assertHostAllowed("http://127.0.0.1:4020/mcp").hostname).toBe(
      "127.0.0.1"
    );
    expect(localOk.assertHostAllowed("http://localhost:4020/mcp").hostname).toBe(
      "localhost"
    );
    // Cloud metadata, trailing-dot FQDN, IPv4-compat IPv6, NAT64, and LAN MUST remain blocked!
    expect(() => localOk.assertHostAllowed("http://169.254.169.254/latest")).toThrow(/SSRF/i);
    expect(() => localOk.assertHostAllowed("http://metadata.google.internal./compute")).toThrow(/SSRF/i);
    expect(() => localOk.assertHostAllowed("http://[::169.254.169.254]/")).toThrow(/SSRF/i);
    expect(() => localOk.assertHostAllowed("http://[64:ff9b::169.254.169.254]/")).toThrow(/SSRF/i);
    expect(() => localOk.assertHostAllowed("http://[fe81::1]/")).toThrow(/SSRF/i);
    expect(() => localOk.assertHostAllowed("http://10.0.0.1/admin")).toThrow(/SSRF/i);
  });

  it("WAL-persists pending reservations so a crash before commit still counts against 24h cap", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nano402-wal-"));
    tempDirs.push(dir);
    const ledgerFile = join(dir, "wal.json");

    const p1 = new AgentSpendPolicy({
      maxPerCallXno: "0.01",
      maxPerDayXno: "0.01",
      ledgerFile,
    });
    // Reserve without committing (simulates crash right after broadcast)
    await p1.reserveSpend(xnoToRaw("0.008"), { to: MERCHANT });

    const p2 = new AgentSpendPolicy({
      maxPerCallXno: "0.01",
      maxPerDayXno: "0.01",
      ledgerFile,
    });
    await expect(
      p2.reserveSpend(xnoToRaw("0.003"), { to: MERCHANT })
    ).rejects.toThrow(/rolling 24h cap/i);
  });

  it("enforces host and recipient allowlists and persists spend ledger across restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nano402-policy-"));
    tempDirs.push(dir);
    const ledgerFile = join(dir, "spend.json");

    const p1 = new AgentSpendPolicy({
      maxPerCallXno: "0.01",
      maxPerDayXno: "0.01",
      allowedHosts: ["api.allowed.test"],
      allowedRecipients: [MERCHANT],
      ledgerFile,
    });
    expect(() => p1.assertHostAllowed("https://evil.test/mcp")).toThrow(/allowedHosts/i);
    expect(() => p1.assertRecipientAllowed(OTHER)).toThrow(/allowedRecipients/i);

    const r = await p1.reserveSpend(xnoToRaw("0.008"), {
      to: MERCHANT,
      host: "api.allowed.test",
      tool: "search",
    });
    r.commit("B".repeat(64));

    // Reload from disk -> daily spend MUST persist!
    const p2 = new AgentSpendPolicy({
      maxPerCallXno: "0.01",
      maxPerDayXno: "0.01",
      ledgerFile,
    });
    await expect(
      p2.reserveSpend(xnoToRaw("0.003"), { to: MERCHANT })
    ).rejects.toThrow(/rolling 24h cap/i);
  });
});
