// Audits a Bun example's bun.lock, dev dependencies included. Run it in the example's folder:
//   bun ../../scripts/audit-bun-example.mjs
//
// The advisories its osv-scanner.toml accepts are ignored until their ignoreUntil date, so there is
// one list for this, OSV-Scanner and Scorecard, and each entry comes back to be looked at again.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";

const file = "osv-scanner.toml";
// Read by hand: older Bun versions' TOML parser can't read dates.
const entries = existsSync(file) ? readFileSync(file, "utf8").split(/^\[\[IgnoredVulns\]\]$/m).slice(1) : [];
const ignores = [];
for (const entry of entries) {
  const id = /^id = "([^"]+)"$/m.exec(entry)?.[1];
  const ignoreUntil = /^ignoreUntil = (\S+)$/m.exec(entry)?.[1];
  const until = Date.parse(ignoreUntil ?? "");
  if (!id || Number.isNaN(until)) throw new Error(`${file}: ${id ?? "an entry"} needs an id and an ignoreUntil date`);
  if (until > Date.now()) ignores.push(`--ignore=${id}`);
  else console.log(`${id}: accepted until ${ignoreUntil}, no longer ignored`);
}
process.exitCode = spawnSync(process.execPath, ["audit", ...ignores], { stdio: "inherit" }).status ?? 1;
