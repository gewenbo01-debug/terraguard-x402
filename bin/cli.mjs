#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  auditIamPolicy,
  auditTerraformHcl,
  generateTerraFixtures,
  generateTerraHardenPlan,
  getSampleHardenPlan,
  getSampleIamAudit,
  getSampleTerraformAudit,
} from "../src/iacEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "wildcard_iam_public_s3");
  if (args.includes("--sample") || !target) {
    const out = scenario.includes("iam_policy") ? getSampleIamAudit(scenario) : getSampleTerraformAudit(scenario);
    console.log(JSON.stringify(out, null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const isIam = /"Statement"\s*:/m.test(text);
    const out = isIam
      ? auditIamPolicy({ iam: text, filename: target })
      : auditTerraformHcl({ terraform: text, filename: target });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    const full = path.join(dir, name);
    if (low.endsWith(".tf") || low.endsWith(".tfvars")) {
      results.push(auditTerraformHcl({ terraform: fs.readFileSync(full, "utf8"), filename: full }));
    } else if (low.endsWith(".json")) {
      const txt = fs.readFileSync(full, "utf8");
      if (!/"Statement"\s*:/.test(txt)) continue;
      results.push(auditIamPolicy({ iam: txt, filename: full }));
    }
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("wildcard_iam_public_s3"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(generateTerraHardenPlan({ terraform: text, filename: target }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateTerraFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`TerraGuard x402 CLI (https://terraguard.psyverse.fun)
Usage:
  terraguard-x402 --stdio
  terraguard-x402 --audit <main.tf|iam-policy.json>
  terraguard-x402 --audit --sample [--scenario wildcard_iam_public_s3]
  terraguard-x402 --scan-dir ./infra
  terraguard-x402 --harden <main.tf>
  terraguard-x402 --fixtures [all|wildcard_iam_public_s3|...]`);
}
