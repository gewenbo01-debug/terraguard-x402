import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditIamPolicy,
  auditTerraformHcl,
  generateTerraHardenPlan,
  getSampleTerraformAudit,
  validateIacInput,
} from "../src/iacEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Engine deterministic checks
const badTf = auditTerraformHcl({
  terraform: [
    'resource "aws_s3_bucket" "pub" {',
    '  bucket = "acme-pub"',
    '  acl    = "public-read"',
    "}",
    'resource "aws_security_group" "sg" {',
    "  ingress {",
    "    from_port = 22",
    "    to_port = 5432",
    '    cidr_blocks = ["0.0.0.0/0"]',
    "  }",
    "}",
    'resource "aws_instance" "ec2" {',
    '  ami = "ami-123"',
    '  instance_type = "p5.48xlarge"',
    '  tags = { Key = "AKIAIOSFODNN7EXAMPLE" }',
    "}",
    'resource "aws_db_instance" "db" {',
    "  storage_encrypted = false",
    "  publicly_accessible = true",
    "  deletion_protection = false",
    "}",
  ].join("\n"),
});
assert.equal(badTf.verdict, "BLOCK");
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-002"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-003"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-004"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-005"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-006"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-007"));
assert.ok(badTf.findings.some((f) => f.ruleId === "TG-008"));

const cleanTf = getSampleTerraformAudit("hardened_aws_baseline");
assert.equal(cleanTf.verdict, "ALLOW");
assert.equal(cleanTf.riskScore, 0);

const badIam = auditIamPolicy({
  iam: JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: "*", Resource: "*" },
      { Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" },
    ],
  }),
});
assert.equal(badIam.verdict, "BLOCK");
assert.ok(badIam.findings.some((f) => f.ruleId === "TG-001"));
assert.ok(badIam.findings.some((f) => f.ruleId === "TG-IAM-02"));

const plan = generateTerraHardenPlan({
  terraform: 'resource "aws_instance" "app" {\n  ami = "ami-123"\n}\n',
});
assert.ok(plan.patches.hardenedTerraformHcl.includes('http_tokens                 = "required"'));
assert.ok(plan.patches.leastPrivilegeIamPolicyJson.includes("s3:GetObject"));

assert.ok(validateIacInput({ repo: "http://169.254.169.254" }));
assert.equal(validateIacInput({ repo: "gewenbo01-debug/terraguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt check
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "c".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/terraform",
    "/api/sample/iam",
    "/api/sample/harden-plan",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/terraform-public-s3-and-open-security-groups",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/iac/audit-tf",
    "/api/iac/audit-iam",
    "/api/iac/harden-plan",
    "/api/iac/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.ok(JSON.parse(cliRes.stdout).verdict === "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("TerraGuard x402 verification passed (all checks OK).");
