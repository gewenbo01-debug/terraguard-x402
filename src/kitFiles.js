import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "iacEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "TerraGuard x402 Free Sample Kit",
        "Portal: https://terraguard.psyverse.fun",
        "Full 6-file MIT Terraform & IAM Hardening Kit ($19 USDC/USDT or PayPal): https://terraguard.psyverse.fun/#kit",
        "Bundle All 86 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "hardened-aws-baseline.tf",
      content: [
        'terraform {',
        '  required_version = ">= 1.7.0"',
        '  backend "s3" {',
        '    bucket  = "acme-tfstate-locked"',
        '    key     = "prod/terraform.tfstate"',
        "    encrypt = true",
        "  }",
        "}",
        "",
        'resource "aws_instance" "hardened_api" {',
        '  ami           = "ami-0c55b159cbfafe1f0"',
        '  instance_type = "t3.medium"',
        "  metadata_options {",
        '    http_endpoint               = "enabled"',
        '    http_tokens                 = "required"',
        "    http_put_response_hop_limit = 1",
        "  }",
        "}",
      ].join("\n"),
    },
  ];
}

export function buildTerraGuardKitFiles() {
  return [
    {
      name: "terraguard-engine.mjs",
      content: ENGINE_SRC,
    },
    {
      name: "claude-iac-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Wire into .claude/settings.json PreToolUse (Write|Edit) to block unsafe Terraform & IAM writes
import path from "node:path";
import { auditIamPolicy, auditTerraformHcl } from "./terraguard-engine.mjs";

let raw = "";
for await (const c of process.stdin) raw += c;
const payload = JSON.parse(raw || "{}");
const filePath = payload?.tool_input?.file_path || "";
const content = payload?.tool_input?.content || payload?.tool_input?.new_string || "";
const ext = path.extname(filePath).toLowerCase();

if (ext === ".tf" || ext === ".tfvars") {
  const audit = auditTerraformHcl({ terraform: content, filename: filePath });
  if (audit.verdict === "BLOCK") {
    console.error(JSON.stringify({ decision: "block", reason: \`TerraGuard blocked \${filePath}: \${audit.findings.map((f) => f.ruleId + ":" + f.title).join("; ")}\` }));
    process.exit(2);
  }
} else if (ext === ".json" && /"Statement"\\s*:/m.test(content) && /"Effect"\\s*:/m.test(content)) {
  const audit = auditIamPolicy({ iam: content, filename: filePath });
  if (audit.verdict === "BLOCK") {
    console.error(JSON.stringify({ decision: "block", reason: \`TerraGuard blocked \${filePath}: \${audit.findings.map((f) => f.ruleId + ":" + f.title).join("; ")}\` }));
    process.exit(2);
  }
}
`,
    },
    {
      name: "terraguard-cli.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditIamPolicy, auditTerraformHcl } from "./terraguard-engine.mjs";

const dir = process.argv[2] || ".";
let blocked = false;
for (const name of fs.readdirSync(dir)) {
  const low = name.toLowerCase();
  const full = path.join(dir, name);
  if (low.endsWith(".tf") || low.endsWith(".tfvars")) {
    const res = auditTerraformHcl({ terraform: fs.readFileSync(full, "utf8"), filename: full });
    console.log(JSON.stringify(res, null, 2));
    if (res.verdict === "BLOCK") blocked = true;
  } else if (low.endsWith(".json")) {
    const txt = fs.readFileSync(full, "utf8");
    if (!/"Statement"\\s*:/.test(txt)) continue;
    const res = auditIamPolicy({ iam: txt, filename: full });
    console.log(JSON.stringify(res, null, 2));
    if (res.verdict === "BLOCK") blocked = true;
  }
}
if (blocked) process.exit(1);
`,
    },
    {
      name: "github-workflow-terraguard.yml",
      content: `name: TerraGuard Terraform & IAM Firewall
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  terraguard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
        with:
          node-version: 20
      - run: node ./terraguard-cli.mjs ./infra
`,
    },
    {
      name: "hardened-aws-baselines.tf",
      content: [
        "# Hardened IMDSv2 + Encrypted S3 Public Access Block + Encrypted State Baseline",
        'terraform {',
        '  required_version = ">= 1.7.0"',
        '  backend "s3" {',
        '    bucket  = "acme-tfstate-locked"',
        '    key     = "prod/terraform.tfstate"',
        "    encrypt = true",
        "  }",
        "}",
        "",
        'resource "aws_s3_bucket_public_access_block" "default" {',
        "  bucket                  = aws_s3_bucket.private_artifacts.id",
        "  block_public_acls       = true",
        "  block_public_policy     = true",
        "  ignore_public_acls      = true",
        "  restrict_public_buckets = true",
        "}",
      ].join("\n"),
    },
    {
      name: "README.md",
      content: [
        "# TerraGuard Terraform & IAM Hardening Kit v1.0 (MIT)",
        "",
        "Zero-dependency Terraform HCL & Cloud IAM firewall + Claude Code PreToolUse hook.",
        "Portal: https://terraguard.psyverse.fun",
        "Bundle: https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
  ];
}
