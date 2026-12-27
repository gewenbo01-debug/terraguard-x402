import crypto from "node:crypto";

const RULES = {
  TG001: {
    ruleId: "TG-001",
    severity: "CRITICAL",
    weight: 35,
    title: "Wildcard IAM policy (Action: *, Resource: *, NotAction) or PassRole escalation",
    remediation: "Scope IAM statements to explicit actions and ARNs, and constrain iam:PassRole with iam:PassedToService.",
  },
  TG002: {
    ruleId: "TG-002",
    severity: "CRITICAL",
    weight: 35,
    title: "Public 0.0.0.0/0 or ::/0 ingress on SSH/RDP/Database or all-ports rule",
    remediation: "Restrict security group ingress cidr_blocks to private VPC CIDRs or use AWS SSM Session Manager.",
  },
  TG003: {
    ruleId: "TG-003",
    severity: "CRITICAL",
    weight: 35,
    title: "Hardcoded cloud key, private key, or plaintext password in Terraform/.tfvars",
    remediation: "Remove static credentials from HCL; use OIDC federation, TF_VAR_ runtime env, or Secrets Manager.",
  },
  TG004: {
    ruleId: "TG-004",
    severity: "CRITICAL",
    weight: 30,
    title: "Public S3 bucket ACL or Principal: * without Public Access Block",
    remediation: "Add aws_s3_bucket_public_access_block with all 4 flags = true and set acl = 'private'.",
  },
  TG005: {
    ruleId: "TG-005",
    severity: "HIGH",
    weight: 25,
    title: "EC2 / Launch Template omits IMDSv2 (http_tokens = 'required') — SSRF credential risk",
    remediation: "Add metadata_options { http_endpoint = 'enabled'; http_tokens = 'required'; http_put_response_hop_limit = 1 }.",
  },
  TG006: {
    ruleId: "TG-006",
    severity: "HIGH",
    weight: 20,
    title: "Unencrypted storage/database or publicly_accessible = true RDS instance",
    remediation: "Set storage_encrypted = true, encrypted = true, and publicly_accessible = false.",
  },
  TG007: {
    ruleId: "TG-007",
    severity: "HIGH",
    weight: 20,
    title: "Unencrypted Terraform remote state backend or missing deletion_protection",
    remediation: "Set encrypt = true on backend 's3' and deletion_protection = true on production databases.",
  },
  TG008: {
    ruleId: "TG-008",
    severity: "MEDIUM",
    weight: 20,
    title: "FinOps bill-shock instance class (p5/p4d GPU, 16xlarge+ RDS) or uncapped max_size",
    remediation: "Require explicit FinOps approval and set bounded max_size / budget alerts on GPU and large DB tiers.",
  },
  TG009: {
    ruleId: "TG-009",
    severity: "MEDIUM",
    weight: 15,
    title: "Insecure plaintext HTTP listener or legacy TLS 1.0/1.1 policy",
    remediation: "Enforce HTTPS listener or TLS 1.3 / ELBSecurityPolicy-TLS13-1-2-2021-06.",
  },
  TG010: {
    ruleId: "TG-010",
    severity: "MEDIUM",
    weight: 10,
    title: "Unpinned Terraform provider or module version constraint",
    remediation: "Pin provider versions with pessimistic constraint (~> 5.x) inside required_providers.",
  },
};

export const SAMPLES = {
  wildcard_iam_public_s3: [
    'provider "aws" {',
    '  region = "us-east-1"',
    "}",
    "",
    'resource "aws_s3_bucket" "customer_exports" {',
    '  bucket = "acme-customer-exports"',
    '  acl    = "public-read"',
    "}",
    "",
    'resource "aws_security_group" "db_and_ssh" {',
    '  name = "allow-all-db"',
    "  ingress {",
    "    from_port   = 22",
    "    to_port     = 5432",
    '    protocol    = "tcp"',
    '    cidr_blocks = ["0.0.0.0/0"]',
    "  }",
    "}",
    "",
    'resource "aws_db_instance" "prod_pg" {',
    '  identifier          = "prod-pg"',
    '  engine              = "postgres"',
    '  instance_class      = "db.t4g.medium"',
    "  storage_encrypted   = false",
    "  publicly_accessible = true",
    "  deletion_protection = false",
    "}",
  ].join("\n"),

  wildcard_admin_iam_policy: JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "EmergencyFullAdmin",
          Effect: "Allow",
          Action: "*",
          Resource: "*",
        },
        {
          Sid: "PassRoleCompute",
          Effect: "Allow",
          Action: ["iam:PassRole", "ec2:RunInstances"],
          Resource: "*",
        },
      ],
    },
    null,
    2
  ),

  missing_imdsv2_hardcoded_secret: [
    'terraform {',
    '  backend "s3" {',
    '    bucket = "acme-tfstate"',
    '    key    = "prod/terraform.tfstate"',
    "  }",
    "}",
    "",
    'resource "aws_instance" "api_node" {',
    '  ami           = "ami-0c55b159cbfafe1f0"',
    '  instance_type = "t3.medium"',
    '  tags = {',
    '    AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"',
    "  }",
    "}",
  ].join("\n"),

  gpu_finops_unencrypted_state: [
    'terraform {',
    "  required_providers {",
    "    aws = {",
    '      source  = "hashicorp/aws"',
    '      version = ">= 5.0"',
    "    }",
    "  }",
    "}",
    "",
    'resource "aws_launch_template" "ml_train" {',
    '  name_prefix   = "ml-gpu-"',
    '  instance_type = "p5.48xlarge"',
    "  metadata_options {",
    '    http_endpoint = "enabled"',
    '    http_tokens   = "required"',
    "  }",
    "}",
  ].join("\n"),

  hardened_aws_baseline: [
    'terraform {',
    '  required_version = ">= 1.7.0"',
    "  required_providers {",
    "    aws = {",
    '      source  = "hashicorp/aws"',
    '      version = "~> 5.60"',
    "    }",
    "  }",
    '  backend "s3" {',
    '    bucket  = "acme-tfstate-locked"',
    '    key     = "prod/terraform.tfstate"',
    "    encrypt = true",
    "  }",
    "}",
    "",
    'resource "aws_s3_bucket" "private_artifacts" {',
    '  bucket = "acme-private-artifacts"',
    "}",
    "",
    'resource "aws_s3_bucket_public_access_block" "private_artifacts" {',
    "  bucket                  = aws_s3_bucket.private_artifacts.id",
    "  block_public_acls       = true",
    "  block_public_policy     = true",
    "  ignore_public_acls      = true",
    "  restrict_public_buckets = true",
    "}",
    "",
    'resource "aws_instance" "hardened_api" {',
    '  ami           = "ami-0c55b159cbfafe1f0"',
    '  instance_type = "t3.medium"',
    "  root_block_device {",
    "    encrypted = true",
    "  }",
    "  metadata_options {",
    '    http_endpoint               = "enabled"',
    '    http_tokens                 = "required"',
    "    http_put_response_hop_limit = 1",
    "  }",
    "}",
  ].join("\n"),
};

function makeFinding(rule, lineNumber = null, evidence = "") {
  return {
    ruleId: rule.ruleId,
    severity: rule.severity,
    weight: rule.weight,
    title: rule.title,
    line: lineNumber,
    evidence: evidence ? String(evidence).trim().slice(0, 140) : null,
    remediation: rule.remediation,
  };
}

function findLine(text, regex) {
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (regex.test(lines[i])) {
      return { line: i + 1, text: lines[i].trim() };
    }
  }
  return null;
}

function scoreAndVerdict(findings) {
  const rawScore = findings.reduce((sum, f) => sum + f.weight, 0);
  const riskScore = Math.min(100, rawScore);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const verdict = hasCritical || riskScore >= 60 ? "BLOCK" : riskScore >= 20 ? "ASK_HUMAN" : "ALLOW";
  return { riskScore, verdict };
}

function buildReceipt(kind, filename, findings) {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify({ kind, filename, rules: findings.map((f) => f.ruleId) }))
    .digest("hex");
}

export function validateIacInput({ terraform, iam, repo } = {}) {
  for (const [label, val] of [
    ["terraform", terraform],
    ["iam", iam],
  ]) {
    if (val !== undefined && val !== null) {
      if (typeof val !== "string") return `'${label}' must be a string.`;
      if (val.length > 131072) return `'${label}' exceeds 128KB limit.`;
    }
  }
  if (repo !== undefined && repo !== null && String(repo).trim() !== "") {
    const r = String(repo).trim();
    if (/^https?:\/\//i.test(r) || /(^|\.)(169\.254|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost)/i.test(r)) {
      return "Pass a public GitHub 'owner/repo' slug only (arbitrary URLs and private IPs are blocked for SSRF safety).";
    }
    if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(r)) {
      return "Invalid GitHub repo format. Expected 'owner/repo'.";
    }
  }
  return null;
}

export function auditTerraformHcl({ terraform, filename = "main.tf" } = {}) {
  const started = Date.now();
  const src = String(terraform || "");
  if (!src.trim()) {
    return {
      ok: false,
      error: "Terraform HCL payload is empty.",
      verdict: "BLOCK",
      riskScore: 100,
      findings: [],
    };
  }

  const findings = [];
  const seen = new Set();
  const addOnce = (rule, lineObj, fallbackEv = "") => {
    if (seen.has(rule.ruleId)) return;
    seen.add(rule.ruleId);
    findings.push(makeFinding(rule, lineObj?.line || null, lineObj?.text || fallbackEv));
  };

  // TG-001: Wildcard IAM inside HCL
  const iamStarHit =
    findLine(src, /actions\s*=\s*\[\s*"\*"\s*\]/i) ||
    findLine(src, /"Action"\s*:\s*"\*"/i) ||
    findLine(src, /not_actions\s*=/i);
  if (iamStarHit) {
    addOnce(RULES.TG001, iamStarHit);
  }

  // TG-002: Public 0.0.0.0/0 or ::/0 ingress on SG / firewall
  const cidrHit = findLine(src, /(0\.0\.0\.0\/0|::\/0)/);
  if (cidrHit && /(ingress|aws_security_group|aws_vpc_security_group_ingress_rule|google_compute_firewall)/i.test(src)) {
    const portHit = findLine(src, /(from_port\s*=\s*(0|22|3389|3306|5432|6379|27017)\b|to_port\s*=\s*(0|22|3389|3306|5432|6379|27017|65535)\b)/i);
    if (portHit || !/port\s*=\s*(80|443)\b/i.test(src)) {
      addOnce(RULES.TG002, portHit || cidrHit, `${cidrHit.text}`);
    }
  }

  // TG-003: Hardcoded credentials or private keys
  const secretHit =
    findLine(src, /\bAKIA[0-9A-Z]{16}\b/) ||
    findLine(src, /-----BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+PRIVATE\s+KEY-----/) ||
    findLine(src, /\b(aws_secret_access_key|db_password|admin_password|secret_key)\s*=\s*"[^"$]{6,}"/i) ||
    findLine(src, /\b(sk-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{16,})\b/);
  if (secretHit) {
    addOnce(RULES.TG003, secretHit, "Hardcoded credential literal in Terraform HCL");
  }

  // TG-004: Public S3 bucket or missing public access block
  const publicS3Hit =
    findLine(src, /acl\s*=\s*"public-read(-write)?"/i) ||
    findLine(src, /"Principal"\s*:\s*"\*"/) ||
    findLine(src, /allUsers|allAuthenticatedUsers/);
  if (publicS3Hit) {
    addOnce(RULES.TG004, publicS3Hit);
  } else if (/resource\s+"aws_s3_bucket"/i.test(src) && !/aws_s3_bucket_public_access_block/i.test(src)) {
    addOnce(RULES.TG004, findLine(src, /resource\s+"aws_s3_bucket"/i), "aws_s3_bucket lacks aws_s3_bucket_public_access_block");
  }

  // TG-005: Missing IMDSv2 on aws_instance / aws_launch_template
  const ec2Hit = findLine(src, /resource\s+"(aws_instance|aws_launch_template)"/i);
  if (ec2Hit && !/http_tokens\s*=\s*"required"/i.test(src)) {
    addOnce(RULES.TG005, ec2Hit, "Missing metadata_options { http_tokens = 'required' }");
  }

  // TG-006: Unencrypted DB/EBS or publicly_accessible = true
  const encFalseHit =
    findLine(src, /(storage_encrypted|encrypted)\s*=\s*false\b/i) ||
    findLine(src, /publicly_accessible\s*=\s*true\b/i);
  if (encFalseHit) {
    addOnce(RULES.TG006, encFalseHit);
  }

  // TG-007: Unencrypted S3 remote state or deletion_protection = false
  const backendHit = findLine(src, /backend\s+"s3"/i);
  const delFalseHit = findLine(src, /deletion_protection\s*=\s*false\b/i);
  if (backendHit && !/encrypt\s*=\s*true\b/i.test(src)) {
    addOnce(RULES.TG007, backendHit, "backend 's3' missing encrypt = true");
  } else if (delFalseHit) {
    addOnce(RULES.TG007, delFalseHit);
  }

  // TG-008: FinOps oversized GPU or RDS class
  const finopsHit = findLine(src, /\b(p5\.48xlarge|p4d\.24xlarge|g5\.48xlarge|trn1\.32xlarge|db\.[a-z0-9]+\.(16xlarge|24xlarge))\b/i);
  if (finopsHit) {
    addOnce(RULES.TG008, finopsHit);
  }

  // TG-009: Plaintext HTTP listener or legacy TLS
  const tlsHit =
    findLine(src, /ssl_policy\s*=\s*"ELBSecurityPolicy-(2016|TLS-1-0|TLS-1-1)/i) ||
    findLine(src, /minimum_tls_version\s*=\s*"TLSv1(\.0|\.1)?_/i);
  if (tlsHit) {
    addOnce(RULES.TG009, tlsHit);
  }

  // TG-010: Unpinned provider (>= without < or ~>)
  const unpinnedHit = findLine(src, /version\s*=\s*">=\s*[0-9.]+"\s*$/i);
  if (unpinnedHit && !/required_version/i.test(unpinnedHit.text)) {
    addOnce(RULES.TG010, unpinnedHit);
  }

  const { riskScore, verdict } = scoreAndVerdict(findings);
  return {
    ok: true,
    engine: "terraguard-x402/v1.0",
    filename,
    bytesScanned: Buffer.byteLength(src, "utf8"),
    verdict,
    riskScore,
    findingsCount: findings.length,
    findings,
    latencyMs: Math.max(1, Date.now() - started),
    receiptSha256: buildReceipt("terraform", filename, findings),
  };
}

export function auditIamPolicy({ iam, filename = "iam-policy.json" } = {}) {
  const started = Date.now();
  const src = String(iam || "");
  if (!src.trim()) {
    return {
      ok: false,
      error: "IAM policy payload is empty.",
      verdict: "BLOCK",
      riskScore: 100,
      findings: [],
    };
  }

  const findings = [];
  let parsed = null;
  try {
    parsed = JSON.parse(src);
  } catch {
    parsed = null;
  }

  if (parsed && Array.isArray(parsed.Statement)) {
    parsed.Statement.forEach((stmt, idx) => {
      const effect = String(stmt?.Effect || "").toLowerCase();
      if (effect !== "allow") return;
      const actions = Array.isArray(stmt.Action) ? stmt.Action : stmt.Action ? [stmt.Action] : [];
      const notActions = Array.isArray(stmt.NotAction) ? stmt.NotAction : stmt.NotAction ? [stmt.NotAction] : [];
      const resources = Array.isArray(stmt.Resource) ? stmt.Resource : stmt.Resource ? [stmt.Resource] : [];

      const hasStarAction = actions.some((a) => String(a).trim() === "*" || String(a).endsWith(":*"));
      const hasStarResource = resources.some((r) => String(r).trim() === "*");
      const hasPassRole = actions.some((a) => String(a).toLowerCase() === "iam:passrole");
      const hasComputeSpawn = actions.some((a) =>
        /^(ec2:runinstances|lambda:createfunction|ecs:runtask|\*)$/i.test(String(a))
      );

      if (hasStarAction && hasStarResource) {
        findings.push(
          makeFinding(
            RULES.TG001,
            idx + 1,
            `Statement[${idx}] (${stmt.Sid || "unnamed"}): Allow Action=${JSON.stringify(actions)} Resource=*`
          )
        );
      } else if (notActions.length > 0) {
        findings.push(
          makeFinding(
            RULES.TG001,
            idx + 1,
            `Statement[${idx}] uses NotAction=${JSON.stringify(notActions)} under Allow`
          )
        );
      }

      if (hasPassRole && (hasComputeSpawn || hasStarResource) && !stmt.Condition) {
        findings.push({
          ruleId: "TG-IAM-02",
          severity: "CRITICAL",
          weight: 35,
          title: "Unconstrained iam:PassRole escalation chain without iam:PassedToService condition",
          line: idx + 1,
          evidence: `Statement[${idx}] grants iam:PassRole with ${JSON.stringify(actions)}`,
          remediation: "Restrict iam:PassRole with Condition StringEquals iam:PassedToService and explicit role ARN.",
        });
      }

      if (stmt.Principal === "*" || stmt.Principal?.AWS === "*") {
        findings.push(makeFinding(RULES.TG004, idx + 1, `Statement[${idx}] exposes Principal: "*"` ));
      }
    });
  } else {
    // Fallback HCL/text scan for aws_iam_policy_document
    if (/actions\s*=\s*\[\s*"\*"\s*\]|Action\s*[:=]\s*"\*"/i.test(src)) {
      findings.push(makeFinding(RULES.TG001, findLine(src, /\*/)?.line || 1, "Wildcard IAM Action '*' detected"));
    }
    if (/iam:PassRole/i.test(src) && !/PassedToService/i.test(src)) {
      findings.push({
        ruleId: "TG-IAM-02",
        severity: "CRITICAL",
        weight: 35,
        title: "Unconstrained iam:PassRole without iam:PassedToService condition",
        line: findLine(src, /iam:PassRole/i)?.line || 1,
        evidence: "iam:PassRole without PassedToService guard",
        remediation: "Add iam:PassedToService condition and explicit role resource ARN.",
      });
    }
  }

  const { riskScore, verdict } = scoreAndVerdict(findings);
  return {
    ok: true,
    engine: "terraguard-x402/v1.0",
    filename,
    statementsScanned: Array.isArray(parsed?.Statement) ? parsed.Statement.length : 1,
    verdict,
    riskScore,
    findingsCount: findings.length,
    findings,
    latencyMs: Math.max(1, Date.now() - started),
    receiptSha256: buildReceipt("iam", filename, findings),
  };
}

export function generateTerraHardenPlan({ terraform = null, iam = null, filename = "main.tf" } = {}) {
  const tfAudit = terraform ? auditTerraformHcl({ terraform, filename }) : null;
  const iamAudit = iam ? auditIamPolicy({ iam, filename }) : null;

  return {
    ok: true,
    engine: "terraguard-x402/v1.0",
    filename,
    preAudit: {
      terraformVerdict: tfAudit?.verdict || null,
      terraformRiskScore: tfAudit?.riskScore ?? null,
      iamVerdict: iamAudit?.verdict || null,
      iamRiskScore: iamAudit?.riskScore ?? null,
    },
    patches: {
      hardenedTerraformHcl: SAMPLES.hardened_aws_baseline,
      leastPrivilegeIamPolicyJson: JSON.stringify(
        {
          Version: "2012-10-17",
          Statement: [
            {
              Sid: "ScopedS3ArtifactRead",
              Effect: "Allow",
              Action: ["s3:GetObject"],
              Resource: ["arn:aws:s3:::acme-private-artifacts/releases/*"],
            },
            {
              Sid: "ScopedKmsDecrypt",
              Effect: "Allow",
              Action: ["kms:Decrypt"],
              Resource: ["arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000"],
              Condition: {
                StringEquals: {
                  "kms:ViaService": "s3.us-east-1.amazonaws.com",
                },
              },
            },
          ],
        },
        null,
        2
      ),
    },
  };
}

export function getSampleTerraformAudit(scenario = "wildcard_iam_public_s3") {
  const key = SAMPLES[scenario] && scenario !== "wildcard_admin_iam_policy" ? scenario : "wildcard_iam_public_s3";
  return {
    scenario: key,
    ...auditTerraformHcl({ terraform: SAMPLES[key], filename: `${key}.tf` }),
  };
}

export function getSampleIamAudit(scenario = "wildcard_admin_iam_policy") {
  return {
    scenario,
    ...auditIamPolicy({ iam: SAMPLES.wildcard_admin_iam_policy, filename: "iam-policy.json" }),
  };
}

export function getSampleHardenPlan(scenario = "wildcard_iam_public_s3") {
  const key = SAMPLES[scenario] && scenario !== "wildcard_admin_iam_policy" ? scenario : "wildcard_iam_public_s3";
  return {
    scenario: key,
    ...generateTerraHardenPlan({
      terraform: SAMPLES[key],
      iam: SAMPLES.wildcard_admin_iam_policy,
      filename: `${key}.tf`,
    }),
  };
}

export function generateTerraFixtures({ scenario = "all" } = {}) {
  const keys = scenario && scenario !== "all" && SAMPLES[scenario] ? [scenario] : Object.keys(SAMPLES);
  return {
    ok: true,
    engine: "terraguard-x402/v1.0",
    scenario: scenario || "all",
    fixturesCount: keys.length,
    fixtures: keys.map((k) => {
      const isIam = k === "wildcard_admin_iam_policy";
      const audit = isIam
        ? auditIamPolicy({ iam: SAMPLES[k], filename: `${k}.json` })
        : auditTerraformHcl({ terraform: SAMPLES[k], filename: `${k}.tf` });
      return {
        scenario: k,
        kind: isIam ? "iam_policy_json" : "terraform_hcl",
        verdict: audit.verdict,
        riskScore: audit.riskScore,
        findingsCount: audit.findingsCount,
        payload: SAMPLES[k],
      };
    }),
  };
}

export async function auditPublicGithubRepo(repoSlug) {
  const err = validateIacInput({ repo: repoSlug });
  if (err) return { ok: false, error: err };
  const [owner, repo] = String(repoSlug).trim().split("/");
  const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/HEAD?recursive=1`;
  const res = await fetch(apiUrl, {
    headers: { Accept: "application/vnd.github+json", "User-Agent": "TerraGuard-x402/1.0" },
  });
  if (!res.ok) {
    return { ok: false, error: `GitHub API returned HTTP ${res.status} for ${owner}/${repo}` };
  }
  const tree = await res.json();
  const candidates = (tree.tree || [])
    .filter((f) => f.type === "blob" && /\.(tf|tfvars)$/i.test(f.path))
    .slice(0, 6);

  if (candidates.length === 0) {
    return {
      ok: true,
      repo: `${owner}/${repo}`,
      filesFound: 0,
      verdict: "ALLOW",
      note: "No .tf/.tfvars files found in default branch.",
    };
  }

  const audits = [];
  for (const file of candidates) {
    const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/HEAD/${file.path
      .split("/")
      .map(encodeURIComponent)
      .join("/")}`;
    const rawRes = await fetch(rawUrl, { headers: { "User-Agent": "TerraGuard-x402/1.0" } });
    if (!rawRes.ok) continue;
    const text = await rawRes.text();
    if (text.length > 131072) continue;
    audits.push(auditTerraformHcl({ terraform: text, filename: file.path }));
  }

  const maxRisk = audits.reduce((m, a) => Math.max(m, a.riskScore || 0), 0);
  const verdict = audits.some((a) => a.verdict === "BLOCK")
    ? "BLOCK"
    : audits.some((a) => a.verdict === "ASK_HUMAN")
    ? "ASK_HUMAN"
    : "ALLOW";

  return {
    ok: true,
    repo: `${owner}/${repo}`,
    filesScanned: audits.length,
    verdict,
    maxRiskScore: maxRisk,
    audits,
  };
}
