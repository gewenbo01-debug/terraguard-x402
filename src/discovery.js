import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  TERRAGUARD_GUIDES,
} from "./config.js";
import {
  generateTerraFixtures,
  getSampleHardenPlan,
  getSampleIamAudit,
  getSampleTerraformAudit,
} from "./iacEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/iac/audit-tf`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic Terraform HCL firewall: blocks public S3 ACLs, 0.0.0.0/0 SSH/DB ingress, missing IMDSv2, unencrypted RDS & hardcoded AWS keys ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditTfAtomic,
        "Terraform HCL security & FinOps audit ($0.002 Base USDC)",
        `${baseUrl}/api/iac/audit-tf`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/iac/audit-iam`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic AWS/GCP IAM firewall: blocks Action:* Resource:* wildcards, NotAction & unconstrained iam:PassRole escalation ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditIamAtomic,
        "Cloud IAM policy privilege-escalation audit ($0.002 Base USDC)",
        `${baseUrl}/api/iac/audit-iam`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/iac/harden-plan`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit Terraform/IAM and emit hardened IMDSv2, S3 Public Access Block, encrypted remote state & least-privilege IAM JSON ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenPlanAtomic,
        "Terraform & IAM hardening remediation plan ($0.003 Base USDC)",
        `${baseUrl}/api/iac/harden-plan`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/iac/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated Terraform HCL & Cloud IAM security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Terraform & IAM security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/iac/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Terraform HCL, IAM & Cloud-Bill Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/terraform`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Terraform HCL & Cloud IAM firewall catching public S3 buckets, 0.0.0.0/0 SSH/DB ingress, missing IMDSv2, wildcard Action:* policies & FinOps GPU bill shock.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/iac/audit-tf", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditTfAtomic },
        { path: "/api/iac/audit-iam", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditIamAtomic },
        { path: "/api/iac/harden-plan", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenPlanAtomic },
        { path: "/api/iac/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleTf = getSampleTerraformAudit("wildcard_iam_public_s3");
  const sampleIam = getSampleIamAudit("wildcard_admin_iam_policy");
  const sampleHarden = getSampleHardenPlan("wildcard_iam_public_s3");
  const sampleFixtures = generateTerraFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic Terraform HCL, AWS/GCP IAM & FinOps cloud-bill firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/terraform, /api/sample/iam, /api/sample/harden-plan, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 TerraGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/terraform": {
        get: {
          operationId: "getSampleTerraformAudit",
          summary: "Calibrated offline Terraform HCL security audit sample",
          security: [],
          responses: {
            "200": { description: "Sample Terraform HCL audit JSON", content: { "application/json": { example: sampleTf } } },
          },
        },
      },
      "/api/sample/iam": {
        get: {
          operationId: "getSampleIamAudit",
          summary: "Calibrated offline IAM policy escalation sample",
          security: [],
          responses: {
            "200": { description: "Sample IAM audit JSON", content: { "application/json": { example: sampleIam } } },
          },
        },
      },
      "/api/sample/harden-plan": {
        get: {
          operationId: "getSampleHardenPlan",
          summary: "Calibrated IMDSv2, encrypted S3 & least-privilege IAM patch sample",
          security: [],
          responses: {
            "200": { description: "Sample harden plan JSON", content: { "application/json": { example: sampleHarden } } },
          },
        },
      },
      "/api/iac/audit-tf": {
        post: {
          operationId: "auditTerraformHcl",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit Terraform .tf/.tfvars HCL",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    terraform: { type: "string", description: "Raw Terraform HCL content" },
                    repo: { type: "string", description: "Optional public GitHub owner/repo" },
                    filename: { type: "string", default: "main.tf" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  terraform: 'resource "aws_s3_bucket" "app" {\n  bucket = "acme"\n}\n',
                  filename: "main.tf",
                },
              },
            },
          },
          responses: {
            "200": { description: "Terraform HCL audit JSON", content: { "application/json": { example: sampleTf } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/iac/audit-iam": {
        post: {
          operationId: "auditIamPolicy",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit AWS/GCP IAM policies",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    iam: { type: "string", description: "Raw IAM JSON or HCL policy" },
                    filename: { type: "string", default: "iam-policy.json" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  iam: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
                  filename: "iam-policy.json",
                },
              },
            },
          },
          responses: {
            "200": { description: "IAM audit JSON", content: { "application/json": { example: sampleIam } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/iac/harden-plan": {
        post: {
          operationId: "generateTerraHardenPlan",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to emit IMDSv2 + KMS + least-privilege IAM patches",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    terraform: { type: "string" },
                    iam: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  terraform: 'resource "aws_instance" "web" {\n  ami = "ami-123"\n}\n',
                },
              },
            },
          },
          responses: {
            "200": { description: "Hardened Terraform & IAM patch plan JSON", content: { "application/json": { example: sampleHarden } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/iac/fixtures": {
        get: {
          operationId: "getTerraFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 Terraform & IAM security chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            "200": { description: "Terraform & IAM fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    `> Deterministic sub-5ms Terraform HCL, AWS/GCP IAM & FinOps cloud-bill firewall via Base USDC x402 ($0.002-$0.003), Remote/Stdio MCP, and $19 self-hosted MIT kit.`,
    "",
    "## Free Discovery & Preview Endpoints",
    `- Health & pricing: ${baseUrl}/api/health`,
    `- Sample Terraform audit: ${baseUrl}/api/sample/terraform`,
    `- Sample IAM audit: ${baseUrl}/api/sample/iam`,
    `- Sample Harden Plan: ${baseUrl}/api/sample/harden-plan`,
    `- Sample Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base Mainnet USDC)",
    `- POST ${baseUrl}/api/iac/audit-tf ($0.002 USDC)`,
    `- POST ${baseUrl}/api/iac/audit-iam ($0.002 USDC)`,
    `- POST ${baseUrl}/api/iac/harden-plan ($0.003 USDC)`,
    `- GET ${baseUrl}/api/iac/fixtures ($0.002 USDC)`,
    "",
    "## Guides",
    ...TERRAGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
    "## Self-Hosted Kit & Bundle",
    `- $19 TerraGuard Hardening Kit (6 zero-dep files): ${baseUrl}/#kit`,
    `- Sovereign AI All-86-Kit Bundle ($59): ${HUB_URL}`,
    `- Unified Payment Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
