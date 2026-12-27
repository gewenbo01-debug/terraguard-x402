import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditIamPolicy,
  auditTerraformHcl,
  generateTerraHardenPlan,
  getSampleHardenPlan,
  getSampleIamAudit,
  getSampleTerraformAudit,
  validateIacInput,
} from "./iacEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_terraform_hcl",
    description:
      "Deterministic pre-apply Terraform HCL firewall: catches public S3 ACLs, 0.0.0.0/0 SSH/Postgres ingress, missing IMDSv2 (http_tokens=required), unencrypted RDS/EBS, hardcoded AKIA keys & FinOps GPU bill shock.",
    annotations: {
      title: "Terraform HCL & Cloud-Bill Security Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        terraform: { type: "string", maxLength: 131072, description: "Raw Terraform .tf/.tfvars HCL string" },
        filename: { type: "string", description: "Optional path label (default main.tf)" },
        sample: { type: "boolean", description: "Return calibrated public S3 + open SG sample audit" },
      },
    },
  },
  {
    name: "audit_cloud_iam",
    description:
      "Deterministic AWS/GCP IAM policy firewall: catches Action:* Resource:* wildcards, NotAction grants, and unconstrained iam:PassRole privilege escalation.",
    annotations: {
      title: "Cloud IAM Privilege-Escalation Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        iam: { type: "string", maxLength: 131072, description: "Raw IAM Policy JSON or HCL document" },
        filename: { type: "string", description: "Optional path label (default iam-policy.json)" },
        sample: { type: "boolean", description: "Return calibrated wildcard IAM admin sample audit" },
      },
    },
  },
  {
    name: "generate_terraguard_harden_plan",
    description:
      "Audit Terraform/IAM and emit deterministic IMDSv2, encrypted S3 Public Access Block, encrypted remote state & least-privilege IAM JSON patches.",
    annotations: {
      title: "Terraform & IAM Least-Privilege Harden Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        terraform: { type: "string", maxLength: 131072, description: "Raw Terraform HCL string" },
        iam: { type: "string", maxLength: 131072, description: "Optional IAM Policy JSON" },
        filename: { type: "string", description: "Optional path label" },
        sample: { type: "boolean", description: "Return calibrated hardening plan sample" },
      },
    },
  },
  {
    name: "get_terraguard_health",
    description: "Check TerraGuard x402 service health, Base USDC treasury address, and deterministic IaC rule engine status.",
    annotations: {
      title: "TerraGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_terraguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_terraform_hcl") {
      const terraform = args.terraform;
      if (!args.sample && !terraform) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'terraform' HCL string or set sample: true" }],
        });
      }
      if (terraform) {
        const err = validateIacInput({ terraform });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/iac/audit-tf",
        amountAtomic: PRICING.auditTfAtomic,
        description: "Terraform HCL security & FinOps audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !terraform
            ? getSampleTerraformAudit("wildcard_iam_public_s3")
            : auditTerraformHcl({ terraform, filename: args.filename || "main.tf" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_cloud_iam") {
      const iam = args.iam;
      if (!args.sample && !iam) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'iam' policy string or set sample: true" }],
        });
      }
      if (iam) {
        const err = validateIacInput({ iam });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/iac/audit-iam",
        amountAtomic: PRICING.auditIamAtomic,
        description: "Cloud IAM policy privilege-escalation audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !iam
            ? getSampleIamAudit("wildcard_admin_iam_policy")
            : auditIamPolicy({ iam, filename: args.filename || "iam-policy.json" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_terraguard_harden_plan") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/iac/harden-plan",
        amountAtomic: PRICING.hardenPlanAtomic,
        description: "Terraform & IAM hardening remediation plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || (!args.terraform && !args.iam)
            ? getSampleHardenPlan("wildcard_iam_public_s3")
            : generateTerraHardenPlan({
                terraform: args.terraform || null,
                iam: args.iam || null,
                filename: args.filename || "main.tf",
              }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Unsupported method: ${method}`);
}
