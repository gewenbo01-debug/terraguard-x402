export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/terraguard-x402";
export const SERVICE_NAME = "TerraGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://terraguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/terraguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/terraguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/terraguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "terraguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditTfUsd: 0.002,
  auditTfAtomic: "2000",
  auditIamUsd: 0.002,
  auditIamAtomic: "2000",
  hardenPlanUsd: 0.003,
  hardenPlanAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "tf", scenario: "wildcard_iam_public_s3", label: "Public S3 ACL + Open 0.0.0.0/0 SSH & Unencrypted RDS (BLOCK)" },
  { mode: "iam", scenario: "wildcard_admin_iam_policy", label: "Wildcard IAM Action:* Resource:* + PassRole Escalation (BLOCK)" },
  { mode: "tf", scenario: "missing_imdsv2_hardcoded_secret", label: "EC2 Missing IMDSv2 + Hardcoded AKIA AWS Key in .tf (BLOCK)" },
  { mode: "tf", scenario: "gpu_finops_unencrypted_state", label: "FinOps Oversized GPU Cluster p5.48xlarge + Unpinned Provider (ASK_HUMAN)" },
  { mode: "tf", scenario: "hardened_aws_baseline", label: "Hardened IMDSv2 + KMS S3 + Private VPC + Least-Privilege (ALLOW)" },
  { mode: "harden", scenario: "wildcard_iam_public_s3", label: "Generate Hardened Terraform HCL & Least-Privilege IAM Plan" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Terraform & IAM Chaos Fixtures" },
];

export const TERRAGUARD_GUIDES = [
  {
    slug: "terraform-public-s3-and-open-security-groups",
    title: "Block Public S3 Buckets, 0.0.0.0/0 SSH/Postgres & Unencrypted RDS Before terraform apply",
    description:
      "Deterministic sub-5ms Terraform HCL firewall catching public-read S3 ACLs, open 0.0.0.0/0 security groups, and unencrypted RDS databases before CI apply.",
    summary:
      "AI-generated Terraform modules routinely pass terraform validate while leaving acl = \"public-read\", 0.0.0.0/0 ingress on port 22/5432, and storage_encrypted = false exposed to the public internet.",
    competitor: "terraform validate or manual plan review",
    competitorRule:
      "terraform validate verifies HCL syntax and provider types only; it passes cleanly even when S3 buckets are world-readable and Postgres port 5432 is open to 0.0.0.0/0.",
    pitfalls: [
      "Leaving aws_s3_bucket without aws_s3_bucket_public_access_block or setting acl = 'public-read' exposes customer backups and Terraform state files.",
      "Opening cidr_blocks = ['0.0.0.0/0'] on port 22, 3389, 5432, or 6379 invites automated credential stuffing and ransomware within minutes of apply.",
      "Omitting storage_encrypted = true and deletion_protection = true on RDS instances risks unencrypted snapshots and irreversible accidental drops.",
    ],
    rows: [
      ["Audit Latency", "< 5ms stateless rule check", "30s-10m full graph plan + SaaS upload"],
      ["Pricing Model", "$0.002 Base USDC per API call or $19 kit", "$250+/mo enterprise CSPM seat pricing"],
      ["Payload Retention", "Zero retention, runs offline in CLI/MCP", "Stores full tfstate & cloud inventory remotely"],
    ],
    takeaways: [
      "Always pair aws_s3_bucket with aws_s3_bucket_public_access_block (all four flags true) and KMS encryption.",
      "Restrict SSH/DB security group ingress to private VPC CIDRs or SSM Session Manager with zero 0.0.0.0/0 exposure.",
      "Run TerraGuard in Claude Code PreToolUse or GitHub Actions to reject risky .tf edits in under 5ms.",
    ],
    faqs: [
      {
        q: "Why isn't terraform validate enough to prevent cloud breaches?",
        a: "terraform validate checks HCL syntax and attribute names, not security posture. Wildcard security groups, public S3 ACLs, and plaintext secrets pass validate with exit code 0.",
      },
      {
        q: "Can TerraGuard audit Terraform files offline without sending secrets over the network?",
        a: "Yes. Run npx -y github:gewenbo01-debug/terraguard-x402 --scan-dir ./infra locally with zero external HTTP calls.",
      },
    ],
  },
  {
    slug: "aws-iam-wildcard-and-passrole-escalation",
    title: "Detect Wildcard IAM Action:* Resource:* and iam:PassRole Privilege Escalation",
    description:
      "Stop AI coding agents from committing Action: '*' IAM policies and iam:PassRole + ec2:RunInstances admin escalation paths.",
    summary:
      "To make deployments work quickly, LLMs frequently emit Effect: Allow, Action: '*', Resource: '*' or pair iam:PassRole with ec2:RunInstances, giving any compromised microservice full AWS account takeover.",
    competitor: "AWS IAM Access Analyzer post-deploy alerts",
    competitorRule:
      "Post-deploy CSPM alerts fire after the wildcard IAM role is already live in AWS; TerraGuard blocks the policy before git commit or terraform apply.",
    pitfalls: [
      "Granting Action: '*' with Resource: '*' lets any leaked workload credential create new IAM admins or delete billing audit trails.",
      "Combining iam:PassRole with ec2:RunInstances or lambda:CreateFunction allows lateral escalation to an administrator instance profile.",
      "Using NotAction with Allow implicitly grants future AWS services full administrative permissions.",
    ],
    rows: [
      ["Escalation Path Coverage", "Action:*, NotAction, PassRole chains", "Syntax-only JSON lint"],
      ["Remediation Output", "Scoped least-privilege IAM JSON patch", "Generic warning text"],
      ["CI Integration", "Exit code 1 gate + Claude PreToolUse", "Manual console review"],
    ],
    takeaways: [
      "Scope every IAM statement to explicit service verbs (e.g. s3:GetObject, kms:Decrypt) and specific resource ARNs.",
      "Constrain iam:PassRole using iam:PassedToService conditions and explicit role ARN allowlists.",
    ],
    faqs: [
      {
        q: "Does TerraGuard check both HCL aws_iam_policy_document blocks and raw IAM JSON?",
        a: "Yes. Both Terraform HCL policy blocks and standalone AWS/GCP IAM JSON documents are parsed deterministically.",
      },
      {
        q: "How does the hardening planner fix wildcard IAM policies?",
        a: "POST /api/iac/harden-plan emits a drop-in least-privilege IAM policy scoped to S3 object reads and KMS decrypt with explicit resource ARNs.",
      },
    ],
  },
  {
    slug: "ec2-imdsv2-enforcement-prevent-ssrf-theft",
    title: "Enforce EC2 IMDSv2 (http_tokens = required) to Stop SSRF Credential Theft",
    description:
      "Prevent SSRF attacks against http://169.254.169.254/latest/meta-data/ by blocking EC2 and Launch Template blocks that omit IMDSv2.",
    summary:
      "Any SSRF bug in an EC2-hosted API can steal IAM instance profile credentials in one GET request to 169.254.169.254 unless metadata_options { http_tokens = \"required\" } is enforced.",
    competitor: "Manual AWS Security Hub audit",
    competitorRule:
      "Security Hub flags missing IMDSv2 hours after EC2 launch; TerraGuard catches missing metadata_options blocks during Terraform authoring.",
    pitfalls: [
      "Default EC2 instances and Launch Templates accept IMDSv1 unauthenticated GET requests unless http_tokens = 'required' is explicitly set.",
      "Setting http_put_response_hop_limit > 1 on container hosts allows compromised pods to query host instance metadata.",
    ],
    rows: [
      ["IMDSv2 Check", "Flags missing http_tokens = 'required'", "Not checked by terraform plan"],
      ["Latency", "< 5ms deterministic scan", "Post-provision polling"],
    ],
    takeaways: [
      "Add metadata_options { http_endpoint = \"enabled\", http_tokens = \"required\", http_put_response_hop_limit = 1 } to every EC2 and Launch Template.",
      "Pair IMDSv2 enforcement with scoped IAM instance profiles.",
    ],
    faqs: [
      {
        q: "What breaks when enabling IMDSv2 http_tokens = required?",
        a: "Modern AWS SDKs support IMDSv2 automatically; only legacy curl scripts or outdated SDKs hitting 169.254.169.254 without a PUT session token fail.",
      },
      {
        q: "Does TerraGuard check aws_launch_template as well as aws_instance?",
        a: "Yes. Both aws_instance and aws_launch_template resources require metadata_options with http_tokens = required.",
      },
    ],
  },
  {
    slug: "terraform-hardcoded-secrets-and-remote-state",
    title: "Catch Hardcoded AKIA AWS Keys and Unencrypted Terraform Remote State",
    description:
      "Block plaintext AWS access keys, database passwords, and unencrypted S3 backend blocks before they land in Git history.",
    summary:
      "Hardcoding aws_access_key_id = \"AKIA...\" or database passwords inside .tf or .tfvars commits permanent credentials into Git and unencrypted terraform.tfstate files.",
    competitor: "Post-push GitHub secret scanning alerts",
    competitorRule:
      "Once AKIA keys or DB passwords are pushed to Git, rotating every credential is mandatory; TerraGuard blocks the write before commit.",
    pitfalls: [
      "Placing AKIA keys, private RSA keys, or literal password = '...' attributes in .tf files permanently leaks credentials into state.",
      "Configuring terraform { backend \"s3\" {} } without encrypt = true leaves all resource secrets readable in plaintext S3 objects.",
    ],
    rows: [
      ["Secret Detection", "AKIA, private keys, literal passwords", "Missed in variable defaults"],
      ["State Backend Check", "Verifies backend S3 encrypt = true", "Often overlooked in boilerplate"],
    ],
    takeaways: [
      "Use OIDC federation (aws_iam_openid_connect_provider) or AWS Secrets Manager references instead of static keys.",
      "Always enable encrypt = true on S3 Terraform remote state backends.",
    ],
    faqs: [
      {
        q: "Should sensitive inputs go in terraform.tfvars?",
        a: "Never commit plaintext secrets to tracked .tfvars files; pass them via TF_VAR_ environment variables or Secrets Manager.",
      },
      {
        q: "Does TerraGuard inspect backend s3 blocks?",
        a: "Yes. Missing encrypt = true on Terraform S3 backends triggers TG-007.",
      },
    ],
  },
  {
    slug: "cloud-finops-gpu-and-rds-cost-guardrails",
    title: "Prevent $25,000+ Cloud FinOps Bill Shock from Uncapped GPU & RDS Instances",
    description:
      "Flag oversized p5.48xlarge / p4d.24xlarge GPU clusters, db.r6g.16xlarge RDS instances, and unbounded max_size autoscaling in Terraform PRs.",
    summary:
      "One copy-pasted p5.48xlarge GPU node group or max_size = 50 autoscaling group in Terraform can burn $25,000+ over a single weekend before billing alarms trigger.",
    competitor: "Monthly AWS Cost Explorer emails",
    competitorRule:
      "Cloud billing alerts arrive 24-72 hours after spend has accrued; TerraGuard warns on high-burn instance families at pull-request time.",
    pitfalls: [
      "Provisioning p5/p4d/g5.48xlarge GPU instances or 16xlarge RDS tiers in staging environments.",
      "Omitting deletion_protection and prevent_destroy on stateful production databases.",
    ],
    rows: [
      ["FinOps Guard", "Catches p5/p4d/16xlarge & uncapped scaling", "Zero pre-apply awareness"],
      ["Cost", "$0.002/call or $19 one-time MIT kit", "1-3% of total cloud spend"],
    ],
    takeaways: [
      "Gate high-cost GPU and 8xlarge+ DB tiers behind explicit human review in CI.",
      "Combine FinOps tier checks with deletion_protection = true on stateful databases.",
    ],
    faqs: [
      {
        q: "Which instance classes trigger TerraGuard FinOps warnings?",
        a: "Ultra-high-cost GPU and large compute/DB classes such as p5, p4d, g5.24xlarge/48xlarge, trn1, x2idn, and 8xlarge/16xlarge/24xlarge RDS sizes.",
      },
      {
        q: "How can I bundle TerraGuard with KubeGuard and DockerGuard?",
        a: "Get the Sovereign AI All-86-Kit Bundle at https://sovereign-ai.psyverse.fun for $59 (saving $1,775 vs buying all 86 kits individually).",
      },
    ],
  },
];
