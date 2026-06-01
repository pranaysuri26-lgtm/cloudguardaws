# cloudguard

A production-quality AWS security misconfiguration scanner. Run it from the CLI or let GitHub Actions run it on a weekly schedule to catch drift before it becomes an incident.

---

## What it checks

### S3 Buckets
| Check | Severity |
|---|---|
| Public read/write ACLs (AllUsers) | **CRITICAL** |
| Block Public Access not fully enabled | **HIGH** |
| Missing default server-side encryption | **MEDIUM** |
| Versioning disabled | **LOW** |

### IAM
| Check | Severity |
|---|---|
| Root account has active access keys | **CRITICAL** |
| `AdministratorAccess` attached directly to a user | **CRITICAL** |
| User with no MFA device enrolled | **HIGH** |
| Active access key older than 90 days | **MEDIUM** |

### Security Groups (EC2)
| Check | Severity |
|---|---|
| Inbound SSH (22), RDP (3389), MSSQL (1433), or MySQL (3306) open to `0.0.0.0/0` | **CRITICAL** |
| Inbound all-traffic rule open to `0.0.0.0/0` | **CRITICAL** |
| Unrestricted outbound (all traffic to `0.0.0.0/0`) | **LOW** |

---

## Prerequisites

1. **Python 3.12+**
2. **AWS credentials** configured in one of:
   - `~/.aws/credentials` / `~/.aws/config` (via `aws configure`)
   - Environment variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
   - IAM role (on EC2/Lambda/ECS)

3. **IAM permissions** needed (read-only):
   ```
   s3:ListAllMyBuckets, s3:GetBucketAcl, s3:GetBucketEncryption,
   s3:GetBucketVersioning, s3:GetPublicAccessBlock,
   iam:GetAccountSummary, iam:ListUsers, iam:ListMFADevices,
   iam:ListAttachedUserPolicies, iam:ListAccessKeys,
   ec2:DescribeSecurityGroups,
   sts:GetCallerIdentity
   ```

---

## Installation

```bash
git clone https://github.com/yourorg/cloudguard.git
cd cloudguard
pip install -r requirements.txt
```

---

## Usage

```bash
# Scan using the default profile, us-east-1
python cloudguard.py --profile default --region us-east-1

# Scan and export findings to JSON
python cloudguard.py --profile default --region us-east-1 --output findings.json

# Scan only specific checks
python cloudguard.py --profile prod --region eu-west-1 --checks s3 iam

# Show help
python cloudguard.py --help
```

**Exit codes**
| Code | Meaning |
|------|---------|
| `0` | No findings, or only MEDIUM/LOW findings |
| `1` | Startup error (bad credentials, unknown profile) |
| `2` | One or more CRITICAL or HIGH findings detected |

Exit code `2` makes the CI job fail, ensuring critical issues block your pipeline.

---

## Sample output

```
────────────────────────────────────────────────────────────
  cloudguard  |  AWS Security Scanner
  Profile: default  |  Region: us-east-1
────────────────────────────────────────────────────────────

  Authenticated as: arn:aws:iam::123456789012:user/auditor
  Account: 123456789012

────────────────────────────────────────────────────────────
  Checking S3 Buckets …
────────────────────────────────────────────────────────────
  Found 3 issue(s).

────────────────────────────────────────────────────────────
  Checking IAM …
────────────────────────────────────────────────────────────
  Found 2 issue(s).

────────────────────────────────────────────────────────────
  Checking Security Groups (us-east-1) …
────────────────────────────────────────────────────────────
  Found 1 issue(s).

────────────────────────────────────────────────────────────
  FINDINGS
────────────────────────────────────────────────────────────

  #1  [CRITICAL]  S3
      Resource: s3://my-public-bucket
          Risk: Bucket ACL grants public READ access to all internet users.
           Fix: Remove the AllUsers READ grant and enable S3 Block Public Access.

  #2  [CRITICAL]  IAM
      Resource: arn:aws:iam::123456789012:user/alice
          Risk: IAM user 'alice' has AdministratorAccess directly attached, granting unrestricted AWS access.
           Fix: Remove AdministratorAccess; use least-privilege roles with temporary credentials instead.

  #3  [CRITICAL]  EC2/SG
      Resource: sg-0abc123def456789
          Risk: Security group 'launch-wizard-1 (sg-0abc123def456789)' allows inbound SSH (port 22) from 0.0.0.0/0.
           Fix: Restrict port 22 inbound to known IP ranges; use a bastion host or VPN for administrative access.

  #4  [HIGH]  IAM
      Resource: arn:aws:iam::123456789012:user/bob
          Risk: IAM user 'bob' has no MFA device enrolled.
           Fix: Enforce MFA for all IAM users via an SCP or IAM policy condition.

  #5  [MEDIUM]  IAM
      Resource: arn:aws:iam::123456789012:user/svc-deploy
          Risk: Access key 'AKIA...' is 112 days old (>90 days), increasing blast radius of a leak.
           Fix: Rotate access keys every 90 days and automate rotation with AWS Secrets Manager.

  #6  [LOW]  S3
      Resource: s3://logs-archive-bucket
          Risk: Bucket versioning is disabled; accidental deletions cannot be recovered.
           Fix: Enable S3 versioning and configure a lifecycle policy to manage older versions.

────────────────────────────────────────────────────────────
  SUMMARY
────────────────────────────────────────────────────────────

  Total findings: 6

  CRITICAL: 3
      HIGH: 1
    MEDIUM: 1
       LOW: 1

Findings exported to findings.json
```

---

## GitHub Actions

The included workflow (`.github/workflows/cloudguard.yml`) runs cloudguard:
- **On push** to `main`
- **Weekly** every Monday at 08:00 UTC
- **Manually** via `workflow_dispatch`

It scans `us-east-1`, `us-west-2`, and `eu-west-1` in parallel, uploads `findings-<region>.json` as artifacts (retained 90 days), and **fails the job** if any CRITICAL or HIGH findings are detected.

### Setup

1. Create an IAM role with the required read-only permissions and a trust policy for GitHub OIDC.
2. Add `AWS_ROLE_ARN` to your repository secrets.
3. Push to `main` — the workflow starts automatically.

---

Built with Python, AWS boto3, and Claude Code.
