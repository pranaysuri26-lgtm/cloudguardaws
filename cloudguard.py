#!/usr/bin/env python3
"""
cloudguard — AWS security misconfiguration scanner
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound
from colorama import Fore, Style, init

init(autoreset=True)

# ---------------------------------------------------------------------------
# Severity constants
# ---------------------------------------------------------------------------

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

SEVERITY_COLORS = {
    CRITICAL: Fore.RED + Style.BRIGHT,
    HIGH: Fore.RED,
    MEDIUM: Fore.YELLOW,
    LOW: Fore.CYAN,
}

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    1433: "MSSQL",
    3306: "MySQL",
}


# ---------------------------------------------------------------------------
# Finding dataclass (plain dict-based for wide Python compat)
# ---------------------------------------------------------------------------

def finding(severity: str, service: str, resource: str, risk: str, remediation: str) -> dict:
    return {
        "severity": severity,
        "service": service,
        "resource": resource,
        "risk": risk,
        "remediation": remediation,
    }


# ---------------------------------------------------------------------------
# S3 checks
# ---------------------------------------------------------------------------

def check_s3(session: boto3.Session) -> list[dict]:
    findings: list[dict] = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as e:
        _warn(f"S3: cannot list buckets — {e.response['Error']['Message']}")
        return findings

    for bucket in buckets:
        name = bucket["Name"]

        # --- Public ACL ---
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                permission = grant.get("Permission", "")
                if "AllUsers" in uri:
                    if permission in ("READ", "FULL_CONTROL"):
                        findings.append(finding(
                            CRITICAL, "S3", f"s3://{name}",
                            "Bucket ACL grants public READ access to all internet users.",
                            "Remove the AllUsers READ grant and enable S3 Block Public Access.",
                        ))
                    if permission in ("WRITE", "FULL_CONTROL"):
                        findings.append(finding(
                            CRITICAL, "S3", f"s3://{name}",
                            "Bucket ACL grants public WRITE access, allowing anyone to upload or delete objects.",
                            "Remove the AllUsers WRITE grant immediately and enable S3 Block Public Access.",
                        ))
        except ClientError as e:
            if e.response["Error"]["Code"] != "AccessDenied":
                _warn(f"S3 ACL [{name}]: {e.response['Error']['Message']}")

        # --- Public access block ---
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all([
                pab.get("BlockPublicAcls"),
                pab.get("IgnorePublicAcls"),
                pab.get("BlockPublicPolicy"),
                pab.get("RestrictPublicBuckets"),
            ]):
                findings.append(finding(
                    HIGH, "S3", f"s3://{name}",
                    "S3 Block Public Access is not fully enabled, leaving the bucket exposed to accidental public access.",
                    "Enable all four S3 Block Public Access settings on the bucket and account level.",
                ))
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                findings.append(finding(
                    HIGH, "S3", f"s3://{name}",
                    "S3 Block Public Access is not configured on this bucket.",
                    "Enable all four S3 Block Public Access settings on the bucket and account level.",
                ))
            elif code != "AccessDenied":
                _warn(f"S3 PublicAccessBlock [{name}]: {e.response['Error']['Message']}")

        # --- Encryption ---
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchEncryptionConfiguration"):
                findings.append(finding(
                    MEDIUM, "S3", f"s3://{name}",
                    "Bucket does not have default server-side encryption enabled, exposing stored data.",
                    "Enable default SSE-S3 or SSE-KMS encryption on the bucket.",
                ))
            elif code != "AccessDenied":
                _warn(f"S3 Encryption [{name}]: {e.response['Error']['Message']}")

        # --- Versioning ---
        try:
            ver = s3.get_bucket_versioning(Bucket=name)
            if ver.get("Status") != "Enabled":
                findings.append(finding(
                    LOW, "S3", f"s3://{name}",
                    "Bucket versioning is disabled; accidental deletions or overwrites cannot be recovered.",
                    "Enable S3 versioning and configure a lifecycle policy to manage older versions.",
                ))
        except ClientError as e:
            if e.response["Error"]["Code"] != "AccessDenied":
                _warn(f"S3 Versioning [{name}]: {e.response['Error']['Message']}")

    return findings


# ---------------------------------------------------------------------------
# IAM checks
# ---------------------------------------------------------------------------

def check_iam(session: boto3.Session) -> list[dict]:
    findings: list[dict] = []
    iam = session.client("iam")

    # --- Root access keys ---
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            findings.append(finding(
                CRITICAL, "IAM", "root",
                "The root account has active access keys, which bypasses all IAM controls.",
                "Delete root access keys immediately; use IAM roles or federated identity instead.",
            ))
    except ClientError as e:
        if e.response["Error"]["Code"] != "AccessDenied":
            _warn(f"IAM root key check: {e.response['Error']['Message']}")

    # --- Per-user checks (MFA, AdministratorAccess, key rotation) ---
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                uname = user["UserName"]
                arn = user["Arn"]

                # MFA
                try:
                    mfa_devices = iam.list_mfa_devices(UserName=uname)["MFADevices"]
                    if not mfa_devices:
                        findings.append(finding(
                            HIGH, "IAM", arn,
                            f"IAM user '{uname}' has no MFA device enrolled, making the account vulnerable to credential theft.",
                            "Enforce MFA for all IAM users via an SCP or IAM policy condition.",
                        ))
                except ClientError as e:
                    if e.response["Error"]["Code"] != "AccessDenied":
                        _warn(f"IAM MFA [{uname}]: {e.response['Error']['Message']}")

                # AdministratorAccess directly attached
                try:
                    attached = iam.list_attached_user_policies(UserName=uname)["AttachedPolicies"]
                    for policy in attached:
                        if policy["PolicyName"] == "AdministratorAccess":
                            findings.append(finding(
                                CRITICAL, "IAM", arn,
                                f"IAM user '{uname}' has AdministratorAccess directly attached, granting unrestricted AWS access.",
                                "Remove AdministratorAccess; use least-privilege roles with temporary credentials instead.",
                            ))
                except ClientError as e:
                    if e.response["Error"]["Code"] != "AccessDenied":
                        _warn(f"IAM attached policies [{uname}]: {e.response['Error']['Message']}")

                # Access key rotation
                try:
                    keys = iam.list_access_keys(UserName=uname)["AccessKeyMetadata"]
                    now = datetime.now(timezone.utc)
                    for key in keys:
                        if key["Status"] != "Active":
                            continue
                        age_days = (now - key["CreateDate"]).days
                        if age_days >= 90:
                            findings.append(finding(
                                MEDIUM, "IAM", arn,
                                f"Access key '{key['AccessKeyId']}' for user '{uname}' is {age_days} days old (>90 days), increasing the blast radius of a leak.",
                                "Rotate access keys every 90 days and automate rotation with AWS Secrets Manager.",
                            ))
                except ClientError as e:
                    if e.response["Error"]["Code"] != "AccessDenied":
                        _warn(f"IAM key rotation [{uname}]: {e.response['Error']['Message']}")

    except ClientError as e:
        if e.response["Error"]["Code"] != "AccessDenied":
            _warn(f"IAM list_users: {e.response['Error']['Message']}")

    return findings


# ---------------------------------------------------------------------------
# Security Group checks
# ---------------------------------------------------------------------------

def check_security_groups(session: boto3.Session, region: str) -> list[dict]:
    findings: list[dict] = []
    ec2 = session.client("ec2", region_name=region)

    try:
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", sg_id)
                label = f"{sg_name} ({sg_id})"

                # Inbound rules
                for rule in sg.get("IpPermissions", []):
                    from_port = rule.get("FromPort")
                    to_port = rule.get("ToPort")
                    ip_ranges = rule.get("IpRanges", [])
                    ipv6_ranges = rule.get("Ipv6Ranges", [])

                    open_to_all = any(r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges) or \
                                  any(r.get("CidrIpv6") == "::/0" for r in ipv6_ranges)

                    if not open_to_all:
                        continue

                    # Check sensitive ports
                    for port, service_name in SENSITIVE_PORTS.items():
                        if from_port is not None and to_port is not None:
                            if from_port <= port <= to_port:
                                findings.append(finding(
                                    CRITICAL, "EC2/SG", sg_id,
                                    f"Security group '{label}' allows inbound {service_name} (port {port}) from 0.0.0.0/0, exposing the service to the internet.",
                                    f"Restrict port {port} inbound to known IP ranges; use a bastion host or VPN for administrative access.",
                                ))
                        elif from_port is None and to_port is None:
                            # All traffic rule
                            findings.append(finding(
                                CRITICAL, "EC2/SG", sg_id,
                                f"Security group '{label}' allows ALL inbound traffic from 0.0.0.0/0.",
                                "Replace the all-traffic rule with specific port/protocol allow rules limited to trusted CIDRs.",
                            ))
                            break

                # Unrestricted outbound
                for rule in sg.get("IpPermissionsEgress", []):
                    from_port = rule.get("FromPort")
                    to_port = rule.get("ToPort")
                    ip_ranges = rule.get("IpRanges", [])
                    ipv6_ranges = rule.get("Ipv6Ranges", [])
                    protocol = rule.get("IpProtocol", "")

                    all_traffic = protocol == "-1"
                    open_to_all = any(r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges) or \
                                  any(r.get("CidrIpv6") == "::/0" for r in ipv6_ranges)

                    if all_traffic and open_to_all:
                        findings.append(finding(
                            LOW, "EC2/SG", sg_id,
                            f"Security group '{label}' has an unrestricted outbound rule (0.0.0.0/0, all traffic), enabling data exfiltration.",
                            "Restrict outbound rules to only required destinations and ports.",
                        ))
                        break  # one finding per SG is enough

    except ClientError as e:
        if e.response["Error"]["Code"] != "AccessDenied":
            _warn(f"EC2 security groups [{region}]: {e.response['Error']['Message']}")

    return findings


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _warn(msg: str) -> None:
    print(f"{Fore.YELLOW}[WARN]{Style.RESET_ALL} {msg}", file=sys.stderr)


def _section(title: str) -> None:
    bar = "─" * 60
    print(f"\n{Style.BRIGHT}{bar}")
    print(f"  {title}")
    print(f"{bar}{Style.RESET_ALL}")


def print_finding(f: dict, index: int) -> None:
    sev = f["severity"]
    color = SEVERITY_COLORS.get(sev, "")
    print(f"\n  {Style.BRIGHT}#{index}  [{color}{sev}{Style.RESET_ALL}{Style.BRIGHT}]{Style.RESET_ALL}  {f['service']}")
    print(f"  {'Resource':>12}: {Fore.WHITE}{f['resource']}{Style.RESET_ALL}")
    print(f"  {'Risk':>12}: {f['risk']}")
    print(f"  {'Fix':>12}: {Fore.GREEN}{f['remediation']}{Style.RESET_ALL}")


def print_summary(findings: list[dict]) -> None:
    counts = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0}
    for f in findings:
        counts[f["severity"]] += 1

    _section("SUMMARY")
    total = len(findings)
    print(f"\n  Total findings: {Style.BRIGHT}{total}{Style.RESET_ALL}\n")
    for sev in (CRITICAL, HIGH, MEDIUM, LOW):
        color = SEVERITY_COLORS[sev]
        print(f"  {color}{sev:>8}{Style.RESET_ALL}: {counts[sev]}")


def export_findings(findings: list[dict], path: str) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total": len(findings),
        "findings": findings,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)
    print(f"\n{Fore.GREEN}Findings exported to {path}{Style.RESET_ALL}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cloudguard",
        description="AWS security misconfiguration scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cloudguard.py --profile default --region us-east-1
  python cloudguard.py --profile prod --region eu-west-1 --output findings.json
        """,
    )
    parser.add_argument("--profile", default="default", help="AWS CLI profile name (default: default)")
    parser.add_argument("--region", default="us-east-1", help="AWS region to scan (default: us-east-1)")
    parser.add_argument("--output", metavar="FILE", help="Export findings to a JSON file")
    parser.add_argument(
        "--checks",
        nargs="+",
        choices=["s3", "iam", "sg"],
        default=["s3", "iam", "sg"],
        help="Which checks to run (default: all)",
    )
    return parser.parse_args()


def build_session(profile: str) -> boto3.Session | None:
    try:
        return boto3.Session(profile_name=profile)
    except ProfileNotFound:
        print(f"{Fore.RED}[ERROR]{Style.RESET_ALL} AWS profile '{profile}' not found. "
              "Check your ~/.aws/credentials or ~/.aws/config.", file=sys.stderr)
        return None


def main() -> int:
    args = parse_args()

    print(f"\n{Style.BRIGHT}{'─'*60}")
    print(f"  cloudguard  |  AWS Security Scanner")
    print(f"  Profile: {args.profile}  |  Region: {args.region}")
    print(f"{'─'*60}{Style.RESET_ALL}")

    session = build_session(args.profile)
    if session is None:
        return 1

    try:
        # Quick credential validation
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        print(f"\n  Authenticated as: {Fore.GREEN}{identity['Arn']}{Style.RESET_ALL}")
        print(f"  Account: {identity['Account']}")
    except NoCredentialsError:
        print(f"{Fore.RED}[ERROR]{Style.RESET_ALL} No AWS credentials found. "
              "Configure credentials with 'aws configure' or set environment variables.", file=sys.stderr)
        return 1
    except ClientError as e:
        print(f"{Fore.RED}[ERROR]{Style.RESET_ALL} STS authentication failed: "
              f"{e.response['Error']['Message']}", file=sys.stderr)
        return 1

    all_findings: list[dict] = []

    if "s3" in args.checks:
        _section("Checking S3 Buckets …")
        findings = check_s3(session)
        all_findings.extend(findings)
        print(f"  Found {len(findings)} issue(s).")

    if "iam" in args.checks:
        _section("Checking IAM …")
        findings = check_iam(session)
        all_findings.extend(findings)
        print(f"  Found {len(findings)} issue(s).")

    if "sg" in args.checks:
        _section(f"Checking Security Groups ({args.region}) …")
        findings = check_security_groups(session, args.region)
        all_findings.extend(findings)
        print(f"  Found {len(findings)} issue(s).")

    # Sort by severity
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

    if all_findings:
        _section("FINDINGS")
        for i, f in enumerate(all_findings, start=1):
            print_finding(f, i)
    else:
        _section("FINDINGS")
        print(f"\n  {Fore.GREEN}No issues found — your environment looks clean!{Style.RESET_ALL}")

    print_summary(all_findings)

    if args.output:
        export_findings(all_findings, args.output)

    print()
    # Exit code 2 when critical/high findings exist (useful for CI)
    has_critical_or_high = any(f["severity"] in (CRITICAL, HIGH) for f in all_findings)
    return 2 if has_critical_or_high else 0


if __name__ == "__main__":
    sys.exit(main())
