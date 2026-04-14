# Prowler Cloud Security Audit

Automated cloud security posture management (CSPM) scan of an AWS WorkloadAccount using Prowler v3.11.3. Produced 797 findings across IAM, network, logging, and account configuration — triaged by severity with a remediation roadmap.

---

## Overview

After building out the AWS environment (VPC, IAM roles, S3 buckets), I ran Prowler against the WorkloadAccount to audit the security posture. The goal was to see what a real CSPM tool flags on a lab AWS account and understand how to prioritize and remediate findings.

Prowler checks AWS resources against multiple compliance frameworks simultaneously: CIS AWS Benchmark, NIST 800-53, PCI DSS, HIPAA, and ISO 27001. Every finding maps to one or more of these standards.

---

## Scan details

| Detail | Value |
|---|---|
| Tool | Prowler v3.11.3 |
| Account scanned | WorkloadAccount (943193395057) |
| CLI profile | `workload` |
| Region | us-east-1 |
| Output formats | HTML + JSON |
| Total findings | 797 |
| Passed | 364 |
| Failed | 433 |
| Resources scanned | 123 |

---

## Scan command

```bash
prowler aws --profile workload -M html json --output-directory ~/Desktop/prowler-output
```

- `--profile workload` uses the WorkloadAccount CLI profile
- `-M html json` generates both HTML (human-readable report) and JSON (machine-readable for further processing)
- `--output-directory` sets the output location

---

## Findings summary

| Severity | Count | Examples |
|---|---|---|
| Critical | Multiple | Root account has active access keys, MFA not enabled on all IAM users |
| High | Multiple | No CloudTrail enabled, no GuardDuty, public S3 buckets, no VPC flow logs on default VPC |
| Medium | Multiple | Password policy not configured, no AWS Config, missing service-specific logging |
| Low | Multiple | Tags missing, rotation policies not set |

---

## Critical and high findings breakdown

### IAM

- Root account usage: root account was used for API calls. Root should never be used for day-to-day operations. Anything the root account does is unauditable by standard IAM logging.
- IAM users without MFA: any IAM user without MFA is a credential theft away from account compromise.
- No IAM password policy: default password policy in AWS is permissive. Without a custom policy, users can set weak passwords.

### Logging and visibility

- No CloudTrail: without CloudTrail, there's no record of API calls (who created what, when, from where). This is the single most impactful missing control. You cannot do incident response without it.
- No GuardDuty: GuardDuty analyzes CloudTrail logs, VPC flow logs, and DNS logs for threat indicators. Without it, there's no automated detection of things like credential exfiltration, crypto mining, or unusual API call patterns.
- VPC flow logs missing on default VPC: the default VPC had no flow logs. Any traffic through it is invisible.

### S3

- Public S3 buckets: at least one S3 bucket was accessible publicly. Public S3 access is a common source of data exposure incidents.
- No S3 bucket logging: object-level logging off means you can't see who accessed or modified files in the bucket.

### Account level

- No AWS Config: AWS Config tracks resource configuration changes over time. Without it, you can't tell when a security group rule was added or a bucket was made public.
- No billing alerts: no cost anomaly detection configured.

---

## Remediation roadmap

Organized by severity: fix Critical first, then High, then Medium.

### Critical (fix immediately)

| Finding | Fix |
|---|---|
| Root account has active access keys | Delete root access keys. Root should only be used via console with MFA for break-glass scenarios. |
| IAM users without MFA | Enable MFA on all IAM users. Use a policy that denies all actions unless `aws:MultiFactorAuthPresent = true`. |

### High (fix next)

| Finding | Fix |
|---|---|
| No CloudTrail | Enable CloudTrail in all regions, log to S3, enable log file validation, enable CloudWatch integration. |
| No GuardDuty | Enable GuardDuty. It's low-cost relative to the detection value. Connect to Security Hub for centralized findings. |
| Public S3 bucket | Enable S3 Block Public Access at the account level. Review existing buckets and remove public ACLs. |
| No VPC flow logs on default VPC | Enable flow logs on default VPC or delete the default VPC entirely if it's not being used. |

### Medium (fix after high)

| Finding | Fix |
|---|---|
| No IAM password policy | Set minimum 14-character passwords, require uppercase, lowercase, numbers, symbols. Require rotation every 90 days. |
| No AWS Config | Enable AWS Config with a conformance pack (CIS AWS Foundations or NIST 800-53). |
| Missing service logging | Enable access logging on all S3 buckets, ELB access logs, and CloudFront logs. |

---

## Compliance mapping

Prowler automatically maps every finding to compliance frameworks:

| Framework | Coverage |
|---|---|
| CIS AWS Benchmark v1.5 | IAM, logging, networking, monitoring |
| NIST 800-53 | AU (audit), AC (access control), SI (system integrity) |
| PCI DSS v3.2.1 | Requirement 10 (logging), Requirement 7 (access control) |
| HIPAA | §164.312 (technical safeguards) |
| ISO 27001 | A.9 (access control), A.12 (operations security) |

---

## Screenshots

### 1. Prowler running
![Prowler running](screenshots/prowler_running.png)

Prowler executing the scan against the WorkloadAccount. The tool iterates through every supported check across IAM, S3, EC2, VPC, CloudTrail, GuardDuty, and more. Each check outputs pass/fail in real time.

For multi-account environments, Prowler supports org-wide scans using the AWS Organizations integration. The single-account workflow shown here is the standard starting point for a point-in-time assessment.

---

### 2. Scan completion output
![Scan output](screenshots/scan_output.png)

Final scan summary: 797 total findings, 364 passed, 433 failed, 123 resources scanned. The output also shows the paths to the generated HTML and JSON report files.

433 failures on a lab account is expected. The number that matters is the critical and high count. Many of the medium and low findings share a root cause, so fixing one thing (like enabling CloudTrail) reduces the impact of a dozen others.

---

### 3. Critical findings — page 1
![Critical fail 1](screenshots/Critical_fail_1.png)

First set of critical severity findings from the HTML report. Critical findings in Prowler represent direct paths to account compromise or major data exposure, things like root access key usage and missing MFA.

**Fix:** Delete root access keys first. If they exist, they are the highest-priority finding in the entire report. Root credentials bypass all IAM permissions and policies, and there is no legitimate use case for API access via root.

---

### 4. Critical findings — page 2
![Critical fail 2](screenshots/Critical_fail_2.png)

Additional critical findings. Each entry in the HTML report includes the check name, the resource that failed, the severity, and which compliance frameworks the finding maps to.

**Fix:** Use the compliance framework column to prioritize within the critical tier. Findings mapped to PCI DSS or NIST 800-53 AC controls represent regulatory risk on top of the security risk, so those move to the front of the queue.

---

### 5. High severity findings — page 1
![High fail 1](screenshots/high_fail_1.png)

High severity findings starting with logging gaps. Missing CloudTrail is at the top. Without it, every other detective control is blind.

**Fix:** Enable CloudTrail in all regions before addressing anything else in the high tier. Until CloudTrail is running, there is no API call history to investigate. Enable log file integrity validation and ship logs to S3 with object lock to prevent tampering.

---

### 6. High severity findings — page 2
![High fail 2](screenshots/high_fail_2.png)

More high findings: missing GuardDuty, S3 public access, and IAM configuration issues. These represent significant risk but are typically fixable with specific service configurations rather than architectural changes.

**Fix:** Enable GuardDuty before closing the high-severity backlog. It connects to CloudTrail, VPC flow logs, and DNS logs automatically once enabled. For S3 public access, use `aws s3api put-public-access-block --account-id <id> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` to block all public access at the account level in one command.

---

### 7. High severity findings — page 3
![High fail 3](screenshots/high_fail_3.png)

Additional high severity findings across IAM and networking controls.

**Fix:** IAM findings at high severity typically mean access is broader than intended: missing permission boundaries, overly permissive policies, or access keys without rotation. Work through these by pulling the specific policy ARN from each finding and auditing what permissions are actually in use.

---

### 8. Account-level failures
![Account fail](screenshots/account_fail.png)

Account-level findings covering controls that apply to the AWS account itself rather than specific resources: password policy, root account controls, and support plan configuration.

**Fix:** Set a custom IAM password policy requiring a minimum of 14 characters. The default AWS policy is permissive. For the support plan, a Business tier subscription enables full Trusted Advisor checks, which surfaces additional security findings beyond what Prowler covers.

---

### 9. VPC-related failures
![VPC fail](screenshots/vpc_fail.png)

VPC-specific findings: default VPC still exists and has no flow logs, security group rules are overly permissive, and the default security group has inbound rules (it shouldn't). The default VPC is a known risk in AWS accounts that haven't been hardened. It's wide open by default.

**Fix:** The cleanest fix is to delete the default VPC in every region where it's not in use. If deletion isn't possible, remove all inbound rules from the default security group and enable flow logs. Any resource accidentally deployed into the default VPC ends up in a far less controlled environment than a purpose-built VPC.

---

## Key takeaways

Running Prowler against a lab account that I built myself was useful precisely because I knew what I had deployed. The findings weren't surprises. They confirmed what I already knew was missing (no CloudTrail, no GuardDuty) and flagged a few things I hadn't thought about (default VPC configuration, S3 logging gaps).

In a real engagement, the value is in the triage. 433 failures sounds bad, but most of them are medium and low severity, and many of them share a root cause. Fixing CloudTrail alone would resolve or reduce the impact of dozens of other findings. Understanding how to read a Prowler report and prioritize remediation is more useful than knowing the raw failure count.

---

## Skills demonstrated

- Cloud security posture management (CSPM) with Prowler
- AWS security assessment (IAM, logging, network, S3, account-level controls)
- Finding triage by severity and business impact
- Compliance framework mapping (CIS, NIST 800-53, PCI DSS, HIPAA, ISO 27001)
- Remediation planning and prioritization
- AWS CLI profile-based multi-account tooling
- Understanding of AWS detective controls (CloudTrail, GuardDuty, Config)
