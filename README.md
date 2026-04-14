# Prowler Cloud Security Audit

Automated cloud security posture management (CSPM) scan of an AWS WorkloadAccount using Prowler v3.11.3. Produced 797 findings across IAM, network, logging, and account configuration — triaged by severity with a remediation roadmap.

---

## What this is

After building out the AWS environment (VPC, IAM roles, S3 buckets), I ran Prowler against the WorkloadAccount to audit the security posture. The goal was to see what a real CSPM tool flags on a lab AWS account and understand how to prioritize and remediate findings.

Prowler checks AWS resources against multiple compliance frameworks simultaneously — CIS AWS Benchmark, NIST 800-53, PCI DSS, HIPAA, and ISO 27001. Every finding maps to one or more of these standards.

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

- Root account usage: root account was used for API calls. Root should never be used for day-to-day operations — anything the root account does is unauditable by standard IAM logging.
- IAM users without MFA: any IAM user without MFA is a credential theft away from account compromise.
- No IAM password policy: default password policy in AWS is permissive. Without a custom policy, users can set weak passwords.

### Logging and visibility

- No CloudTrail: without CloudTrail, there's no record of API calls — who created what, when, from where. This is the single most impactful missing control. You cannot do incident response without it.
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

Organized by severity — fix Critical first, then High, then Medium.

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

Prowler executing the scan against the WorkloadAccount. The tool iterates through every supported check — IAM, S3, EC2, VPC, CloudTrail, GuardDuty, and more. Each check outputs pass/fail in real time.

---

### 2. Scan completion output
![Scan output](screenshots/scan_output.png)

Final scan summary: 797 total findings, 364 passed, 433 failed, 123 resources scanned. The output also shows the paths to the generated HTML and JSON report files.

---

### 3. Critical findings — page 1
![Critical fail 1](screenshots/Critical_fail_1.png)

First set of critical severity findings from the HTML report. Critical findings in Prowler are those that represent direct paths to account compromise or major data exposure — things like root access key usage and missing MFA.

---

### 4. Critical findings — page 2
![Critical fail 2](screenshots/Critical_fail_2.png)

Additional critical findings. Each entry in the HTML report includes the check name, the resource that failed, the severity, and which compliance frameworks the finding maps to.

---

### 5. High severity findings — page 1
![High fail 1](screenshots/high_fail_1.png)

High severity findings starting with logging gaps. Missing CloudTrail is at the top — this is the most impactful finding because without it, every other detective control is blind.

---

### 6. High severity findings — page 2
![High fail 2](screenshots/high_fail_2.png)

More high findings: missing GuardDuty, S3 public access, and IAM configuration issues. These represent significant risk but are typically fixable with specific service configurations rather than architectural changes.

---

### 7. High severity findings — page 3
![High fail 3](screenshots/high_fail_3.png)

Additional high severity findings across IAM and networking controls.

---

### 8. Account-level failures
![Account fail](screenshots/account_fail.png)

Account-level findings — controls that apply to the AWS account itself rather than specific resources. Password policy, root account controls, and support plan configuration.

---

### 9. VPC-related failures
![VPC fail](screenshots/vpc_fail.png)

VPC-specific findings: default VPC still exists and has no flow logs, security group rules are overly permissive, and the default security group has inbound rules (it shouldn't). The default VPC is a known risk in AWS accounts that haven't been hardened — it's wide open by default.

---

## Key takeaways

Running Prowler against a lab account that I built myself was useful precisely because I knew what I had deployed. The findings weren't surprises — they confirmed what I already knew was missing (no CloudTrail, no GuardDuty) and flagged a few things I hadn't thought about (default VPC configuration, S3 logging gaps).

In a real engagement, the value is in the triage. 433 failures sounds bad, but most of them are medium and low severity, and many of them share a root cause — fixing CloudTrail alone would resolve or reduce the impact of dozens of other findings. Understanding how to read a Prowler report and prioritize remediation is more useful than knowing the raw failure count.

---

## Skills demonstrated

- Cloud security posture management (CSPM) with Prowler
- AWS security assessment (IAM, logging, network, S3, account-level controls)
- Finding triage by severity and business impact
- Compliance framework mapping (CIS, NIST 800-53, PCI DSS, HIPAA, ISO 27001)
- Remediation planning and prioritization
- AWS CLI profile-based multi-account tooling
- Understanding of AWS detective controls (CloudTrail, GuardDuty, Config)
