# Prowler Cloud Security Audit

Automated cloud security posture management (CSPM) scan of an AWS account using Prowler v3.11.3. The scan ran 301 checks across all 17 enabled regions and produced 797 results (364 passed, 433 failed). I de-duplicated the failures into 59 distinct issues, grouped them by root cause, and built a prioritized remediation plan.

---

## Overview

After my IAM cross-account and VPC projects, I ran Prowler against the WorkloadAccount to audit its security posture. The VPC resources had already been torn down to avoid NAT gateway charges, so the scan reflects the account itself: its root user, IAM, account-level settings, region-level security services, and the default VPCs AWS creates in every region.

The goal was to learn how a CSPM tool reports findings and, more importantly, how to triage them: separate real risk from noise, find shared root causes, and decide what to fix first.

---

## Scan details

| Detail | Value |
|---|---|
| Tool | Prowler v3.11.3 (installed with pip on Windows) |
| Account scanned | WorkloadAccount (943193395057) |
| Identity used | `terraform.deployer` IAM user via the `workload` CLI profile |
| Regions | All 17 enabled regions |
| Checks run | 301 |
| Results | 797 (364 PASS, 433 FAIL), plus 4 manual-check INFO items |
| Distinct failing checks | 59 |
| Resources scanned | 123 |
| Output formats | HTML (report) and JSON (data) |

---

## Setup and scan command

Prowler is a Python tool. Installing it on Windows initially failed because some of its file paths exceed Windows' 260-character limit, so I enabled long path support (PowerShell as Administrator) and reinstalled:

```powershell
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1 -PropertyType DWORD -Force
pip install prowler --force-reinstall
prowler --version
```

```powershell
prowler aws --profile workload -M html json --output-directory ~/Desktop/prowler-output
```

- `--profile workload` authenticates as the WorkloadAccount profile
- `-M html json` writes an HTML report for review and JSON for processing
- No region filter, so every enabled region is checked

Before trusting the results, I confirmed the account ID and caller identity Prowler printed at startup.

---

## Results by severity

| Severity | FAIL | PASS | What failed |
|---|---|---|---|
| Critical | 2 | 1 | WorkloadAccount root user has no MFA (standard and hardware-MFA checks) |
| High | 37 | 317 | No CloudTrail trail (17 regions), default security groups allow traffic (17 regions), AdministratorAccess attached (user and `OrganizationAccountAccessRole`), S3 account-level Block Public Access not configured |
| Medium | 353 | 44 | Default VPC settings, GuardDuty/Config/Security Hub/Inspector off, no password policy, no CloudWatch alarms, encryption defaults |
| Low | 41 | 2 | Access Analyzer and Macie off, no S3 data-event logging, policy attached directly to a user |

Notable passes: the root user has **no access keys** and **had not been used** recently.

---

## Triage: 433 failures, 59 issues

Many checks run once per region, so a single missing setting shows up 17 times. 20 checks failed in all 17 regions, accounting for 340 of the 433 failures. Grouping by root cause:

| Root cause | FAIL rows | Notes |
|---|---|---|
| AWS default VPCs in every region | 174 | Default security groups allow traffic, default NACLs allow all ports (including 22 and 3389), default subnets assign public IPs, no flow logs, no private subnets |
| Detection services not enabled | 102 | GuardDuty, AWS Config, Security Hub, Inspector, Access Analyzer, Macie (per region) |
| Services not in use / judgment calls | 88 | Athena and Glue encryption settings, Elastic Disaster Recovery, Backup, Incident Manager, premium support |
| No CloudTrail trail, and the CloudWatch alarms that depend on it | 35 | One fix (an org-wide multi-region trail sent to CloudWatch Logs) unlocks the alarm checks |
| EBS default encryption off | 17 | Per region |
| No IAM password policy | 7 | Length, complexity, reuse, expiry |
| Individual IAM and account issues | 10 | Root MFA, AdministratorAccess on `terraform.deployer` and `OrganizationAccountAccessRole`, S3 Block Public Access, contact details |

I did this grouping by parsing the JSON output, which is what the machine-readable format is for.

---

## Key findings

### Critical: root user without MFA

The WorkloadAccount was created through AWS Organizations, so AWS generated its root user automatically. No password was ever set, but anyone with access to the account's email inbox could use "Forgot password" and take full control with no MFA in the way. The email used plus-addressing on a personal Gmail account, which made that inbox the effective key to the account.

### High: no CloudTrail trail

No trail was logging in any region. AWS keeps 90 days of management events in CloudTrail Event History by default, but without a trail there is no long-term, tamper-evident record in S3, no data events, and nothing for CloudWatch alarms or GuardDuty-style analysis to build on. This is the foundation of incident response.

### High: standing administrator access

Two identities had the AWS-managed `AdministratorAccess` policy: the `terraform.deployer` IAM user (with a long-lived access key) and the `OrganizationAccountAccessRole` that Organizations creates for the management account. The scan itself ran with admin credentials, even though a scanner only needs read access.

### High: default security groups and S3 Block Public Access

The default security group in each region's default VPC allowed traffic, and account-level S3 Block Public Access was not configured. No buckets existed at scan time, but the account-level setting is the guardrail that stops any future bucket from being made public.

---

## Remediation plan

Ordered by risk to this account, not only by Prowler's severity label.

| Priority | Fix | Clears |
|---|---|---|
| 1 | Remove member-account root credentials with centralized root access management (or set MFA, ideally hardware, on the root user) | Critical root MFA findings |
| 2 | Enable an organization-wide, multi-region CloudTrail trail to a dedicated log-archive bucket with log file validation, and send it to CloudWatch Logs | CloudTrail findings and the dependent CloudWatch alarm checks |
| 3 | Remove standing admin: delete the `terraform.deployer` user, deploy through role assumption, scope or restrict `OrganizationAccountAccessRole` | AdministratorAccess and user-policy findings |
| 4 | Turn on S3 Block Public Access for the whole account (one command, below) | S3 account-level finding |
| 5 | Delete the default VPC in every region (or strip the default security group's rules and add flow logs where a default VPC must stay) | About 174 default-VPC findings |
| 6 | Enable GuardDuty, Security Hub, and AWS Config organization-wide through a delegated administrator account; enable EBS default encryption | About 119 detection and encryption findings |
| 7 | Document and suppress findings for services that aren't used (Athena, Glue, DRS) with Prowler's allowlist | About 88 judgment-call findings |

```bash
aws s3control put-public-access-block \
  --account-id 943193395057 \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

The final step of any remediation is re-running Prowler to confirm each FAIL turns into a PASS.

---

## Compliance mapping

Prowler maps every check to multiple frameworks. Findings in this scan mapped to frameworks including:

| Framework | Relevance |
|---|---|
| CIS AWS Foundations Benchmark (1.4, 1.5, 2.0) | Concrete AWS configuration baseline |
| NIST 800-53 (Rev 4 and 5), NIST 800-171, NIST CSF | Federal and DoD-aligned control catalogs |
| FedRAMP Low and Moderate | Cloud services used by the US government |
| AWS Foundational Security Best Practices, Well-Architected Security Pillar | AWS's own guidance |
| PCI DSS 3.2.1, HIPAA, SOC 2, ISO 27001, GDPR | Industry and privacy standards |
| MITRE ATT&CK | Maps findings to attacker techniques |

---

## Screenshots

### 1. Prowler running
![Prowler running](screenshots/prowler_running.png)

Prowler starting the scan with the `workload` profile. The header confirms the account (943193395057), the caller identity (`terraform.deployer`), all regions, and 301 checks. Checking this header is how you confirm a scan is auditing the intended account.

---

### 2. Scan summary
![Scan output](screenshots/scan_output.png)

The HTML report summary: 797 findings, 364 passed, 433 failed, 123 resources, all regions audited.

---

### 3. Critical: root hardware MFA
![Critical fail 1](screenshots/Critical_fail_1.png)

`iam_root_hardware_mfa_enabled` failed: the root user has no MFA, so it also has no hardware MFA, which the stricter CIS level recommends for root.

---

### 4. Critical: root MFA
![Critical fail 2](screenshots/Critical_fail_2.png)

`iam_root_mfa_enabled` failed: the WorkloadAccount root user has no MFA. Fix: remove member-account root credentials centrally, or set MFA on the root user.

---

### 5. High: S3 account-level Block Public Access
![High fail 1](screenshots/high_fail_1.png)

`s3_account_level_public_access_blocks` failed: Block Public Access is not configured for the account. Fix: the `aws s3control put-public-access-block` command above.

---

### 6. High: AdministratorAccess attached
![High fail 2](screenshots/high_fail_2.png)

`iam_aws_attached_policy_no_administrative_privileges` failed: the `AdministratorAccess` policy (`*:*`) is attached in the account. Fix: remove standing admin and grant scoped permissions through roles.

---

### 7. High: default security group allows traffic
![High fail 3](screenshots/high_fail_3.png)

`ec2_securitygroup_default_restrict_traffic` failed in ap-southeast-1, one of 17 identical findings (one per region's default VPC). Fix: delete unused default VPCs, or remove all rules from the default security group.

---

### 8. Account contact details
![Account fail](screenshots/account_fail.png)

`account_maintain_different_contact_details_to_security_billing_and_operations` (medium) failed: no separate security, billing, and operations contacts are set, so AWS security notices may not reach the right person.

---

### 9. Default VPC subnet layout
![VPC fail](screenshots/vpc_fail.png)

`vpc_subnet_separate_private_public` (medium) failed in ca-central-1: the default VPC has only public subnets. This is one of the default-VPC findings repeated in every region.

---

## Key takeaways

- **The raw failure count is misleading.** 433 failures came down to 59 distinct checks, and about 40% of the failures came from AWS's default VPCs.
- **Severity needs context.** Unused-service findings (Athena, Glue) are labeled medium but carry little risk here, while the critical root MFA finding is a direct path to full account takeover.
- **A few fixes clear most of the list.** Deleting default VPCs, enabling org-wide detection services, and adding a CloudTrail trail account for most of the failures.
- **The scan matched what I built.** Both admin identities it flagged were ones I created or relied on in my IAM and VPC projects.

---

## Known gaps and what I'd change in production

- **Scanner permissions:** I scanned with an AdministratorAccess user. A scanner only needs read access; I'd run it through a read-only audit role (SecurityAudit plus ViewOnlyAccess), such as the SecurityAuditRole from my IAM cross-account project.
- **Prowler version:** pip installed v3.11.3, likely because newer Prowler releases didn't support my Python 3.13 at the time. A real assessment should use the current release, installed in an isolated environment (virtual environment, pipx, or the official container).
- **Point in time:** this was a single scan with no remediation or re-scan. In production, scans run on a schedule across every account in the organization, findings flow into Security Hub or a SIEM, and each finding becomes a ticket with an owner.
- **Validation:** fixes should be verified by re-running Prowler and confirming FAIL becomes PASS.
- **Accepted risk:** findings for unused services should be documented and suppressed in an allowlist instead of being left in every report.

---

## Skills demonstrated

- Cloud security posture management (CSPM) with Prowler
- AWS security assessment across IAM, logging, networking, S3, and account-level controls
- Finding triage: de-duplication, root-cause grouping, and context-based prioritization
- Parsing JSON scan output for analysis
- Remediation planning
- Compliance framework mapping (CIS, NIST 800-53, FedRAMP, PCI DSS, HIPAA, ISO 27001)
- AWS CLI profile-based tooling
