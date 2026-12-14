# DoD-Inspired DevSecOps Pipeline

A portfolio lab that demonstrates container vulnerability triage, infrastructure policy checks, and source analysis using GitHub Actions, Trivy, Checkov, and SonarQube Community Build.

## Architecture

```mermaid
flowchart TD
    Git["GitHub repository"]
    CI["GitHub Actions"]
    Test["Python unit tests and container smoke tests"]
    Trivy["Trivy image gate"]
    Checkov["Checkov Terraform policy gate"]
    Reports["GitHub Actions report artifacts"]
    Sonar["Local SonarQube quality gate"]
    ASFF["Example Security Hub finding"]

    Git --> CI
    CI --> Test --> Trivy
    CI --> Checkov
    Trivy --> Reports
    Checkov --> Reports
    Git -->|Local checkout| Sonar
    Reports -. illustrates findings handoff .-> ASFF
```

## Verified results

| Check | Evidence |
| --- | --- |
| GitHub Actions | The container and Terraform jobs passed in [run 49350297258](https://github.com/tumentafranklin-rgb/dod-inspired-devsecops-pipeline/actions/runs/49350297258). GitHub retained `trivy-report` and `checkov-report` as artifacts. |
| Trivy before the fix | The local gate blocked the original image on `CVE-2025-47273`. The scanner attributed it to `setuptools` metadata vendored by pip. |
| Trivy after the fix | Removing unused pip cleared the finding and the gate passed. The report still showed 47 high-severity Debian package findings with no listed fixed version at scan time. |
| HTTP smoke test | The pip-free image returned `200` for `/healthz` and `/version`, and `404` for an unknown route. |
| Checkov regression test | The baseline passed four S3 public-access checks. A temporary copy with `block_public_policy = false` failed `CKV_AWS_54` and passed the other three. |
| SonarQube | Local analysis of `app.py` completed successfully and returned `QUALITY GATE STATUS: PASSED`. |
| Security Hub CSPM | AWS reported the service was disabled in Ohio. The AWS CLI validated the shape of the synthetic ASFF example offline. No finding was imported. |

The image gate blocks high and critical findings with a listed fix and retains all high and critical findings for review. Scan results can change as vulnerability databases are updated.

## NIST SP 800-53 Rev. 5 control mapping

| Control | Lab evidence |
| --- | --- |
| **RA-5 — Vulnerability Monitoring and Scanning** | Trivy scans the built image and retains a report for review. |
| **SI-2 — Flaw Remediation** | The same gate blocked the original image and passed after unused pip was removed and the image was rebuilt. |
| **CM-6 — Configuration Settings** | Checkov verifies the four selected S3 public-access settings and detects a regression in the static Terraform fixture. |
| **SA-11 — Developer Testing and Evaluation** | Unit tests, HTTP smoke tests, scan reports, and the local SonarQube analysis provide development-time evidence. |

This maps selected lab activities to portions of the controls. It does not represent a DoD authorization or a full compliance assessment. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## Reproduce the checks

1. Run `python3 -m unittest -v`.
2. Build the pinned image with `docker build -t devsecops-lab:local .`. Run `bash scan-image.sh devsecops-lab:local reports/trivy.json`.
3. Run `terraform -chdir=infra init -backend=false` and `terraform -chdir=infra validate`. Use the Checkov command in `.github/workflows/security-ci.yml` to scan the same four rules locally. The Terraform fixture is for static scanning.
4. In a local SonarQube Community Build instance, create project `DoD-Inspired-DevSecOps-Pipeline` and a project analysis token. Run SonarScanner from the repository root with `SONAR_HOST_URL` and `SONAR_TOKEN` set in your environment. The committed properties file makes the scanner wait for the quality gate.
5. Validate `securityhub-finding.example.json` with `aws securityhub batch-import-findings --region us-east-2 --cli-input-json file://securityhub-finding.example.json --generate-cli-skeleton output`. The command validates the request shape offline and returns a sample response.
