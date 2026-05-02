# Application Security Posture Management — Feature & Functionality Survey

> Candidate #411 · Researched: 2026-05-02

## Solutions Analysed

| Tool | Type | Licence / Model | URL |
|------|------|-----------------|-----|
| Cycode | SaaS | Commercial | https://cycode.com |
| Apiiro | SaaS | Commercial (enterprise) | https://apiiro.com |
| Aikido Security | SaaS | Commercial (SMB/mid-market) | https://www.aikido.dev |
| AccuKnox | SaaS / CNAPP | Commercial | https://www.accuknox.com |
| ArmorCode | SaaS | Commercial (enterprise) | https://www.armorcode.com |
| CrowdStrike (Falcon AppSec) | Enterprise SaaS | Commercial | https://www.crowdstrike.com |

## Feature Analysis by Solution

### Cycode

**Core features**
- Integrated Application Security Testing (AST) and ASPM with a Context Intelligence Graph connecting code, pipelines, artifacts, and cloud environments
- SAST, SCA, IaC scanning, secret detection, and container image scanning in a unified platform
- Software supply chain risk mapping: traces dependencies, build pipelines, and third-party components from source to production artifact
- Findings normalisation: deduplicates alerts across multiple scanners into a common risk schema
- Risk prioritisation using asset criticality, reachability analysis, and business impact weighting

**Differentiating features**
- Context Intelligence Graph maps relationships between code changes, exposed APIs, identity permissions, and sensitive data flows — enabling policy enforcement at the code-change level
- AI-generated fix guidance surfaced directly in the pull request rather than routed to a security portal
- Supply chain provenance tracking: identifies which code commits introduced a vulnerable dependency across the full build pipeline

**UX patterns**
- Developer-facing PR annotations showing security findings inline with actionable remediation steps
- Security team dashboard with risk score trends, SLA compliance, and policy violation tracking
- SBOM (Software Bill of Materials) generation and export for compliance and customer due diligence

**Integration points**
- GitHub, GitLab, Bitbucket, and Azure DevOps for CI/CD pipeline integration
- Jira and ServiceNow for remediation ticket creation
- Snyk, Semgrep, Checkmarx, and other scanners via data connectors

**Known gaps**
- Runtime reachability data is available but requires additional configuration versus some competitors
- Enterprise-focused pricing makes it inaccessible for smaller engineering teams
- Initial onboarding complexity due to breadth of scanner integrations to configure

**Licence / IP notes**
- Proprietary SaaS. No open-source components. Context Intelligence Graph is a proprietary data model.

---

### Apiiro

**Core features**
- Enterprise risk governance platform with a Risk Graph connecting code changes, API exposures, sensitive data flows, and identity permissions
- Pre-commit risk detection: flags high-risk code changes before merge using the Risk Graph context
- Policy engine: define and auto-enforce rules (e.g., "no high-severity findings in PCI-scoped services before merge")
- DAST findings correlated with SAST to confirm exploitability before escalation
- Compliance mapping: automatically maps findings to SOC 2, PCI-DSS, ISO 27001, and NIST frameworks

**Differentiating features**
- Risk Graph provides the deepest code-to-cloud context mapping of any ASPM vendor
- Material change detection: identifies which code changes are "risky" based on what they touch (auth, crypto, PII handling) rather than purely on scanner output
- Full audit trail for every security decision, approval, and exception for compliance examination

**UX patterns**
- Risk-ranked finding queue with one-click context expansion showing which assets are affected
- Policy configuration wizard with plain-English rule authoring
- Executive risk dashboard with trend lines for open high-risk findings and time-to-remediation

**Integration points**
- GitHub, GitLab, Bitbucket for SCM integration
- AWS, GCP, and Azure for cloud context enrichment
- Snyk, Checkmarx, Veracode, and Wiz via scanner connectors

**Known gaps**
- Deep contextual analysis requires significant data ingestion at initial deployment — time-to-value can be weeks
- Premium enterprise pricing limits accessibility for mid-market buyers
- Heavy reliance on Risk Graph means less value if only a subset of connectors are deployed

**Licence / IP notes**
- Proprietary SaaS. Risk Graph is a core proprietary asset. No open-source components.

---

### Aikido Security

**Core features**
- Unified security scanning platform designed for SMB and mid-market engineering teams
- Reachability analysis: determines which reported vulnerabilities are actually reachable from internet-exposed entry points, dramatically reducing false positives
- Code, container, IaC, and cloud misconfiguration scanning in one dashboard
- License compliance scanning: flags open-source licence violations alongside security vulnerabilities
- Auto-triage: AI-assisted dismissal of findings determined to be non-exploitable in the specific deployment context

**Differentiating features**
- Low-noise alert focus: reachability analysis is the primary differentiator — teams see only findings that matter in their actual environment
- Quick onboarding: typically connected and scanning within hours versus days for enterprise alternatives
- Simple, transparent pricing accessible to smaller engineering teams

**UX patterns**
- Finding dashboard sorted by reachability and severity rather than raw CVSS score
- GitHub and GitLab PR checks that block merges only for confirmed reachable high-severity findings
- Weekly digest email summarising new findings and closed issues for busy engineering leads

**Integration points**
- GitHub, GitLab, and Bitbucket for SCM and PR integration
- Slack for real-time alerts on critical findings
- Jira and Linear for ticket creation

**Known gaps**
- Less depth in supply chain provenance analysis compared with Cycode or Apiiro
- Runtime telemetry integration is limited; reachability analysis is static rather than observed at runtime
- Fewer scanner connector options than enterprise ASPM platforms

**Licence / IP notes**
- Proprietary SaaS. No open-source components.

---

## Cross-Cutting Feature Themes

### Table-Stakes Features
- Unified findings dashboard ingesting results from SAST, DAST, SCA, and IaC scanners
- Finding deduplication and normalisation across heterogeneous scanner outputs
- Risk prioritisation combining CVSS severity with asset criticality and exposure context
- CI/CD pipeline integration blocking merges on policy-violating findings
- Compliance framework mapping (SOC 2, PCI-DSS, ISO 27001, NIST)
- Developer-facing remediation guidance delivered within the existing code review workflow

### Differentiating Features
- Code-to-cloud context graph linking findings to affected business assets and data flows
- Runtime reachability analysis reducing false positives to findings actually exploitable in production
- Pre-commit risk detection preventing high-risk code from entering the main branch
- Supply chain provenance mapping tracing vulnerable dependencies through the full build pipeline
- AI-generated fix guidance surfaced inline in pull requests rather than in a separate security portal

### Underserved Areas / Opportunities
- Mid-market ASPM combining reachability analysis with polished developer UX at accessible pricing
- Open-source ASPM aggregation layer for teams wanting to self-host their finding correlation without vendor lock-in
- Compliance-as-code: policy definitions version-controlled alongside application code and enforced automatically in CI/CD
- ASPM for mobile applications where DAST and runtime telemetry have different collection mechanisms

### AI-Augmentation Candidates
- Automated fix generation: AI-written code patches for common vulnerability classes surfaced in the PR
- Risk narrative generation: plain-language explanation of why a finding is high-priority for developer context
- Anomalous code change detection: ML-flagging commits that deviate from historical patterns for security review
- Attack path simulation: AI-modelling how a confirmed vulnerability could be exploited across the Risk Graph

## Legal & IP Summary

ASPM is a relatively new category; no dominant patents have been identified. The underlying techniques — SAST, DAST, SCA, and IaC scanning — are well-established with open-source implementations (Semgrep under LGPL, OWASP ZAP under Apache 2.0, Trivy under Apache 2.0). Risk graph construction and reachability analysis are proprietary implementations by each vendor but the concepts are published in academic security research. A new entrant can build an ASPM aggregation and prioritisation layer using open-source scanner outputs without infringing any known patents. The primary competitive moat is the breadth of pre-built scanner connectors and the quality of the risk-scoring model, neither of which is patent-protected. Building on Semgrep (LGPL) or OWASP tools (Apache 2.0) as the scanning backbone is feasible without copyleft obligations for the application layer if integration is via standard interfaces.

## Recommended Feature Scope

**Must-have (MVP)**:
- Scanner connector library ingesting findings from at least Snyk, Semgrep, Trivy, and OWASP ZAP via standard output formats
- Finding normalisation and deduplication into a common risk schema
- Risk prioritisation combining CVSS score with asset criticality and public exposure context
- CI/CD integration blocking deployments on policy-violating findings (GitHub Actions and GitLab CI at minimum)
- Developer-facing PR annotation surfacing findings inline with remediation links
- Compliance mapping to SOC 2, PCI-DSS, and ISO 27001

**Should-have (v1.1)**:
- Reachability analysis reducing false-positive noise by confirming which vulnerabilities are accessible from internet-facing entry points
- Policy engine for defining and auto-enforcing security gates per environment and code scope
- SBOM generation and export for customer due diligence and regulatory compliance
- Jira and ServiceNow remediation ticket creation with finding context pre-populated
- SLA tracking: open high-severity finding age and time-to-remediation dashboards

**Nice-to-have (backlog)**:
- Code-to-cloud context graph mapping findings to business assets and data flows
- AI-generated fix code patches for common vulnerability patterns
- Supply chain provenance mapping for open-source dependency vulnerabilities
- Runtime telemetry integration via eBPF probes to confirm runtime reachability
- Attack path simulation modelling how a finding could be exploited through the application graph
