# Standards & API Reference

> Project: Application Security Posture Management (ASPM) · Generated: 2026-05-03

## Industry Standards & Specifications

### ISO Standards

**ISO 27001:2022 — Information Security Management System**
https://www.iso.org/standard/27001
Updated in October 2022 to include comprehensive application security controls across the full software development lifecycle. Includes specific requirements for vulnerability scanning during development, testing, and post-deployment phases.

**ISO 27002:2022 — Information Security Code of Practice**
https://www.iso.org/standard/27002
Provides guidance on implementation of controls in ISO 27001, including detailed recommendations on vulnerability management, patch management, and security testing practices.

**ISO/IEC 5962:2021 — Software Package Data Exchange (SPDX)**
https://www.iso.org/standard/81870.html
International standard recognizing SPDX as the official format for software package metadata, licensing, and supply chain information. Essential for normalizing component data across ASPM tools.

### W3C & IETF Standards

**RFC 7231 — HTTP/1.1 Semantics and Content**
https://tools.ietf.org/html/rfc7231
Foundational standard for HTTP-based API communication used by all RESTful ASPM integrations and scanning tools.

**RFC 8288 — Web Linking**
https://tools.ietf.org/html/rfc8288
Standard for linking resources in APIs, particularly relevant for pagination and resource navigation in ASPM API integrations.

**OpenAPI Specification 3.1**
https://www.openapis.org/
De facto standard for documenting REST APIs. Over 82% of organizations use REST with OpenAPI. Essential for ASPM platform APIs and scanner integrations.

### Data Model & API Specifications

**CycloneDX Bill of Materials (BOM) Standard (ECMA-424)**
https://cyclonedx.org/
Full-stack SBOM standard endorsed by U.S. federal cybersecurity order. Supports Software BOM (SBOM), Vulnerability Exchange (VEX), and Operations BOM (OBOM). Available in JSON, XML, and Protocol Buffers. Essential for component inventory and vulnerability data normalization in ASPM.

**SPDX (Software Package Data Exchange) 3.0**
https://spdx.dev/
International open standard (ISO/IEC 5962:2021) for software component metadata, licensing, and supply chain information. Available in JSON, YAML, RDF/XML, and tag-value formats. Alternative to CycloneDX for SBOM representation.

**JSON:API Standard**
https://jsonapi.org/
Specification for building APIs in JSON format. Used by Snyk REST API (v3 based on JSON:API with OpenAPI 3.0.3 definition).

**OpenAPI 3.0.3**
https://swagger.io/specification/
Technical specification standard used by Snyk, Semgrep, and other scanning tools for API documentation and integration contracts.

### Security & Application Testing Standards

**OWASP Top 10 (2025)**
https://owasp.org/Top10/
Prioritized list of the 10 most critical web application security risks. Updated annually; 2025 version incorporates CVE analysis and exploitability data.

**OWASP API Security Top 10 (2023)**
https://owasp.org/API-Security/editions/2023/en/0x11-t10/
Specialized OWASP guidance for API-specific security risks, including broken object-level authorization, broken authentication, and unrestricted resource consumption.

**OWASP Application Security Verification Standard (ASVS)**
https://owasp.org/www-project-application-security-verification-standard/
Comprehensive security verification standard for software development. Provides security testing and code review guidelines applicable to ASPM requirements mapping.

**OWASP Dependency-Check**
https://owasp.org/www-project-dependency-check/
Open-source tool for identifying component vulnerabilities by mapping dependencies to publicly disclosed CVEs. Foundation for SCA (Software Composition Analysis) functionality in ASPM.

### Vulnerability Scoring & Assessment Standards

**Common Vulnerability Scoring System (CVSS) v4.0**
https://www.first.org/cvss/
Latest version of the vulnerability severity scoring standard released November 2023. Includes Base, Threat, Environmental, and Supplemental metric groups. Essential for normalizing vulnerability severity across disparate scanners in ASPM.

**CVSS v3.1**
https://www.first.org/cvss/v3.1/specification-document
Widely-used vulnerability scoring standard; still deployed alongside CVSS v4.0 in many organizations.

**Common Vulnerability Enumeration (CVE)**
https://cve.mitre.org/
Standardized identifier for publicly disclosed vulnerabilities. Essential for cross-referencing and deduplicating findings across multiple scanners and tools.

**Common Weakness Enumeration (CWE)**
https://cwe.mitre.org/
Standardized classification of common software weaknesses and bugs. Used for categorizing and analyzing vulnerability patterns across code.

**National Vulnerability Database (NVD)**
https://nvd.nist.gov/vuln-metrics/cvss
NIST-maintained database mapping CVEs to CWEs and CVSS scores. Primary reference for vulnerability intelligence in ASPM.

### Compliance & Governance Standards

**NIST Cybersecurity Framework (CSF) 2.0**
https://www.nist.gov/cyberframework
Voluntary framework providing guidance on managing cybersecurity risk. Includes functions (Govern, Identify, Protect, Detect, Respond, Recover) with specific requirements for vulnerability assessment and management.

**NIST SP 800-53 Revision 5 — Security and Privacy Controls**
https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
Federal standard including controls for vulnerability management (RA-5), flaw remediation (SI-2), and control assessments (CA-2). Widely adopted by government and regulated enterprises.

**NIST SP 800-40 — Guide to Enterprise Patch Management**
https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-40r3.pdf
Guidance on patch management planning and vulnerability remediation workflows.

## Similar Products — Developer Documentation & APIs

### Snyk

**Description:** Developer-first application security platform providing SAST, dependency scanning (SCA), container scanning, and IaC analysis. Covers code, dependencies, containers, and infrastructure vulnerabilities with focus on developer workflow integration.

**API Documentation:** https://docs.snyk.io/snyk-api/rest-api

**SDKs/Libraries:** 
- Snyk CLI (open source): https://github.com/snyk/cli
- SDKs for multiple languages available through npm, pip, and other package managers
- Terraform and Ansible modules for infrastructure-as-code

**Developer Guide:** https://docs.snyk.io/snyk-api/rest-api/getting-started-with-the-rest-api

**Standards:** REST/JSON API based on JSON:API standard, defined with OpenAPI 3.0.3

**Authentication:** API tokens, OAuth 2.0

### Semgrep

**Description:** Fast, open-source static analysis tool supporting 30+ languages. Provides SAST capabilities with highly customizable rule engine; also offers Semgrep App (cloud platform) for centralized scanning, policy management, and findings aggregation.

**API Documentation:** https://semgrep.dev/docs/semgrep-appsec-platform/semgrep-api

**SDKs/Libraries:**
- Semgrep CLI (open source): https://github.com/semgrep/semgrep
- Semgrep Python library: pip install semgrep
- Community rules and integrations: https://semgrep.dev/r

**Developer Guide:** https://semgrep.dev/docs/for-developers/overview

**Standards:** OpenAPI-based REST API; Semgrep rules use declarative YAML syntax compatible with standard YAML tools

**Authentication:** API tokens for Semgrep App

### Checkmarx

**Description:** Enterprise SAST platform supporting 35+ programming languages. Provides code scanning with deep data-flow analysis, policy enforcement, and compliance mapping. Also offers DAST, IAST, and supply chain capabilities.

**API Documentation:** https://checkmarx.com/developers/ (requires login for full documentation)

**SDKs/Libraries:**
- Checkmarx CLI tools
- REST API SDKs available in multiple languages
- Jenkins, GitLab, and GitHub integrations

**Developer Guide:** Checkmarx Developer Community portal with guides and examples

**Standards:** REST API following JSON/XML data models; integrates with Jenkins, TeamCity, and other CI/CD tools

**Authentication:** API keys, OAuth 2.0 for enterprise deployments

### Veracode

**Description:** Comprehensive cloud-based application security platform offering SAST, DAST, SCA, software composition analysis, and manual penetration testing. Covers 100+ languages via binary analysis. Enterprise-focused with strong compliance mapping.

**API Documentation:** https://help.veracode.com/r/r_intro_veracode_apis (requires login)

**SDKs/Libraries:**
- Veracode Java, Python, and Go APIs
- Jenkins, GitLab, CircleCI, and GitHub integrations
- Veracode Command Line Utility

**Developer Guide:** Veracode API reference with authentication and endpoint documentation

**Standards:** REST API with JSON payloads; integrates with SIEM systems via API webhooks

**Authentication:** HMAC-based API credentials

### Cycode

**Description:** Integrated ASPM platform combining AST (SAST, DAST, SCA, SBOM) with supply chain security and risk governance. Builds a "context intelligence graph" correlating code, dependencies, infrastructure, and runtime data.

**API Documentation:** https://cycode.com/cycode-integrations/

**SDKs/Libraries:**
- Cycode CLI
- GitHub Actions, GitLab CI, and Jenkins integrations
- Slack, Jira, and PagerDuty webhooks

**Developer Guide:** Integration documentation available through Cycode docs portal

**Standards:** REST API; supports CycloneDX SBOM ingestion and analysis

**Authentication:** API tokens, OAuth 2.0

### Apiiro

**Description:** Enterprise ASPM platform building a "Risk Graph" correlating code changes, API exposures, data flows, and identity permissions. Integrates deep code analysis with supply chain visibility and policy enforcement.

**API Documentation:** https://apiiro.com/product/integrations/

**SDKs/Libraries:**
- REST APIs for custom integrations
- Pre-built connectors for GitLab, GitHub, Jira, Slack
- CrowdStrike integration for container vulnerability enrichment

**Developer Guide:** API documentation and integration guides in Apiiro developer portal

**Standards:** REST API; integrates with standard DevOps and security tools

**Authentication:** API keys, OAuth 2.0

### Burp Suite

**Description:** Leading web application and API security testing tool. Provides DAST capabilities for web apps, APIs (OpenAPI, GraphQL, SOAP, Postman Collection), and includes automated scanning engine (Burp Scanner).

**API Documentation:** https://portswigger.net/burp/documentation/scanner/api-scanning-reqs

**SDKs/Libraries:**
- Burp Suite extensions (Java-based) for custom scanning and reporting
- REST API for programmatic scanning (Burp Suite Enterprise)
- CLI tools for integration with CI/CD

**Developer Guide:** PortSwigger documentation includes API scanning guides and extension development

**Standards:** Supports OpenAPI 3.x, GraphQL, SOAP WSDL, Postman Collection formats

**Authentication:** API keys (Burp Suite Enterprise)

### OpenVAS

**Description:** Full-featured open-source vulnerability scanner supporting authenticated and unauthenticated testing. Covers infrastructure, networks, and web services with extensive protocol support.

**API Documentation:** https://www.openvas.org/ (open-source project documentation)

**SDKs/Libraries:**
- OpenVAS command-line tools
- OpenVAS Manager REST API
- Python bindings for OpenVAS API

**Developer Guide:** OpenVAS community documentation and GitHub repositories

**Standards:** REST API; supports standard vulnerability formats and CVE/CVSS data

**Authentication:** Username/password or API tokens

### ArmorCode

**Description:** Tool aggregation and ASPM platform providing unified dashboard for multiple scanners, SLA/SLO tracking, metrics, and developer guidance integration. Focuses on metrics and visibility across security programmes.

**API Documentation:** https://www.armorcode.com/integrations

**SDKs/Libraries:**
- Pre-built integrations with 50+ security tools (Snyk, Semgrep, Checkmarx, Veracode, etc.)
- Jira, Azure DevOps, Slack, ServiceNow connectors

**Developer Guide:** Integration and API documentation for custom connectors

**Standards:** REST API; normalizes data from disparate sources

**Authentication:** API keys

## Notes

### Standardization Gaps & Challenges

1. **Vulnerability Data Normalization:** Despite CVSS, CVE, and CWE standards, different scanners produce findings with varying severity levels, categorization, and confidence metrics. ASPM platforms must implement custom normalization layers.

2. **SBOM Format Fragmentation:** While CycloneDX and SPDX are both standardized, adoption is still fragmented. Some SCA tools produce proprietary output; conversion between formats requires custom mapping.

3. **Reachability Analysis Not Standardized:** Runtime data collection and reachability analysis vary significantly across tools (eBPF probes, instrumentation, log analysis). No universal standard exists for representing reachability data.

4. **Policy and Compliance Mapping:** Framework mappings (findings to OWASP Top 10, ISO 27001, PCI-DSS, SOC 2) are performed uniquely by each vendor with no standard schema for expressing policy requirements in machine-readable form.

### Emerging Standards & Evolution

1. **NIST Cybersecurity Framework 2.0** (released February 2024) introduces new governance and risk management functions, expanding vulnerability management considerations beyond purely technical controls.

2. **CVSS v4.0 Consumer Implementation Guide** (January 2026) provides maturity model guidance for using Threat and Environmental metric groups to improve vulnerability prioritization for real-world environments.

3. **SPDX 3.0** (April 2024) enables granular component representation and is expected to improve precision for supply chain vulnerability tracking, though adoption is still ramping.

4. **CycloneDX Enhancements** for AI/ML BOMs and operational BOMs reflect expanding use cases beyond traditional SBOMs.

### Recommendations for Architecture Alignment

1. **Adopt CycloneDX and SPDX 3.0** as primary SBOM formats to ensure compatibility with both commercial and open-source tools.

2. **Implement CVSS v4.0** as the baseline for vulnerability scoring, with fallback support for v3.1 for tool compatibility during transition period.

3. **Use OpenAPI 3.1** for all ASPM platform APIs to ensure RESTful standardization and enable code generation for SDKs.

4. **Map findings to OWASP Top 10 (2025), NIST CSF 2.0, and ISO 27001:2022** automatically to support compliance workflows and accelerate procurement conversations.

5. **Support connectors for primary scanners** (Snyk, Semgrep, Checkmarx, Veracode, Burp Suite, OpenVAS) as MVP to ensure broad tool coverage from day one.

6. **Normalize CVE/CVSS data** to National Vulnerability Database (NVD) as authoritative source for vulnerability intelligence.

7. **Consider MCP (Model Context Protocol)** integration for AI-augmented insights into vulnerability patterns, remediation recommendations, and risk prioritization across code and infrastructure.
