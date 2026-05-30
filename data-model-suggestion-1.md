# Data Model Suggestion 1: Normalized Relational (PostgreSQL)

> Project: Application Security Posture Management (ASPM) -- Candidate #411

## Summary

A fully normalized relational schema using PostgreSQL, modelled after proven vulnerability management platforms like DefectDojo. This approach structures all entities -- organisations, assets, scanners, findings, policies, compliance mappings -- into discrete tables with explicit foreign-key relationships and referential integrity. It prioritises data consistency, query flexibility via SQL, and alignment with the hierarchical nature of security programme data (organisation > asset > scan > finding).

---

## Key Entities and Relationships

### Entity-Relationship Overview

```
Organisation (tenant)
  |-- Asset (application/service being secured)
  |    |-- AssetTag (labels: team, environment, criticality)
  |    |-- Endpoint (URL, API, host exposed to the internet)
  |    |-- Component (dependency tracked via SBOM)
  |    |    |-- ComponentVulnerability (CVE mapping)
  |    |    |-- ComponentLicence
  |    |
  |    |-- Engagement (time-bound assessment period)
  |         |-- Scan (individual scanner execution)
  |              |-- Finding (normalised vulnerability)
  |                   |-- FindingEvidence (raw scanner output)
  |                   |-- FindingReachability (reachability status)
  |                   |-- FindingCompliance (framework mapping)
  |                   |-- RemediationTicket (Jira/Linear/ServiceNow)
  |
  |-- Scanner (registered scanner tool)
  |-- Policy (security gate rules)
  |-- ComplianceFramework (SOC2, PCI-DSS, ISO27001, NIST)
  |-- User / Role / Permission
```

### Core Schema Snippets

```sql
-- Tenant isolation
CREATE TABLE organisation (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT UNIQUE NOT NULL,
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

-- Application or service being secured
CREATE TABLE asset (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,
    asset_type      TEXT NOT NULL CHECK (asset_type IN ('application','service','library','container','infrastructure')),
    criticality     TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical','high','medium','low')),
    repository_url  TEXT,
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_asset_org ON asset(organisation_id);

-- Internet-exposed endpoints associated with an asset
CREATE TABLE endpoint (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES asset(id),
    protocol        TEXT,           -- http, https, grpc
    host            TEXT NOT NULL,
    port            INTEGER,
    path            TEXT,
    is_external     BOOLEAN DEFAULT false,
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Software component (dependency) from SBOM
CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES asset(id),
    package_url     TEXT,           -- pkg:npm/lodash@4.17.21
    name            TEXT NOT NULL,
    version         TEXT,
    ecosystem       TEXT,           -- npm, pypi, maven, go
    licence         TEXT,
    sbom_format     TEXT CHECK (sbom_format IN ('cyclonedx','spdx')),
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Registered scanner tool
CREATE TABLE scanner (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,  -- e.g. 'Snyk', 'Semgrep', 'Trivy'
    scanner_type    TEXT NOT NULL CHECK (scanner_type IN ('sast','dast','sca','iac','container','secret','runtime')),
    connector_type  TEXT,           -- api, sarif, cyclonedx, csv
    api_endpoint    TEXT,
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Time-bound assessment (sprint, release, audit)
CREATE TABLE engagement (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES asset(id),
    name            TEXT NOT NULL,
    engagement_type TEXT CHECK (engagement_type IN ('ci_cd','manual','audit','pentest')),
    started_at      TIMESTAMPTZ,
    ended_at        TIMESTAMPTZ,
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Individual scan execution
CREATE TABLE scan (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID NOT NULL REFERENCES engagement(id),
    scanner_id      UUID NOT NULL REFERENCES scanner(id),
    commit_sha      TEXT,
    branch          TEXT,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed')),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    findings_count  INTEGER DEFAULT 0,
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Normalised vulnerability finding
CREATE TABLE finding (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id             UUID NOT NULL REFERENCES scan(id),
    asset_id            UUID NOT NULL REFERENCES asset(id),
    title               TEXT NOT NULL,
    description         TEXT,
    severity            TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    cvss_score          NUMERIC(4,2),
    cvss_version        TEXT DEFAULT '4.0',
    cvss_vector         TEXT,
    cve_id              TEXT,           -- CVE-2025-12345
    cwe_id              INTEGER,        -- CWE-79
    owasp_category      TEXT,           -- A03:2021
    file_path           TEXT,
    line_number         INTEGER,
    component_id        UUID REFERENCES component(id),
    status              TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','confirmed','mitigated','false_positive','risk_accepted','duplicate')),
    is_reachable        BOOLEAN,
    duplicate_of        UUID REFERENCES finding(id),
    first_seen_at       TIMESTAMPTZ DEFAULT now(),
    last_seen_at        TIMESTAMPTZ DEFAULT now(),
    mitigated_at        TIMESTAMPTZ,
    sla_deadline        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ DEFAULT now(),
    updated_at          TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_finding_asset    ON finding(asset_id);
CREATE INDEX idx_finding_cve      ON finding(cve_id);
CREATE INDEX idx_finding_severity ON finding(severity);
CREATE INDEX idx_finding_status   ON finding(status);

-- Raw scanner output preserved for traceability
CREATE TABLE finding_evidence (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES finding(id),
    scanner_id      UUID NOT NULL REFERENCES scanner(id),
    raw_output      TEXT,           -- original scanner JSON/SARIF
    scanner_rule_id TEXT,           -- e.g. semgrep rule ID
    scanner_severity TEXT,
    imported_at     TIMESTAMPTZ DEFAULT now()
);

-- Compliance framework mapping
CREATE TABLE compliance_framework (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,  -- 'SOC 2', 'PCI-DSS 4.0', 'ISO 27001:2022'
    version         TEXT
);

CREATE TABLE finding_compliance (
    finding_id      UUID NOT NULL REFERENCES finding(id),
    framework_id    UUID NOT NULL REFERENCES compliance_framework(id),
    control_id      TEXT NOT NULL,  -- e.g. 'CC6.1', 'Req 6.3.2', 'A.12.6.1'
    PRIMARY KEY (finding_id, framework_id, control_id)
);

-- Policy engine
CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,
    description     TEXT,
    scope           TEXT,           -- environment, asset tag, etc.
    rule_expression TEXT NOT NULL,  -- e.g. 'severity >= high AND is_reachable = true'
    action          TEXT NOT NULL CHECK (action IN ('block','warn','notify')),
    is_active       BOOLEAN DEFAULT true,
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- Remediation ticket tracking
CREATE TABLE remediation_ticket (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES finding(id),
    tracker_type    TEXT NOT NULL CHECK (tracker_type IN ('jira','linear','servicenow','github_issue')),
    external_id     TEXT NOT NULL,
    external_url    TEXT,
    status          TEXT,
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);
```

---

## Pros

- **Referential integrity**: Foreign keys enforce data consistency across the entire hierarchy; orphaned findings or missing assets are structurally impossible.
- **Mature tooling**: PostgreSQL is the most widely deployed relational database for security tooling (DefectDojo, Wazuh, GitLab). The ecosystem of ORMs (SQLAlchemy, Prisma, Drizzle), migration tools (Alembic, Flyway), and monitoring is extensive.
- **Powerful querying**: Complex multi-table joins for reporting (e.g. "all critical reachable findings in PCI-scoped assets older than 30 days with no remediation ticket") are natural in SQL.
- **Compliance auditability**: Explicit schema makes it straightforward to demonstrate to auditors exactly what data is stored, how it relates, and where it flows.
- **Battle-tested deduplication**: Finding deduplication via CVE ID, CWE, file path, and component can be implemented with unique constraints and upsert logic.
- **Transaction safety**: ACID guarantees ensure that multi-step operations (import scan results + create findings + update asset metrics) are atomic.

## Cons

- **Schema rigidity**: Every new scanner output format or metadata field requires a migration. Scanner outputs vary enormously and evolve frequently; the normalisation mapping layer is a significant ongoing maintenance burden.
- **Scanner diversity penalty**: Mapping heterogeneous scanner outputs (SARIF, CycloneDX, proprietary JSON) into a fixed schema means losing scanner-specific context that does not fit the normalised columns.
- **Graph queries are expensive**: Reachability analysis and code-to-cloud context graphs require multi-hop traversals that relational databases handle poorly. Recursive CTEs work for shallow graphs but degrade at scale.
- **Scaling write throughput**: High-volume CI/CD environments may produce thousands of scan results per minute. Insert-heavy workloads on a normalised schema with many foreign-key checks can become a bottleneck.
- **Audit trail is bolt-on**: Tracking the full history of a finding's status changes (open -> confirmed -> mitigated -> reopened) requires a separate audit log table rather than being structural.

---

## Technology Recommendations

| Component | Recommendation |
|-----------|---------------|
| Database | PostgreSQL 16+ |
| ORM / Query Builder | SQLAlchemy (Python) or Drizzle/Prisma (TypeScript) |
| Migrations | Alembic or Flyway |
| Connection pooling | PgBouncer |
| Full-text search | PostgreSQL tsvector + GIN index for finding descriptions |
| Caching | Redis for dashboard aggregations and SLA countdown timers |
| Message queue | RabbitMQ or Redis Streams for async scan ingestion |

---

## Migration and Scaling Considerations

- **Read replicas**: Dashboard and reporting queries can be directed to read replicas to avoid impacting scan ingestion write performance.
- **Partitioning**: The `finding` table should be partitioned by `organisation_id` or `created_at` (range partitioning) once row counts exceed tens of millions.
- **Row-level security**: PostgreSQL RLS policies on `organisation_id` provide tenant isolation without application-layer filtering.
- **Incremental migration path**: Start with this normalised schema for MVP. If graph queries for reachability become a bottleneck, introduce a graph database (Neo4j or Apache AGE) as a secondary store for the context graph, synchronised via change-data-capture from PostgreSQL.
- **SARIF/CycloneDX import pipeline**: Build a dedicated normalisation service that parses raw scanner outputs and maps them to the `finding` + `finding_evidence` tables. The `finding_evidence` table preserves the raw output for traceability.
- **Backup and disaster recovery**: PostgreSQL supports continuous archiving (WAL shipping) and point-in-time recovery, essential for a security-critical data store.
