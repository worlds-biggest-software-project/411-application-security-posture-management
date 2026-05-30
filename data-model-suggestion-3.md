# Data Model Suggestion 3: Hybrid Relational + JSONB/Document Approach

> Project: Application Security Posture Management (ASPM) -- Candidate #411

## Summary

A pragmatic hybrid architecture that uses PostgreSQL with a normalised relational core for stable, frequently-queried entities (assets, scanners, policies, compliance frameworks) while storing scanner-specific finding data, raw outputs, and extensible metadata as JSONB columns. This approach accepts that security scanner outputs are inherently heterogeneous and evolve constantly -- rather than forcing every scanner's output into a rigid normalised schema, it preserves the full fidelity of scanner data in JSONB while maintaining relational structure for the dimensions that matter for querying, deduplication, and policy enforcement.

This is the "best of both worlds" approach: SQL joins for reporting and compliance, JSONB flexibility for scanner diversity, and GIN indexes for efficient queries into document fields -- all within a single PostgreSQL deployment.

---

## Design Philosophy

The key insight is that an ASPM platform has two fundamentally different data characteristics:

1. **Stable structural data** -- organisations, assets, scanners, policies, compliance frameworks, users. These change infrequently and have well-defined relationships. Relational modelling is ideal.

2. **Heterogeneous scanner output** -- each of the 100+ security scanners produces different output formats with different fields, severity scales, evidence structures, and metadata. Normalising all of this into fixed columns loses information and creates a maintenance burden every time a scanner updates its output format.

The hybrid model normalises category (1) and uses JSONB for category (2).

---

## Key Entities and Schema

### Relational Core

```sql
-- Standard relational tables for stable entities
-- (organisation, asset, endpoint, scanner, policy, compliance_framework,
--  user, role, remediation_ticket -- same as Suggestion 1)

CREATE TABLE organisation (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT UNIQUE NOT NULL,
    settings        JSONB DEFAULT '{}',  -- tenant-level config
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE asset (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,
    asset_type      TEXT NOT NULL,
    criticality     TEXT NOT NULL DEFAULT 'medium',
    repository_url  TEXT,
    tags            JSONB DEFAULT '[]',  -- flexible labelling
    metadata        JSONB DEFAULT '{}',  -- team, cost centre, data classification
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE scanner (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,
    scanner_type    TEXT NOT NULL,
    connector_config JSONB DEFAULT '{}',  -- API keys, endpoints, options
    output_format   TEXT,                 -- sarif, cyclonedx, proprietary
    field_mapping   JSONB DEFAULT '{}',   -- maps scanner fields to normalised fields
    created_at      TIMESTAMPTZ DEFAULT now()
);
```

### Hybrid Finding Model

```sql
-- The finding table uses relational columns for dimensions that are
-- queried, filtered, grouped, and joined -- and JSONB for everything else.

CREATE TABLE finding (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id     UUID NOT NULL REFERENCES organisation(id),
    asset_id            UUID NOT NULL REFERENCES asset(id),
    scan_id             UUID NOT NULL REFERENCES scan(id),

    -- Normalised dimensions (relational columns for fast filtering)
    title               TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open','confirmed','mitigated','false_positive',
                                          'risk_accepted','duplicate','suppressed')),
    cve_id              TEXT,
    cwe_id              INTEGER,
    cvss_score          NUMERIC(4,2),
    cvss_version        TEXT DEFAULT '4.0',
    file_path           TEXT,
    line_number         INTEGER,
    component_purl      TEXT,           -- pkg:npm/lodash@4.17.21
    is_reachable        BOOLEAN,
    duplicate_of        UUID REFERENCES finding(id),

    -- SLA tracking (relational for dashboard queries)
    first_seen_at       TIMESTAMPTZ DEFAULT now(),
    last_seen_at        TIMESTAMPTZ DEFAULT now(),
    mitigated_at        TIMESTAMPTZ,
    sla_deadline        TIMESTAMPTZ,

    -- JSONB fields for scanner-specific and extensible data
    scanner_output      JSONB NOT NULL DEFAULT '{}',
    -- Full raw output from the scanner. Structure varies per scanner.
    -- Examples:
    --   Semgrep: {"rule_id": "python.flask.security.xss", "message": "...", "fix": "..."}
    --   Snyk:    {"id": "SNYK-JS-LODASH-1234", "exploit": "High", "patches": [...]}
    --   Trivy:   {"VulnerabilityID": "CVE-2025-1234", "PkgName": "openssl", "InstalledVersion": "1.1.1"}

    scanner_metadata    JSONB DEFAULT '{}',
    -- Scanner-specific context: rule references, confidence levels, categories
    -- {"scanner_rule_id": "CKV_AWS_18", "scanner_severity": "HIGH",
    --  "scanner_category": "networking", "confidence": 0.95}

    reachability_data   JSONB DEFAULT '{}',
    -- Reachability analysis results (structure varies by method)
    -- {"source": "static_analysis", "call_chain": ["main()", "handleRequest()", "query()"],
    --  "entry_point": "/api/v1/users", "is_internet_facing": true}

    remediation_guidance JSONB DEFAULT '{}',
    -- Fix suggestions, AI-generated patches, upgrade paths
    -- {"fix_type": "dependency_upgrade", "target_version": "4.17.21",
    --  "ai_patch": "...", "references": ["https://..."]}

    compliance_mappings JSONB DEFAULT '[]',
    -- Framework control mappings stored inline for read performance
    -- [{"framework": "PCI-DSS 4.0", "control": "6.3.2", "requirement": "..."},
    --  {"framework": "SOC 2", "control": "CC6.1"}]

    context_tags        JSONB DEFAULT '{}',
    -- Arbitrary key-value tags for custom categorisation
    -- {"team": "payments", "environment": "production", "data_classification": "pii"}

    created_at          TIMESTAMPTZ DEFAULT now(),
    updated_at          TIMESTAMPTZ DEFAULT now()
);

-- Standard B-tree indexes on relational columns
CREATE INDEX idx_finding_org        ON finding(organisation_id);
CREATE INDEX idx_finding_asset      ON finding(asset_id);
CREATE INDEX idx_finding_severity   ON finding(severity);
CREATE INDEX idx_finding_status     ON finding(status);
CREATE INDEX idx_finding_cve        ON finding(cve_id);
CREATE INDEX idx_finding_sla        ON finding(sla_deadline) WHERE status = 'open';

-- GIN indexes on JSONB columns for efficient document queries
CREATE INDEX idx_finding_scanner_output  ON finding USING GIN (scanner_output jsonb_path_ops);
CREATE INDEX idx_finding_context_tags    ON finding USING GIN (context_tags);
CREATE INDEX idx_finding_compliance      ON finding USING GIN (compliance_mappings);
CREATE INDEX idx_finding_reachability    ON finding USING GIN (reachability_data);
```

### SBOM Component Storage (Hybrid)

```sql
CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES asset(id),
    package_url     TEXT NOT NULL,       -- standardised purl
    name            TEXT NOT NULL,
    version         TEXT,
    ecosystem       TEXT,

    -- JSONB for the full SBOM component data (CycloneDX or SPDX)
    sbom_data       JSONB DEFAULT '{}',
    -- Preserves the full CycloneDX/SPDX component object:
    -- {"type": "library", "bom-ref": "pkg:npm/lodash@4.17.21",
    --  "licenses": [{"license": {"id": "MIT"}}],
    --  "hashes": [{"alg": "SHA-256", "content": "abc123..."}],
    --  "externalReferences": [...]}

    vulnerabilities JSONB DEFAULT '[]',
    -- Known CVEs for this component version
    -- [{"cve": "CVE-2025-1234", "severity": "high", "fixed_in": "4.17.22"}]

    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_component_purl ON component(package_url);
CREATE INDEX idx_component_vulns ON component USING GIN (vulnerabilities);
```

### Audit Log (JSONB Events)

```sql
CREATE TABLE audit_log (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL,
    entity_type     TEXT NOT NULL,      -- 'finding', 'policy', 'asset'
    entity_id       UUID NOT NULL,
    action          TEXT NOT NULL,      -- 'status_changed', 'reachability_assessed', etc.
    actor_id        UUID,
    actor_type      TEXT,               -- 'user', 'system', 'scanner', 'policy_engine'
    changes         JSONB NOT NULL,     -- {"field": "status", "from": "open", "to": "mitigated"}
    context         JSONB DEFAULT '{}', -- additional context
    created_at      TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_audit_entity ON audit_log(entity_type, entity_id);
CREATE INDEX idx_audit_org_time ON audit_log(organisation_id, created_at);
```

### Policy Engine (JSONB Rules)

```sql
CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisation(id),
    name            TEXT NOT NULL,
    description     TEXT,
    is_active       BOOLEAN DEFAULT true,

    -- Policy rules as JSONB for flexibility
    rules           JSONB NOT NULL,
    -- {"conditions": [
    --    {"field": "severity", "operator": "in", "value": ["critical", "high"]},
    --    {"field": "is_reachable", "operator": "eq", "value": true},
    --    {"field": "context_tags.environment", "operator": "eq", "value": "production"}
    --  ],
    --  "scope": {"asset_tags": ["pci"], "environments": ["production", "staging"]},
    --  "action": "block",
    --  "notification": {"channels": ["slack", "email"], "template": "deployment_blocked"}
    -- }

    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);
```

---

## Example Queries

```sql
-- All critical reachable findings in PCI-scoped production assets, no ticket yet
SELECT f.id, f.title, f.cve_id, f.cvss_score, f.first_seen_at,
       a.name AS asset_name,
       f.reachability_data->>'entry_point' AS entry_point
FROM finding f
JOIN asset a ON f.asset_id = a.id
LEFT JOIN remediation_ticket rt ON rt.finding_id = f.id
WHERE f.organisation_id = $1
  AND f.severity = 'critical'
  AND f.status = 'open'
  AND f.is_reachable = true
  AND f.context_tags @> '{"environment": "production"}'
  AND a.tags @> '["pci"]'
  AND rt.id IS NULL
ORDER BY f.cvss_score DESC;

-- Findings from a specific Semgrep rule across all assets
SELECT f.id, f.title, f.file_path, f.line_number,
       f.scanner_output->>'rule_id' AS semgrep_rule,
       f.scanner_output->>'fix' AS suggested_fix
FROM finding f
WHERE f.organisation_id = $1
  AND f.scanner_output @> '{"rule_id": "python.flask.security.xss"}'
  AND f.status = 'open';

-- Compliance coverage report for PCI-DSS
SELECT elem->>'control' AS control_id,
       COUNT(*) AS total_findings,
       COUNT(*) FILTER (WHERE f.status = 'open') AS open_findings
FROM finding f,
     jsonb_array_elements(f.compliance_mappings) AS elem
WHERE f.organisation_id = $1
  AND elem->>'framework' = 'PCI-DSS 4.0'
GROUP BY elem->>'control'
ORDER BY open_findings DESC;
```

---

## Pros

- **Scanner diversity without schema churn**: New scanners can be onboarded by writing a connector that maps output to a few normalised columns (severity, CVE, file path) while storing the full scanner output in `scanner_output` JSONB. No database migration required.
- **Full fidelity preservation**: The raw scanner output is preserved exactly as received. AI features (fix generation, risk narrative) can access scanner-specific fields without data loss from normalisation.
- **Single database deployment**: PostgreSQL serves as both relational store and document store. No separate document database (MongoDB) or search engine (Elasticsearch) needed for the MVP.
- **Efficient querying on both dimensions**: Relational columns with B-tree indexes handle the common filters (severity, status, CVE). GIN indexes on JSONB handle the scanner-specific and tag-based queries. Both are fast.
- **Flexible compliance mappings**: Storing compliance mappings as JSONB arrays allows a finding to map to multiple frameworks and controls without a separate junction table, simplifying the schema while remaining queryable.
- **Gradual normalisation**: Fields that start in JSONB and prove to be frequently queried can be promoted to relational columns via a migration, without losing any data.

## Cons

- **JSONB query performance ceiling**: While GIN indexes make JSONB queries fast for containment checks (`@>`), complex aggregations across deeply nested JSONB structures are slower than equivalent relational joins.
- **No referential integrity on JSONB**: Foreign-key relationships within JSONB fields (e.g. a compliance framework ID referenced in `compliance_mappings`) cannot be enforced by the database. Application-layer validation is required.
- **Schema discipline risk**: The flexibility of JSONB can lead to inconsistent structures across findings from different scanners if connector development is not disciplined. A JSON Schema validation layer is recommended.
- **Larger row sizes**: Storing full scanner output in every finding row increases table size. The `finding` table may grow significantly faster than in a normalised model where raw output is in a separate table.
- **JSONB is not a graph**: Reachability analysis and code-to-cloud context graphs still require either recursive SQL or a supplementary graph store. JSONB stores the result of reachability analysis but does not enable the traversal computation.
- **Indexing trade-offs**: GIN indexes on large JSONB columns consume significant disk space and slow down writes. Careful selection of which JSONB fields to index is necessary.

---

## Technology Recommendations

| Component | Recommendation |
|-----------|---------------|
| Database | PostgreSQL 16+ (JSONB, GIN indexes, jsonb_path_ops) |
| ORM | SQLAlchemy with hybrid column/JSONB models, or Drizzle ORM with jsonb() columns |
| JSON Schema validation | AJV (TypeScript) or jsonschema (Python) for validating JSONB structure at write time |
| Search | PostgreSQL full-text search (tsvector) for finding descriptions; upgrade to OpenSearch only if needed |
| Caching | Redis for dashboard aggregations |
| Message queue | Redis Streams or RabbitMQ for async scan ingestion |
| SBOM processing | CycloneDX libraries (cyclonedx-python-lib, @cyclonedx/cyclonedx-library) |

---

## Migration and Scaling Considerations

- **MVP simplicity**: This approach deploys as a single PostgreSQL instance with no additional infrastructure. It is the fastest path to a working product.
- **JSONB to column promotion**: Monitor query patterns. When a JSONB field is queried frequently enough to justify a relational column, add the column, backfill it from JSONB, and add an index. The JSONB field can be retained for backward compatibility.
- **Table partitioning**: Partition the `finding` table by `organisation_id` (list partitioning) for tenant isolation, or by `created_at` (range partitioning) for time-series workloads.
- **TOAST compression**: PostgreSQL automatically compresses large JSONB values using TOAST. For very large scanner outputs, consider storing the raw output in a separate `finding_evidence` table with a foreign key, keeping the `finding` table leaner.
- **Read replicas**: Dashboard and compliance report queries can be directed to read replicas.
- **Graph augmentation path**: When code-to-cloud context graphs and attack path simulation become priorities, introduce Apache AGE (graph extension for PostgreSQL) or a dedicated Neo4j instance. The graph store is populated from the relational/JSONB data via change-data-capture.
- **Migration from normalised relational**: If starting with Suggestion 1, migrating to this hybrid model is straightforward: add JSONB columns to existing tables, populate them with scanner-specific data that was previously discarded, and deprecate rigid normalisation tables that were hard to maintain.
