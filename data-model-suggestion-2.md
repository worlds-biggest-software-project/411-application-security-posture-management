# Data Model Suggestion 2: Event-Sourced / CQRS Approach

> Project: Application Security Posture Management (ASPM) -- Candidate #411

## Summary

An event-sourced architecture with CQRS (Command Query Responsibility Segregation) that records every security event -- scan initiated, finding discovered, status changed, policy evaluated, ticket created -- as an immutable event in an append-only store. Read-optimised projections are built from the event stream to serve dashboards, compliance reports, and API queries. This approach treats the full audit trail as the primary source of truth, making it structurally impossible to lose the history of how a vulnerability was discovered, triaged, and resolved.

For an ASPM platform where regulatory compliance, forensic investigation, and change accountability are first-class requirements, event sourcing provides guarantees that bolt-on audit logging in a traditional CRUD model cannot match.

---

## Architecture Overview

```
Commands (writes)                    Queries (reads)
     |                                    |
     v                                    v
+-----------+                    +------------------+
| Command   |  -- validates -->  | Read Models      |
| Handlers  |     & emits        | (Projections)    |
+-----------+     events         +------------------+
     |                                    ^
     v                                    |
+------------------+              +---------------+
| Event Store      | -- feeds --> | Projection    |
| (append-only)    |              | Builders      |
+------------------+              +---------------+
     |
     v
+------------------+
| Event Bus        | -- notifies --> Webhooks, Slack, Jira, CI/CD gates
+------------------+
```

---

## Key Entities and Events

### Aggregates (Domain Objects)

| Aggregate | Responsibility |
|-----------|---------------|
| Asset | Application or service being secured; owns its component inventory |
| ScanSession | A single scanner execution against an asset |
| Finding | A normalised vulnerability; its lifecycle is the core event stream |
| Policy | Security gate rules; evaluation results are events |
| ComplianceReport | Generated from finding events mapped to framework controls |

### Event Types

```typescript
// Finding lifecycle events
interface FindingDiscovered {
  eventType: 'FindingDiscovered';
  findingId: string;
  assetId: string;
  scanSessionId: string;
  scannerId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cveId?: string;
  cweId?: number;
  cvssScore?: number;
  cvssVector?: string;
  filePath?: string;
  lineNumber?: number;
  componentPurl?: string;
  rawScannerOutput: object;  // preserved in full
  timestamp: string;
}

interface FindingDeduplicated {
  eventType: 'FindingDeduplicated';
  findingId: string;
  duplicateOfId: string;
  deduplicationReason: string;
  timestamp: string;
}

interface FindingConfirmed {
  eventType: 'FindingConfirmed';
  findingId: string;
  confirmedBy: string;
  notes?: string;
  timestamp: string;
}

interface FindingReachabilityAssessed {
  eventType: 'FindingReachabilityAssessed';
  findingId: string;
  isReachable: boolean;
  reachabilitySource: 'static_analysis' | 'runtime_ebpf' | 'manual';
  callPath?: string[];
  timestamp: string;
}

interface FindingMitigated {
  eventType: 'FindingMitigated';
  findingId: string;
  mitigatedBy: string;
  remediationMethod: 'code_fix' | 'dependency_upgrade' | 'config_change' | 'compensating_control';
  ticketId?: string;
  timestamp: string;
}

interface FindingRiskAccepted {
  eventType: 'FindingRiskAccepted';
  findingId: string;
  acceptedBy: string;
  justification: string;
  expiresAt?: string;
  timestamp: string;
}

interface FindingReopened {
  eventType: 'FindingReopened';
  findingId: string;
  reason: string;
  reopenedByScanSessionId?: string;
  timestamp: string;
}

// Scan lifecycle events
interface ScanSessionStarted {
  eventType: 'ScanSessionStarted';
  scanSessionId: string;
  assetId: string;
  scannerId: string;
  commitSha?: string;
  branch?: string;
  triggeredBy: 'ci_cd' | 'manual' | 'scheduled';
  timestamp: string;
}

interface ScanSessionCompleted {
  eventType: 'ScanSessionCompleted';
  scanSessionId: string;
  findingsCount: number;
  duration: number;
  timestamp: string;
}

// Policy events
interface PolicyEvaluated {
  eventType: 'PolicyEvaluated';
  policyId: string;
  assetId: string;
  scanSessionId: string;
  result: 'pass' | 'fail' | 'warn';
  violatingFindings: string[];
  timestamp: string;
}

interface DeploymentBlocked {
  eventType: 'DeploymentBlocked';
  policyId: string;
  assetId: string;
  environment: string;
  reason: string;
  timestamp: string;
}
```

### Event Store Schema

```sql
-- Immutable event store (append-only)
CREATE TABLE event_store (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    aggregate_type  TEXT NOT NULL,     -- 'Finding', 'ScanSession', 'Asset', 'Policy'
    aggregate_id    UUID NOT NULL,     -- ID of the domain object
    event_type      TEXT NOT NULL,     -- 'FindingDiscovered', 'FindingMitigated', etc.
    event_version   INTEGER NOT NULL,  -- monotonically increasing per aggregate
    payload         JSONB NOT NULL,    -- full event data
    metadata        JSONB,            -- correlation IDs, user context, source IP
    organisation_id UUID NOT NULL,     -- tenant isolation
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (aggregate_id, event_version)  -- ensures ordering
);

-- Partition by organisation for tenant isolation and performance
-- CREATE TABLE event_store_org_abc PARTITION OF event_store
--   FOR VALUES IN ('abc-uuid');

CREATE INDEX idx_event_aggregate ON event_store(aggregate_type, aggregate_id);
CREATE INDEX idx_event_type      ON event_store(event_type);
CREATE INDEX idx_event_org_time  ON event_store(organisation_id, created_at);

-- Snapshot table for aggregate rehydration performance
CREATE TABLE aggregate_snapshot (
    aggregate_id    UUID NOT NULL,
    aggregate_type  TEXT NOT NULL,
    version         INTEGER NOT NULL,
    state           JSONB NOT NULL,
    created_at      TIMESTAMPTZ DEFAULT now(),
    PRIMARY KEY (aggregate_id, version)
);
```

### Read Model Projections

```sql
-- Projection: Current finding state (materialised from events)
CREATE TABLE finding_projection (
    finding_id      UUID PRIMARY KEY,
    asset_id        UUID NOT NULL,
    organisation_id UUID NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    cvss_score      NUMERIC(4,2),
    cve_id          TEXT,
    cwe_id          INTEGER,
    status          TEXT NOT NULL,     -- derived from latest lifecycle event
    is_reachable    BOOLEAN,
    duplicate_of    UUID,
    first_seen_at   TIMESTAMPTZ,
    last_seen_at    TIMESTAMPTZ,
    mitigated_at    TIMESTAMPTZ,
    sla_deadline    TIMESTAMPTZ,
    scanner_name    TEXT,
    file_path       TEXT,
    component_purl  TEXT,
    updated_at      TIMESTAMPTZ       -- timestamp of last event processed
);

CREATE INDEX idx_fp_org_status ON finding_projection(organisation_id, status);
CREATE INDEX idx_fp_severity   ON finding_projection(severity);

-- Projection: Asset risk summary (aggregated from finding events)
CREATE TABLE asset_risk_projection (
    asset_id            UUID PRIMARY KEY,
    organisation_id     UUID NOT NULL,
    asset_name          TEXT,
    total_findings      INTEGER DEFAULT 0,
    critical_open       INTEGER DEFAULT 0,
    high_open           INTEGER DEFAULT 0,
    medium_open         INTEGER DEFAULT 0,
    low_open            INTEGER DEFAULT 0,
    reachable_criticals INTEGER DEFAULT 0,
    mean_time_to_remediate_hours NUMERIC,
    last_scan_at        TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ
);

-- Projection: SLA compliance (for dashboard)
CREATE TABLE sla_compliance_projection (
    finding_id      UUID PRIMARY KEY,
    organisation_id UUID NOT NULL,
    severity        TEXT NOT NULL,
    sla_deadline    TIMESTAMPTZ,
    is_overdue      BOOLEAN DEFAULT false,
    days_open       INTEGER,
    updated_at      TIMESTAMPTZ
);

-- Projection: Compliance framework coverage
CREATE TABLE compliance_projection (
    organisation_id UUID NOT NULL,
    framework_name  TEXT NOT NULL,
    control_id      TEXT NOT NULL,
    total_findings  INTEGER DEFAULT 0,
    open_findings   INTEGER DEFAULT 0,
    coverage_pct    NUMERIC(5,2),
    updated_at      TIMESTAMPTZ,
    PRIMARY KEY (organisation_id, framework_name, control_id)
);
```

---

## Pros

- **Complete audit trail by design**: Every state change for every finding is permanently recorded. Compliance auditors can reconstruct the exact timeline of discovery, triage, and remediation for any vulnerability. This is not an add-on; it is the data model itself.
- **Temporal queries are trivial**: "What was the security posture of asset X on date Y?" is answered by replaying events up to that timestamp. This supports point-in-time compliance snapshots and regression analysis.
- **Natural fit for scanner ingestion**: Each scan result import is simply a batch of `FindingDiscovered` events. No complex upsert logic is needed; deduplication is handled by a subsequent `FindingDeduplicated` event.
- **Decoupled read/write scaling**: Write throughput (event ingestion from CI/CD pipelines) scales independently of read performance (dashboard queries). Projections can be rebuilt from events if requirements change.
- **Event-driven integrations**: Policy evaluation, ticket creation, Slack notifications, and CI/CD gate decisions are naturally triggered by events. No polling or change-data-capture bolt-ons are needed.
- **Schema evolution is non-breaking**: New event types can be added without modifying existing events. Old projections continue to work; new projections can be built to incorporate new event types.

## Cons

- **Operational complexity**: Running an event store, projection builders, and an event bus is significantly more infrastructure than a single PostgreSQL instance. The team needs experience with event-driven architectures.
- **Eventual consistency in read models**: Projections are asynchronously updated. A finding created by a CI/CD scan may not appear in the dashboard for seconds or minutes, which could confuse users expecting immediate visibility.
- **Projection rebuild time**: If a projection schema changes, rebuilding it requires replaying the entire event history. For a platform with millions of findings, this can take hours.
- **Debugging complexity**: Tracing a bug requires understanding the event sequence, the projection builder logic, and the current state of the read model. This is harder than inspecting a single row in a relational table.
- **Storage growth**: The event store grows monotonically. Unlike CRUD where a finding row is updated in place, event sourcing retains every intermediate state. Storage costs scale linearly with finding volume and lifecycle activity.
- **Query patterns are constrained**: Ad-hoc analytical queries across the event store are expensive. All useful query patterns must be anticipated and implemented as projections.

---

## Technology Recommendations

| Component | Recommendation |
|-----------|---------------|
| Event store | PostgreSQL (append-only table with JSONB payload) or EventStoreDB |
| Event bus | Apache Kafka or NATS JetStream for durable, ordered event delivery |
| Projection store | PostgreSQL for relational projections; Redis for real-time counters |
| Projection framework | Custom projection handlers or Marten (.NET) / Axon (Java) / Eventuous (TypeScript) |
| API layer | GraphQL or REST with separate command and query endpoints |
| Snapshot store | PostgreSQL or S3 for aggregate snapshots |
| Monitoring | OpenTelemetry for tracing events through the pipeline |

---

## Migration and Scaling Considerations

- **Start simple**: Use PostgreSQL as both the event store and the projection store in the MVP. A single database with two schemas (events and projections) avoids premature infrastructure complexity.
- **Kafka as a growth step**: When event throughput exceeds what PostgreSQL can handle (typically 10,000+ events/second sustained), introduce Kafka as the event bus with PostgreSQL as a downstream consumer.
- **Projection versioning**: Version all projections (e.g. `finding_projection_v2`). Deploy new projections alongside old ones, rebuild from the event stream, then cut over. This enables zero-downtime schema evolution.
- **Snapshotting strategy**: For aggregates with long event histories (e.g. a finding that has been through dozens of status changes), snapshot the current state every N events to avoid replaying the full history on every read.
- **Event archival**: Events older than a retention threshold (e.g. 3 years) can be archived to cold storage (S3 + Parquet) while retaining the latest snapshot for active aggregates. This controls storage costs without losing compliance history.
- **Multi-tenant isolation**: Partition the event store by `organisation_id`. Each tenant's events are physically separated, supporting data residency requirements and per-tenant backup/restore.
- **Migration from CRUD**: If starting with the normalised relational model (Suggestion 1) and later migrating to event sourcing, the transition can be incremental: introduce events for new state changes while keeping the relational tables as projections. Over time, the event store becomes the source of truth and the relational tables become derived views.
