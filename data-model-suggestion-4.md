# Data Model Suggestion 4: Property Graph + Relational Hybrid (Risk Graph Architecture)

> Project: Application Security Posture Management (ASPM) -- Candidate #411

## Summary

A dual-store architecture that pairs PostgreSQL (for transactional data, scan ingestion, and compliance reporting) with a property graph database (Neo4j or Apache AGE) that models the "Risk Graph" -- the interconnected relationships between code, dependencies, endpoints, data flows, cloud infrastructure, and vulnerabilities. This is the architecture that powers the most differentiated features in commercial ASPM platforms like Apiiro's Risk Graph and Cycode's Context Intelligence Graph.

The core insight: an ASPM platform's highest-value features -- reachability analysis, attack path simulation, code-to-cloud context mapping, and material change detection -- are fundamentally graph problems. A vulnerability in a library matters only if there is a call path from an internet-facing endpoint through the application code to the vulnerable function. Determining this requires traversing a graph of relationships that relational databases handle poorly.

This suggestion treats the graph as the primary analytical engine for risk prioritisation and the relational store as the system of record for findings, policies, and compliance.

---

## Architecture Overview

```
Scanner Results ──> Ingestion Service ──> PostgreSQL (System of Record)
                                              |
                                              | CDC / Sync
                                              v
                                         Graph Database (Risk Graph)
                                              |
                                    +---------+---------+
                                    |                   |
                              Reachability        Attack Path
                              Analysis            Simulation
                                    |                   |
                                    v                   v
                              Risk Scoring ──> Dashboard / API / CI/CD Gates
```

---

## Graph Data Model

### Node Types

```
(:Organisation {id, name, slug})

(:Asset {id, name, type, criticality, repository_url})

(:Endpoint {id, host, port, path, protocol, is_external})

(:Component {id, purl, name, version, ecosystem, licence})

(:CodeModule {id, asset_id, file_path, language, module_name})

(:Function {id, module_id, name, line_start, line_end, is_entry_point})

(:Finding {id, title, severity, cvss_score, cve_id, cwe_id, status, is_reachable})

(:Scanner {id, name, scanner_type})

(:CVE {id, cve_id, cvss_score, cvss_vector, published_date, description})

(:CWE {id, cwe_id, name, description, category})

(:ComplianceControl {id, framework, control_id, description})

(:CloudResource {id, provider, resource_type, arn, region, is_public})

(:DataFlow {id, classification, direction})
  -- classification: 'pii', 'financial', 'health', 'credentials'

(:Pipeline {id, name, platform, repository_url})

(:Environment {id, name, type})
  -- type: 'production', 'staging', 'development'
```

### Relationship Types

```cypher
// Organisational hierarchy
(:Organisation)-[:OWNS]->(:Asset)
(:Asset)-[:DEPLOYED_IN]->(:Environment)

// Code structure
(:Asset)-[:CONTAINS]->(:CodeModule)
(:CodeModule)-[:DEFINES]->(:Function)
(:Function)-[:CALLS]->(:Function)
(:Function)-[:IMPORTS]->(:Component)

// Network exposure
(:Asset)-[:EXPOSES]->(:Endpoint)
(:Endpoint)-[:ROUTES_TO]->(:Function)
(:Endpoint)-[:HOSTED_ON]->(:CloudResource)
(:CloudResource)-[:CAN_REACH]->(:CloudResource)

// Vulnerability linkage
(:Finding)-[:AFFECTS]->(:Component)
(:Finding)-[:FOUND_IN]->(:CodeModule)
(:Finding)-[:FOUND_AT]->(:Function)
(:Finding)-[:REFERENCES]->(:CVE)
(:CVE)-[:CLASSIFIED_AS]->(:CWE)
(:Finding)-[:MAPS_TO]->(:ComplianceControl)
(:Finding)-[:DETECTED_BY]->(:Scanner)

// Data flow and sensitivity
(:Function)-[:HANDLES]->(:DataFlow)
(:DataFlow)-[:FLOWS_TO]->(:Endpoint)
(:DataFlow)-[:STORED_IN]->(:CloudResource)

// Supply chain
(:Component)-[:DEPENDS_ON]->(:Component)
(:Component)-[:KNOWN_VULN]->(:CVE)
(:Pipeline)-[:BUILDS]->(:Asset)
(:Pipeline)-[:USES]->(:Component)

// Attack surface
(:Endpoint)-[:REACHABLE_FROM]->(:Endpoint)
  {path_length, traversal_type}
```

### Example Graph Instance

```cypher
// An internet-facing API endpoint reaches a function that calls
// a vulnerable lodash dependency -- this is a reachable finding.

CREATE (org:Organisation {name: 'Acme Corp'})
CREATE (app:Asset {name: 'Payments API', criticality: 'critical'})
CREATE (ep:Endpoint {host: 'api.acme.com', path: '/v1/payments', is_external: true})
CREATE (mod:CodeModule {file_path: 'src/handlers/payment.ts'})
CREATE (fn1:Function {name: 'handlePayment', is_entry_point: true})
CREATE (fn2:Function {name: 'processInput'})
CREATE (comp:Component {purl: 'pkg:npm/lodash@4.17.20', name: 'lodash', version: '4.17.20'})
CREATE (cve:CVE {cve_id: 'CVE-2025-12345', cvss_score: 9.8})
CREATE (finding:Finding {title: 'Prototype Pollution in lodash', severity: 'critical'})

CREATE (org)-[:OWNS]->(app)
CREATE (app)-[:EXPOSES]->(ep)
CREATE (app)-[:CONTAINS]->(mod)
CREATE (mod)-[:DEFINES]->(fn1)
CREATE (mod)-[:DEFINES]->(fn2)
CREATE (fn1)-[:CALLS]->(fn2)
CREATE (fn2)-[:IMPORTS]->(comp)
CREATE (ep)-[:ROUTES_TO]->(fn1)
CREATE (comp)-[:KNOWN_VULN]->(cve)
CREATE (finding)-[:AFFECTS]->(comp)
CREATE (finding)-[:FOUND_AT]->(fn2)
CREATE (finding)-[:REFERENCES]->(cve)
```

---

## Graph Queries for ASPM Features

### Reachability Analysis

```cypher
// Find all findings that are reachable from an internet-facing endpoint
MATCH (ep:Endpoint {is_external: true})-[:ROUTES_TO]->(entry:Function)
MATCH path = (entry)-[:CALLS*1..10]->(vuln_fn:Function)
MATCH (f:Finding)-[:FOUND_AT]->(vuln_fn)
WHERE f.status = 'open'
RETURN f.title, f.severity, f.cve_id,
       ep.host + ep.path AS entry_point,
       [n IN nodes(path) | n.name] AS call_chain,
       length(path) AS depth
ORDER BY f.cvss_score DESC
```

### Attack Path Simulation

```cypher
// Model multi-step attack paths from external endpoints to sensitive data
MATCH (ep:Endpoint {is_external: true})-[:ROUTES_TO]->(entry:Function)
MATCH path = (entry)-[:CALLS*1..15]->(target:Function)-[:HANDLES]->(df:DataFlow)
WHERE df.classification IN ['pii', 'financial', 'credentials']
MATCH (f:Finding)-[:FOUND_AT]->(vuln_fn:Function)
WHERE vuln_fn IN nodes(path) AND f.status = 'open'
RETURN ep.host + ep.path AS attack_entry,
       df.classification AS target_data,
       collect(f.title) AS exploitable_vulns,
       length(path) AS path_length
ORDER BY path_length ASC
```

### Supply Chain Impact Analysis

```cypher
// Given a newly disclosed CVE, find all assets affected
// through direct and transitive dependency chains
MATCH (cve:CVE {cve_id: 'CVE-2025-12345'})
MATCH (comp:Component)-[:KNOWN_VULN]->(cve)
MATCH (dep_chain:Component)-[:DEPENDS_ON*0..5]->(comp)
MATCH (fn:Function)-[:IMPORTS]->(dep_chain)
MATCH (mod:CodeModule)-[:DEFINES]->(fn)
MATCH (asset:Asset)-[:CONTAINS]->(mod)
RETURN DISTINCT asset.name, asset.criticality,
       comp.purl AS vulnerable_component,
       dep_chain.purl AS importing_component,
       length(shortestPath((dep_chain)-[:DEPENDS_ON*]->(comp))) AS dependency_depth
ORDER BY asset.criticality DESC
```

### Material Change Detection

```cypher
// Flag code changes that touch functions handling sensitive data flows
// or functions with known vulnerabilities
MATCH (fn:Function)-[:HANDLES]->(df:DataFlow)
WHERE df.classification IN ['pii', 'financial', 'credentials']
  AND fn.last_modified > datetime() - duration('P1D')
RETURN fn.name, fn.module_id, df.classification AS data_sensitivity,
       'sensitive_data_handler_modified' AS risk_signal

UNION

MATCH (fn:Function)<-[:FOUND_AT]-(f:Finding)
WHERE f.status = 'open' AND f.severity IN ['critical', 'high']
  AND fn.last_modified > datetime() - duration('P1D')
RETURN fn.name, fn.module_id, f.severity AS data_sensitivity,
       'vulnerable_function_modified' AS risk_signal
```

---

## PostgreSQL System of Record

The relational store handles transactional workloads that graphs are not optimised for:

```sql
-- PostgreSQL tables for transactional data (abbreviated)
-- See Suggestion 3 for full schema with JSONB

CREATE TABLE finding (
    id              UUID PRIMARY KEY,
    organisation_id UUID NOT NULL,
    asset_id        UUID NOT NULL,
    scan_id         UUID NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',
    cve_id          TEXT,
    cvss_score      NUMERIC(4,2),
    is_reachable    BOOLEAN,          -- populated by graph analysis
    reachability_path TEXT[],          -- call chain from graph
    scanner_output  JSONB,
    first_seen_at   TIMESTAMPTZ DEFAULT now(),
    sla_deadline    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ DEFAULT now(),
    updated_at      TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE scan (
    id              UUID PRIMARY KEY,
    asset_id        UUID NOT NULL,
    scanner_id      UUID NOT NULL,
    commit_sha      TEXT,
    status          TEXT NOT NULL,
    findings_count  INTEGER DEFAULT 0,
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ
);

CREATE TABLE policy (
    id              UUID PRIMARY KEY,
    organisation_id UUID NOT NULL,
    name            TEXT NOT NULL,
    rules           JSONB NOT NULL,
    action          TEXT NOT NULL,
    is_active       BOOLEAN DEFAULT true
);

CREATE TABLE remediation_ticket (
    id              UUID PRIMARY KEY,
    finding_id      UUID NOT NULL,
    tracker_type    TEXT NOT NULL,
    external_id     TEXT NOT NULL,
    external_url    TEXT,
    status          TEXT
);

CREATE TABLE audit_log (
    id              UUID PRIMARY KEY,
    entity_type     TEXT NOT NULL,
    entity_id       UUID NOT NULL,
    action          TEXT NOT NULL,
    actor_id        UUID,
    changes         JSONB NOT NULL,
    created_at      TIMESTAMPTZ DEFAULT now()
);
```

### Synchronisation Between Stores

```
PostgreSQL ──(CDC via Debezium / logical replication)──> Sync Service ──> Neo4j

Sync triggers:
  - New finding inserted     -> CREATE (:Finding) node + relationships
  - Component imported       -> CREATE (:Component) node + :DEPENDS_ON edges
  - Scan completed           -> Update :Function nodes with new call graph data
  - Asset endpoint changed   -> Update :Endpoint nodes and :ROUTES_TO edges

Graph analysis results flow back:
  - Reachability computed    -> UPDATE finding SET is_reachable, reachability_path
  - Attack paths identified  -> Store in risk_assessment JSONB column
```

---

## Pros

- **First-class reachability analysis**: Graph traversal is the natural and performant way to answer "is this vulnerability reachable from the internet?" Multi-hop call chain analysis that takes seconds in Neo4j would require deeply nested recursive CTEs in PostgreSQL.
- **Attack path simulation**: Modelling attacker movement across the application graph (endpoint -> function -> data store) is a graph shortest-path problem. Neo4j's Cypher makes this query simple and fast.
- **Supply chain impact analysis**: Transitive dependency resolution ("which assets are affected by this CVE through any depth of dependency chain?") is a variable-depth graph traversal that relational databases struggle with.
- **Code-to-cloud context**: The graph connects code, infrastructure, data flows, and vulnerabilities in a single queryable structure. This is the exact data model that Apiiro and Cycode have built as their competitive moat.
- **Risk scoring with context**: A finding's risk score can incorporate graph-derived signals (reachability, data sensitivity of downstream flows, blast radius) rather than relying solely on CVSS.

## Cons

- **Dual-store operational complexity**: Running and synchronising PostgreSQL and Neo4j requires more infrastructure, more monitoring, and more expertise than a single-database approach.
- **Consistency challenges**: Data synchronisation between PostgreSQL and Neo4j introduces eventual consistency. A finding that exists in PostgreSQL but has not yet been synced to Neo4j will not appear in reachability analysis.
- **Graph population is the hard part**: The graph is only as useful as the data in it. Building the call graph (function -> function relationships), mapping endpoints to functions, and tracing data flows requires integration with code analysis tools (tree-sitter, Semgrep, language-specific AST parsers). This is a significant engineering effort.
- **Neo4j licensing considerations**: Neo4j Community Edition is GPL-licensed; Neo4j Enterprise requires a commercial licence. Apache AGE (PostgreSQL extension) is Apache 2.0 but less mature. Licensing must be evaluated for an open-source ASPM platform.
- **Graph queries can be expensive**: Unbounded traversals (e.g. `[:CALLS*]` with no depth limit) can scan the entire graph and time out. Query design and depth limits are essential.
- **Not needed for MVP**: Reachability analysis and attack path simulation are "should-have" and "nice-to-have" features respectively. The graph database adds complexity that may not be justified until after the MVP ships.

---

## Technology Recommendations

| Component | Recommendation |
|-----------|---------------|
| Relational store | PostgreSQL 16+ |
| Graph store (Option A) | Apache AGE (PostgreSQL extension, Apache 2.0) -- single server, no separate infrastructure |
| Graph store (Option B) | Neo4j Community (GPL) or Memgraph (BSL) -- dedicated graph engine, better performance at scale |
| Synchronisation | Debezium CDC from PostgreSQL to graph store |
| Code analysis | tree-sitter for AST parsing, Semgrep for taint tracking |
| Call graph generation | Language-specific tools: ts-morph (TypeScript), javaparser (Java), ast module (Python) |
| API layer | GraphQL (natural fit for graph-shaped data) |
| Visualisation | D3.js or Cytoscape.js for interactive risk graph rendering |

---

## Migration and Scaling Considerations

- **Phase 1 (MVP)**: Ship with PostgreSQL only (Suggestion 1 or 3). Store findings, components, and scan results relationally. Defer graph features.
- **Phase 2 (Reachability)**: Introduce Apache AGE as a PostgreSQL extension. This adds graph query capability without a separate database server. Populate the graph with component dependency trees and basic endpoint-to-function mappings.
- **Phase 3 (Full Risk Graph)**: If Apache AGE performance is insufficient for deep call graph traversals, migrate the graph to Neo4j or Memgraph. Introduce Debezium CDC for real-time synchronisation. Build the full code-to-cloud context graph with data flow tracking.
- **Graph data freshness**: The graph should be rebuilt from source data (code analysis, SBOM, cloud inventory) on every scan or deployment. Stale graph data leads to incorrect reachability analysis.
- **Apache AGE as a stepping stone**: Starting with AGE (which runs inside PostgreSQL) allows the team to develop graph queries and validate the data model without committing to a separate graph database. If AGE's performance is sufficient, no migration is needed.
- **Graph partitioning**: In a multi-tenant deployment, each organisation's risk graph should be logically isolated. Neo4j supports this via multi-database; AGE via schema separation.
- **Call graph scale**: A large monorepo may have millions of function nodes and tens of millions of call edges. The graph database must be sized accordingly. Consider importing only the functions reachable from external endpoints rather than the entire codebase.
