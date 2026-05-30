# Application Security Posture Management — Phased Development Plan

> Project: 411-application-security-posture-management · Created: 2026-05-30
> Purpose: Provide sufficient detail for Claude Code (Opus) to implement each phase end-to-end.

This plan synthesises `research.md`, `features.md`, `standards.md`, `README.md`, and the four `data-model-suggestion-*.md` files into a concrete, buildable specification for an open-source, self-hosted ASPM aggregation and prioritisation platform.

The product ingests findings from heterogeneous security scanners (Snyk, Semgrep, Trivy, OWASP ZAP, and any SARIF/CycloneDX producer), normalises and deduplicates them into a common risk schema, prioritises by CVSS + asset criticality + exposure, enforces policy gates in CI/CD, surfaces remediation guidance inline in pull requests, maps findings to compliance frameworks, and (in later phases) computes reachability and attack paths via a property graph.

---

## Technology Decisions

| Concern | Choice | Rationale |
|---------|--------|-----------|
| Language | Python 3.12 | The domain is parsing/normalising heterogeneous security tool output and orchestrating LLM calls. Python has first-party libraries for every relevant format (`sarif-om`, `cyclonedx-python-lib`, `cvss`) and the richest scanner SDK ecosystem (`pysnyk`, `semgrep` ships as a pip package). LLM SDKs (`anthropic`, `openai`) are first-class. |
| API framework | FastAPI | Async I/O for fan-out to scanner APIs and webhook handling; native Pydantic v2 validation matching our normalisation models; auto-generates OpenAPI 3.1 (a `standards.md` requirement) with zero extra work. |
| Data validation | Pydantic v2 | The normalisation layer is the heart of the product; Pydantic models double as the canonical finding schema, the API contract, and the validation gate for JSONB writes. |
| Primary database | PostgreSQL 16 | Adopts **data-model-suggestion-3 (Hybrid Relational + JSONB)**: relational columns for the dimensions we filter/join/group on (severity, status, CVE, SLA) and JSONB for heterogeneous scanner output. Single deployment for MVP, GIN indexes for document queries, `tsvector` for full-text. |
| Graph store (Phase 8+) | Apache AGE (PostgreSQL extension, Apache 2.0) | Adopts **data-model-suggestion-4** as a *later* augmentation. AGE runs inside the same PostgreSQL instance — no second database to operate — and is Apache-2.0 licensed (Neo4j Community is GPL, problematic for an open-source product that may be embedded). Reachability/attack-path are `should`/`nice-to-have`, so the graph is deferred, not foundational. |
| ORM / migrations | SQLAlchemy 2.0 + Alembic | Mature JSONB column support (`JSONB`, `jsonb_path_ops` GIN indexes), async engine, autogenerate migrations. Matches Suggestion 3's recommendation. |
| Task queue | Celery + Redis | Scan ingestion, webhook processing, ticket sync, and LLM fix generation are async and retryable. Redis doubles as the result backend and dashboard aggregation cache. Lighter to self-host than Kafka, which is overkill for MVP throughput. |
| Cache / counters | Redis 7 | Dashboard aggregations, SLA countdown timers, rate-limit buckets for scanner-API fan-out. |
| Frontend | Next.js 15 (App Router) + React + Tailwind + shadcn/ui | The buyer (security team) needs a dashboard; the daily user (developer) is reached through PR annotations and CI, not the UI. A focused SPA-style dashboard suffices. shadcn gives accessible, ownable components. Server Components fetch from the FastAPI backend. |
| Charting | Recharts | Risk trend lines, SLA burndown, severity distribution — standard React charting with no heavyweight licence. |
| LLM provider | Anthropic Claude via `anthropic` SDK, pluggable | AI fix generation and risk-narrative generation. Provider is abstracted behind an `LLMClient` interface so self-hosters can point at OpenAI, a local Ollama endpoint, or disable AI features entirely. Prompt caching enabled for the static system prompt. |
| Code parsing (graph phase) | tree-sitter | Language-agnostic AST parsing to build the call graph for reachability. Already the de-facto standard for multi-language code analysis. |
| SAST/SCA/container backbone | Semgrep (LGPL), Trivy (Apache 2.0), OWASP ZAP (Apache 2.0) | Invoked as external subprocesses/containers and ingested via their native output formats. We integrate at the output boundary (SARIF/CycloneDX/JSON), avoiding copyleft obligations on our application code (per `features.md` Legal & IP Summary). |
| SBOM | `cyclonedx-python-lib` + SPDX tools | CycloneDX (ECMA-424) as primary, SPDX 3.0 as alternate export — both required by `standards.md`. |
| Vulnerability scoring | `cvss` library | Parse/score CVSS v4.0 (baseline) and v3.1 (fallback), per `standards.md` recommendation 2. |
| Auth | JWT (access/refresh) + OAuth 2.0 for SCM apps | API auth via signed JWTs; GitHub/GitLab App installations via OAuth. Argon2 password hashing. |
| Containerisation | Docker + docker-compose | Self-hosted is the core deployment model (README). compose bundles api, worker, scheduler, postgres, redis, web. |
| Testing | pytest + pytest-asyncio + testcontainers; Playwright (web) | Unit + integration against ephemeral Postgres/Redis containers; Playwright for dashboard E2E. |
| Code quality | ruff (lint + format), mypy (strict), pre-commit | Single fast linter/formatter; strict typing is essential for a normalisation engine where field shape correctness is load-bearing. |
| Package manager | uv | Fast, reproducible Python dependency resolution and locking. |
| CI | GitHub Actions | The product targets GitHub Actions as a first-class integration; dogfooding it for our own CI is natural. |

### Project Structure

```
aspm/
├── pyproject.toml                  # uv-managed, ruff/mypy config
├── uv.lock
├── Dockerfile                      # api + worker image
├── docker-compose.yml              # api, worker, scheduler, postgres, redis, web
├── alembic.ini
├── .pre-commit-config.yaml
├── README.md
├── migrations/                     # Alembic
│   └── versions/
├── src/
│   └── aspm/
│       ├── __init__.py
│       ├── main.py                 # FastAPI app factory
│       ├── config.py               # Pydantic Settings (env-driven)
│       ├── db/
│       │   ├── session.py          # async engine, session factory
│       │   ├── models.py           # SQLAlchemy ORM models
│       │   └── base.py
│       ├── schemas/                # Pydantic v2 models (API + canonical finding)
│       │   ├── finding.py          # CanonicalFinding — the common schema
│       │   ├── asset.py
│       │   ├── scan.py
│       │   ├── policy.py
│       │   └── compliance.py
│       ├── normalisation/          # THE CORE
│       │   ├── canonical.py        # CanonicalFinding builder helpers
│       │   ├── severity.py         # severity/CVSS normalisation
│       │   ├── dedup.py            # fingerprinting + dedup logic
│       │   └── connectors/         # one module per scanner/format
│       │       ├── base.py         # Connector ABC
│       │       ├── sarif.py        # generic SARIF 2.1.0 (Semgrep, many others)
│       │       ├── cyclonedx.py    # SCA / SBOM
│       │       ├── trivy.py        # Trivy JSON
│       │       ├── snyk.py         # Snyk REST API
│       │       └── zap.py          # OWASP ZAP JSON
│       ├── scoring/
│       │   └── risk.py             # composite risk score
│       ├── policy/
│       │   ├── engine.py           # rule evaluation
│       │   └── ast.py              # condition AST + operators
│       ├── compliance/
│       │   ├── mapper.py           # CWE/OWASP -> framework controls
│       │   └── frameworks/         # YAML control mappings
│       │       ├── soc2.yaml
│       │       ├── pci_dss.yaml
│       │       └── iso27001.yaml
│       ├── integrations/
│       │   ├── scm/                # GitHub, GitLab PR annotations + checks
│       │   ├── ci/                 # GitHub Action + GitLab CI templates
│       │   └── trackers/           # Jira, ServiceNow, Linear
│       ├── ai/
│       │   ├── client.py           # LLMClient interface + providers
│       │   ├── fixes.py            # fix-patch generation
│       │   └── narrative.py        # risk-narrative generation
│       ├── sbom/
│       │   └── export.py           # CycloneDX / SPDX export
│       ├── graph/                  # Phase 8+: Apache AGE
│       │   ├── sync.py             # relational -> graph projection
│       │   └── reachability.py     # Cypher queries
│       ├── api/
│       │   ├── deps.py             # auth, db session, tenancy deps
│       │   ├── routers/
│       │   │   ├── findings.py
│       │   │   ├── assets.py
│       │   │   ├── scans.py        # ingestion endpoint
│       │   │   ├── policies.py
│       │   │   ├── webhooks.py
│       │   │   ├── compliance.py
│       │   │   └── sbom.py
│       │   └── errors.py
│       ├── auth/
│       │   ├── jwt.py
│       │   └── oauth.py
│       ├── workers/
│       │   ├── celery_app.py
│       │   └── tasks.py            # ingest, dedup, ticket sync, ai, sla sweep
│       └── notifications/
│           └── digest.py           # weekly digest, Slack
├── web/                            # Next.js dashboard
│   ├── package.json
│   ├── app/
│   │   ├── (dashboard)/
│   │   │   ├── findings/
│   │   │   ├── assets/
│   │   │   ├── policies/
│   │   │   └── compliance/
│   │   └── api/                    # BFF proxy if needed
│   ├── components/ui/              # shadcn
│   └── lib/api.ts                  # typed client from OpenAPI
└── tests/
    ├── conftest.py                 # testcontainers fixtures
    ├── fixtures/                   # sample SARIF, Trivy, Snyk, ZAP outputs
    ├── unit/
    ├── integration/
    └── e2e/
```

The structure is grouped by concern, not by phase. Each phase fills in modules without restructuring.

---

## Phase 1: Foundation & Project Skeleton

### Purpose
Establish a runnable, testable skeleton: configuration, database connectivity, migrations, the canonical schema, multi-tenancy primitives, health checks, and the CI/quality gate. After this phase the app boots, connects to Postgres/Redis, serves an OpenAPI spec, and has green linting/typing/test pipelines. Everything else builds on the `CanonicalFinding` schema defined here.

### Tasks

#### 1.1 — Project scaffolding, config, and quality gate

**What**: Initialise the repo with `uv`, ruff, mypy, pre-commit, the FastAPI app factory, and `Settings`.

**Design**:
- `pyproject.toml` declares deps: `fastapi`, `uvicorn[standard]`, `sqlalchemy[asyncio]`, `asyncpg`, `alembic`, `pydantic`, `pydantic-settings`, `celery[redis]`, `redis`, `cvss`, `cyclonedx-python-lib`, `anthropic`, `httpx`, `argon2-cffi`, `python-jose`. Dev: `pytest`, `pytest-asyncio`, `testcontainers`, `ruff`, `mypy`.
- `config.py`:
```python
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ASPM_", env_file=".env")
    database_url: str = "postgresql+asyncpg://aspm:aspm@localhost:5432/aspm"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str
    jwt_access_ttl_seconds: int = 900
    jwt_refresh_ttl_seconds: int = 1209600
    llm_provider: Literal["anthropic", "openai", "none"] = "none"
    llm_api_key: str | None = None
    llm_model: str = "claude-sonnet-4-5"
    cvss_default_version: Literal["4.0", "3.1"] = "4.0"
    log_level: str = "INFO"
```
- `main.py` exposes `create_app() -> FastAPI` registering routers, exception handlers, and CORS. `GET /healthz` returns `{"status": "ok"}`; `GET /readyz` pings DB + Redis.
- ruff config: select `E,F,I,UP,B,SIM`; mypy `strict = true`.

**Testing**:
- `Unit: Settings loads from env with ASPM_ prefix → field values correct`
- `Unit: Settings missing jwt_secret → ValidationError`
- `Integration: GET /healthz → 200 {"status":"ok"}`
- `Integration (testcontainers): GET /readyz with live pg+redis → 200; with redis down → 503`

#### 1.2 — Database session, base model, and migration tooling

**What**: Async SQLAlchemy engine/session, declarative base, Alembic wired to autogenerate.

**Design**:
- `db/session.py`: `engine = create_async_engine(settings.database_url)`, `async_session = async_sessionmaker(engine, expire_on_commit=False)`, FastAPI dependency `get_db()` yielding a session.
- `db/base.py`: `class Base(DeclarativeBase)` with `id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)` mixin and `created_at`/`updated_at` `TIMESTAMPTZ` server defaults.
- Alembic `env.py` uses async engine and `target_metadata = Base.metadata`.

**Testing**:
- `Integration (testcontainers): alembic upgrade head on empty db → exit 0, tables created`
- `Integration: insert + select a row via async session → round-trips`
- `Unit: Base mixin assigns uuid and timestamps on flush`

#### 1.3 — Canonical finding schema + core relational models

**What**: Define the `CanonicalFinding` Pydantic model (the common risk schema all connectors emit) and the SQLAlchemy hybrid tables from data-model-suggestion-3.

**Design**:
- Canonical Pydantic schema (`schemas/finding.py`):
```python
class Severity(StrEnum):
    CRITICAL = "critical"; HIGH = "high"; MEDIUM = "medium"; LOW = "low"; INFO = "info"

class FindingStatus(StrEnum):
    OPEN = "open"; CONFIRMED = "confirmed"; MITIGATED = "mitigated"
    FALSE_POSITIVE = "false_positive"; RISK_ACCEPTED = "risk_accepted"
    DUPLICATE = "duplicate"; SUPPRESSED = "suppressed"

class CanonicalFinding(BaseModel):
    title: str
    description: str | None = None
    severity: Severity
    cvss_score: float | None = Field(None, ge=0, le=10)
    cvss_version: Literal["4.0", "3.1"] | None = None
    cvss_vector: str | None = None
    cve_id: str | None = None          # validated against CVE-\d{4}-\d{4,}
    cwe_id: int | None = None
    owasp_category: str | None = None  # e.g. "A03:2021"
    file_path: str | None = None
    line_number: int | None = None
    component_purl: str | None = None  # pkg:npm/lodash@4.17.21
    scanner_name: str
    scanner_rule_id: str | None = None
    scanner_output: dict[str, Any] = {}   # full raw output preserved
    scanner_metadata: dict[str, Any] = {}
```
- ORM tables (matching Suggestion 3 DDL exactly): `organisation`, `asset`, `endpoint`, `scanner`, `scan`, `finding` (relational columns + `scanner_output`/`scanner_metadata`/`reachability_data`/`remediation_guidance`/`compliance_mappings`/`context_tags` JSONB), `component`, `audit_log`, `policy`, `remediation_ticket`, `user`, `role`. Indexes per Suggestion 3: B-tree on `(severity)`, `(status)`, `(cve_id)`, `(sla_deadline) WHERE status='open'`; GIN `jsonb_path_ops` on `scanner_output`, GIN on `context_tags`, `compliance_mappings`, `reachability_data`.
- All tenant-scoped tables carry `organisation_id`; a partial unique fingerprint index supports dedup (built in Phase 2).

**Testing**:
- `Unit: CanonicalFinding with cvss_score=11 → ValidationError`
- `Unit: cve_id="CVE-2025-1" passes regex; "XYZ" → ValidationError`
- `Unit: minimal valid finding (title, severity, scanner_name) → model constructs, JSONB fields default {}`
- `Integration: alembic autogenerate produces no diff after models defined (schema matches migration)`
- `Integration: GIN index on scanner_output exists (query pg_indexes)`

#### 1.4 — Multi-tenancy and seeded org

**What**: Tenancy primitives — every request resolves an `organisation_id`; a CLI seed command creates an org + admin user.

**Design**:
- `api/deps.py`: `get_current_org()` resolves org from the JWT claim `org_id`; all repository queries filter on `organisation_id`. Document the path to Postgres RLS (Suggestion 1) as a future hardening step.
- CLI: `python -m aspm.cli seed --org-name "Acme" --admin-email a@acme.com` → creates org, admin user (Argon2 hash), default `Scanner` rows for semgrep/trivy/snyk/zap.

**Testing**:
- `Integration: seed command → org + admin + 4 scanner rows exist`
- `Unit: get_current_org with org_id claim → returns matching org; missing claim → 401`

### Definition of Done
App boots, `docker-compose up` brings api+pg+redis healthy, `alembic upgrade head` succeeds, ruff/mypy/pytest green, OpenAPI served at `/openapi.json` (3.1).

---

## Phase 2: Scanner Connectors & Normalisation Engine

### Purpose
Build the heart of the product: connectors that parse heterogeneous scanner output into `CanonicalFinding` objects, plus deduplication that collapses the same vulnerability reported by multiple scanners into one finding with multiple evidences. After this phase the platform can ingest a SARIF/Trivy/Snyk/ZAP file via API and persist normalised, deduplicated findings.

### Tasks

#### 2.1 — Connector interface and SARIF connector

**What**: A `Connector` ABC and a generic SARIF 2.1.0 parser (covers Semgrep and dozens of other tools).

**Design**:
```python
class Connector(ABC):
    name: str
    supported_formats: list[str]
    @abstractmethod
    def parse(self, raw: bytes | dict, *, scanner: ScannerRef) -> list[CanonicalFinding]: ...
```
- SARIF connector reads `runs[].results[]`: maps `level` (error→high, warning→medium, note→low) unless a `rank`/CVSS property is present; extracts `ruleId`→`scanner_rule_id`, `message.text`→`title`, `locations[0].physicalLocation`→`file_path`/`line_number`, taxonomy refs (CWE) → `cwe_id`. Full result object stored in `scanner_output`. Per SARIF 2.1.0 spec.
- Severity normalisation (`normalisation/severity.py`): a single function `to_severity(scanner_name, raw_level, cvss_score) -> Severity` with a per-scanner mapping table; CVSS score, when present, takes precedence (≥9.0 critical, ≥7.0 high, ≥4.0 medium, >0 low).

**Testing**:
- `Fixture: tests/fixtures/semgrep.sarif → N CanonicalFindings with expected rule ids and severities`
- `Unit: SARIF level "error" with no cvss → HIGH; with cvss 9.8 → CRITICAL`
- `Unit: SARIF result missing locations → finding with file_path=None (no crash)`
- `Unit: malformed SARIF (missing runs) → ConnectorParseError with message`

#### 2.2 — Trivy, Snyk, ZAP, CycloneDX connectors

**What**: Format-specific connectors for the MVP scanner set.

**Design**:
- `trivy.py`: parse `Results[].Vulnerabilities[]` → `cve_id=VulnerabilityID`, `component_purl` from PkgName+InstalledVersion+ecosystem, `cvss_score` from `CVSS` map (prefer NVD v4.0 then v3.1), severity from `Severity`.
- `snyk.py`: pull issues via Snyk REST API (`httpx`, token from `scanner.connector_config`), JSON:API pagination via RFC 8288 `Link` header; map `issue.attributes` → canonical.
- `zap.py`: parse ZAP JSON `site[].alerts[]` → `owasp_category`, `cwe_id` from `cweid`, endpoint URL → `context_tags.url`.
- `cyclonedx.py`: parse `vulnerabilities[]` + `components[]`; populate `component` rows and component-linked findings.

**Testing**:
- `Fixture per connector: committed sample → expected canonical findings (count, severities, cve_ids, purls)`
- `Integration (mocked httpx): Snyk connector paginates 2 pages → all issues collected`
- `Unit: Trivy entry with both v3.1 and v4.0 CVSS → v4.0 chosen`

#### 2.3 — Deduplication engine

**What**: Collapse findings that represent the same vulnerability across scans/scanners.

**Design**:
- Fingerprint (`normalisation/dedup.py`): `fingerprint(f) = sha256(canonicalise(cve_id or (cwe_id, file_path, normalised_title)) + component_purl + asset_id)`. Path normalisation strips repo root and line-shift noise.
- On ingest, upsert by `(organisation_id, fingerprint)`: if existing, append evidence to `scanner_output` (keyed by `scanner_name`), bump `last_seen_at`, keep earliest `first_seen_at`; else insert. Cross-scanner duplicates flagged via `duplicate_of` when fingerprints match but rows already exist.
- Add `fingerprint TEXT` column + unique index `(organisation_id, fingerprint)`.

**Testing**:
- `Unit: same CVE+purl+asset from two scanners → one finding, two evidence entries`
- `Unit: same finding re-scanned → last_seen_at advances, first_seen_at unchanged`
- `Unit: different file_path, same rule → two distinct findings`
- `Integration: ingest semgrep.sarif twice → finding count stable (idempotent)`

### Definition of Done
All four MVP connectors parse committed fixtures into canonical findings; dedup is idempotent; ingesting the same file twice does not create duplicates.

---

## Phase 3: Ingestion API, Risk Scoring & Findings API

### Purpose
Expose the normalisation engine over HTTP and add risk prioritisation. This is where the product first delivers user-visible value: a CI job or scanner can POST results and a security engineer can query a prioritised findings queue. Ingestion runs async via Celery so large uploads do not block.

### Tasks

#### 3.1 — Scan ingestion endpoint (async)

**What**: `POST /api/v1/scans/ingest` accepts a scanner output blob, enqueues normalisation.

**Design**:
- Request: `multipart/form-data` (file) or JSON, plus query/body fields `scanner_name`, `asset_id`, `format` (`sarif|trivy|snyk|cyclonedx|zap`), optional `commit_sha`, `branch`.
- Flow: create `scan` row `status=pending` → enqueue `ingest_scan.delay(scan_id, blob_ref, format)` → return `202 {"scan_id": ..., "status": "pending"}`. Worker selects connector by `format`, runs dedup, writes findings, evaluates policies (Phase 6 hook), sets `scan.status=completed`, `findings_count`.
- Blob stored to a temp object store path (local fs for MVP) referenced by `blob_ref`.
- `GET /api/v1/scans/{id}` returns status + findings_count.

**Testing**:
- `Integration: POST valid semgrep sarif → 202 with scan_id; worker processes → scan completed, findings persisted`
- `Integration: POST unknown format → 422`
- `Integration: POST with asset_id of another org → 404 (tenant isolation)`
- `Integration (eager celery): full ingest pipeline runs synchronously in test`

#### 3.2 — Composite risk scoring

**What**: A risk score that goes beyond raw CVSS (`scoring/risk.py`).

**Design**:
```python
def risk_score(f: Finding, asset: Asset) -> float:
    base = f.cvss_score or severity_floor[f.severity]      # 0-10
    crit = {"critical":1.0,"high":0.8,"medium":0.5,"low":0.3}[asset.criticality]
    exposure = 1.0 if asset_has_external_endpoint(asset) else 0.6
    reach = 1.0 if f.is_reachable else (0.5 if f.is_reachable is False else 0.8)  # None=unknown
    return round(min(base * crit * exposure * reach, 10.0), 2)
```
- Stored as `finding.risk_score NUMERIC(4,2)`, recomputed on ingest and on reachability update. Documented as the primary sort key in the queue (vs raw CVSS) — the Aikido-style differentiator.

**Testing**:
- `Unit: critical CVSS 9.8 on critical+external asset, reachable → ~9.8`
- `Unit: same finding, low-criticality internal asset, unreachable → strongly downweighted`
- `Unit: is_reachable=None → exposure-only downweight (0.8 factor)`

#### 3.3 — Findings query API

**What**: Paginated, filterable findings endpoint (the prioritised queue).

**Design**:
- `GET /api/v1/findings` with filters `severity`, `status`, `asset_id`, `is_reachable`, `cve_id`, `tag` (JSONB containment), `min_risk_score`; sort default `risk_score DESC`; cursor pagination with RFC 8288 `Link` headers.
- `GET /api/v1/findings/{id}` returns full finding incl. `scanner_output`, evidences, compliance mappings, remediation guidance.
- `PATCH /api/v1/findings/{id}` transitions status (validated against the `FindingStatus` state machine: `open→{confirmed,false_positive,risk_accepted,mitigated}`, `mitigated→reopened`); writes an `audit_log` row with `{field,from,to,actor}`.

**Testing**:
- `Integration: filter severity=critical&is_reachable=true → only matching rows`
- `Integration: PATCH open→risk_accepted with justification → status updated, audit_log row written`
- `Integration: PATCH false_positive→mitigated (illegal transition) → 409`
- `Integration: pagination Link header next/prev correct across 3 pages`

### Definition of Done
A scanner output POSTed to `/scans/ingest` results in scored, deduplicated, queryable findings sorted by risk; status transitions are audited; OpenAPI reflects all endpoints.

---

## Phase 4: Authentication, RBAC & Web Dashboard

### Purpose
Make the platform usable by the buyer persona. Add JWT auth, role-based access, and the Next.js security dashboard showing the prioritised queue, asset risk, and trends. After this phase a security engineer logs in and triages findings in a browser.

### Tasks

#### 4.1 — Auth & RBAC

**What**: JWT login/refresh, Argon2 passwords, role enforcement.

**Design**:
- `POST /api/v1/auth/login` → `{access, refresh}`; `POST /auth/refresh`. JWT claims: `sub`, `org_id`, `role`. Roles: `admin`, `security`, `developer`, `read_only`. `require_role(*roles)` FastAPI dependency.
- Argon2id hashing; constant-time verify.

**Testing**:
- `Integration: login valid creds → tokens; invalid → 401`
- `Integration: developer role PATCHing a policy → 403`
- `Unit: expired access token → 401; refresh issues new access`

#### 4.2 — Dashboard application

**What**: Next.js dashboard: findings queue, finding detail, asset risk overview, trend charts.

**Design**:
- `lib/api.ts` generated from `/openapi.json` (openapi-typescript). Pages: `/findings` (filterable table sorted by risk_score, severity badges, reachability pill), `/findings/[id]` (detail with raw scanner output, evidence tabs, status actions, compliance chips), `/assets` (risk-ranked cards), `/dashboard` (Recharts: open-by-severity, risk trend, SLA burndown).
- shadcn/ui for table, dialog, badge; server components fetch with the session token.

**Testing**:
- `E2E (Playwright): login → findings table renders sorted by risk_score`
- `E2E: open finding detail → raw scanner output visible; change status → row reflects new status`
- `E2E: filter by severity=critical → table updates`

### Definition of Done
Login works, RBAC enforced, dashboard renders the prioritised queue and lets a user triage a finding end-to-end; Playwright suite green.

---

## Phase 5: SCM Integration & CI/CD Gates

### Purpose
Reach the developer persona where they work. Integrate with GitHub/GitLab to post PR annotations and act as a merge-blocking status check, and ship CI templates that scan and ingest. This is the adoption-critical workflow per `research.md` (Jit/Aikido pattern).

### Tasks

#### 5.1 — GitHub/GitLab App + webhooks

**What**: OAuth App installation and webhook handling for PR events.

**Design**:
- `POST /api/v1/webhooks/github` and `/gitlab`: verify HMAC signature (`X-Hub-Signature-256` / GitLab token) → reject `401` on mismatch → enqueue. On `pull_request`/`merge_request` synchronize, correlate to the scan for that `commit_sha`.
- OAuth flow (`auth/oauth.py`) stores installation token per org in `scanner.connector_config` (encrypted at rest).

**Testing**:
- `Integration (mocked): webhook with valid signature → 202, task enqueued`
- `Integration: webhook with invalid signature → 401, no task`
- `Unit: GitHub pull_request payload parsed → correct repo, sha, pr number`

#### 5.2 — PR annotations & status checks

**What**: Post inline findings and a pass/fail check on the PR.

**Design**:
- For findings tied to `commit_sha`+`file_path`+`line_number`, create GitHub Checks API annotations (or GitLab discussions): title, severity, risk score, remediation link to the dashboard finding. Post a Check Run conclusion `success|failure` driven by policy evaluation (Phase 6); `failure` blocks merge when branch protection requires the check.
- Annotation body template includes risk narrative slot (filled in Phase 7) and AI fix link.

**Testing**:
- `Integration (mocked GitHub API): 3 findings on changed lines → 3 annotations + failure check`
- `Integration: no policy-violating findings → success check, summary annotation only`
- `Unit: finding with no line_number → file-level annotation`

#### 5.3 — CI templates

**What**: Drop-in GitHub Action and GitLab CI job that run Semgrep/Trivy and ingest results.

**Design**:
- `integrations/ci/github-action.yml`: runs semgrep + trivy, uploads SARIF/JSON to `/scans/ingest` with `ASPM_TOKEN`, fails the job if the returned policy result is `block`.
- `integrations/ci/gitlab-ci.yml`: equivalent.

**Testing**:
- `E2E (act or mocked): action runs against sample repo → results ingested, job exit code matches policy outcome`
- `Fixture: rendered templates validate against GitHub Actions / GitLab CI schemas`

### Definition of Done
A PR in a connected repo triggers a scan, findings appear as inline annotations, and a failing policy blocks merge via the status check.

---

## Phase 6: Policy Engine & Compliance Mapping

### Purpose
Let security teams codify "what blocks a merge" and demonstrate regulatory coverage. Adds the JSONB-rule policy engine (Suggestion 3) and automatic mapping of findings to SOC 2 / PCI-DSS / ISO 27001 controls (MVP compliance requirement).

### Tasks

#### 6.1 — Policy engine

**What**: Evaluate JSONB-defined rules against findings/scans to produce block/warn/notify outcomes.

**Design**:
- Policy `rules` JSONB shape (from Suggestion 3): `conditions[]` with `{field, operator, value}` (operators `eq,neq,in,gte,lte,contains`), `scope` (asset_tags, environments), `action` (`block|warn|notify`), `notification`.
- `policy/ast.py` compiles conditions to a callable `Predicate`; `policy/engine.py` `evaluate(scan, findings) -> PolicyResult(result, violating_finding_ids, triggered_policies)`. Fields support dotted JSONB paths (`context_tags.environment`).
- Hooked into the ingest worker (Phase 3.1) and surfaced to the CI check (Phase 5.2).

**Testing**:
- `Unit: rule severity in [critical,high] AND is_reachable=true → blocks matching findings only`
- `Unit: scope asset_tags=[pci] → policy skipped for non-pci asset`
- `Unit: dotted path context_tags.environment=production matches JSONB tag`
- `Integration: ingest producing a critical reachable finding under a block policy → scan policy_result=block`

#### 6.2 — Compliance framework mapping

**What**: Map findings to framework controls via CWE/OWASP, stored in `compliance_mappings` JSONB.

**Design**:
- YAML mapping files (`compliance/frameworks/*.yaml`): `cwe -> [{framework, control_id, requirement}]` and `owasp_category -> [...]`. e.g. CWE-89 (SQLi) → PCI-DSS 6.3.1, OWASP A03:2021, ISO 27001 A.8.28.
- `compliance/mapper.py` `map_finding(f) -> list[ComplianceMapping]`, applied on ingest, written to `finding.compliance_mappings`.
- `GET /api/v1/compliance/{framework}` returns per-control coverage (total/open findings) via the JSONB aggregation query from Suggestion 3.

**Testing**:
- `Unit: finding cwe_id=89 → mapped to PCI-DSS 6.3.1, A03:2021, ISO A.8.28`
- `Unit: finding with no cwe/owasp → empty mappings (no crash)`
- `Integration: compliance/pci-dss report → control coverage counts correct against seeded findings`

### Definition of Done
Policies block/warn/notify correctly and feed the CI check; findings carry framework mappings; a compliance report renders per-control coverage.

---

## Phase 7: AI-Augmented Remediation

### Purpose
Deliver the AI-native differentiators from the README: plain-language risk narratives and generated fix patches surfaced inline in PRs. AI is optional (provider `none` disables it) so self-hosters without an LLM key still get the full deterministic platform.

### Tasks

#### 7.1 — LLM client abstraction

**What**: Pluggable `LLMClient` with Anthropic/OpenAI providers and prompt caching.

**Design**:
```python
class LLMClient(Protocol):
    async def complete(self, system: str, user: str, *, max_tokens: int) -> str: ...
```
- Anthropic provider uses prompt caching on the static system prompt; respects `settings.llm_provider == "none"` by raising `LLMDisabled` (callers degrade gracefully).

**Testing**:
- `Unit: provider=none → LLMClient factory returns NoOpClient; AI endpoints return 501-style "disabled"`
- `Integration (mocked SDK): complete() returns text; cache header set on system block`

#### 7.2 — Risk narrative generation

**What**: Generate a plain-language "why this matters" paragraph per finding.

**Design**:
- System prompt: security-expert persona; instructed to explain exploitability, business impact (using asset criticality + reachability), and concrete next step in ≤120 words, no markdown headers.
- User payload: finding title, CWE/CVE, file/line, component, reachability, asset criticality. Result cached in `remediation_guidance.risk_narrative`. Endpoint `POST /api/v1/findings/{id}/narrative` (idempotent — returns cached if present).

**Testing**:
- `Integration (mocked LLM): narrative generated, stored, second call returns cached without LLM hit`
- `Unit: narrative request with provider=none → 501`

#### 7.3 — Fix patch generation

**What**: Generate a unified-diff code patch for common vulnerability classes, surfaced in the PR.

**Design**:
- Worker task `generate_fix.delay(finding_id)`: fetches the relevant file content via SCM API, prompts the LLM to return a minimal unified diff fixing the issue (system prompt constrains output to a fenced `diff` block). Validates the diff parses (`unidiff`) and applies cleanly; stores in `remediation_guidance.ai_patch`. Surfaced as a "suggested change" in the PR annotation (Phase 5.2) where the SCM supports it.
- Guardrail: only triggered for finding classes on an allowlist (injection, hardcoded secret, vulnerable-dependency upgrade) to keep patch quality high.

**Testing**:
- `Integration (mocked LLM+SCM): SQLi finding → valid unified diff stored, applies to fixture file`
- `Unit: LLM returns non-diff text → patch rejected, finding flagged ai_patch_failed`
- `Unit: finding class not on allowlist → no fix generated`

### Definition of Done
Narratives and fix patches generate (with mocked LLM in tests), are cached, surface in PR annotations, and the platform runs fully with AI disabled.

---

## Phase 8: Reachability via Property Graph (Apache AGE)

### Purpose
Add the headline differentiator that incumbents gate behind enterprise pricing: confirming whether a vulnerability is reachable from an internet-facing entry point, cutting false positives. Adopts data-model-suggestion-4 incrementally using Apache AGE inside the existing PostgreSQL — no second datastore.

### Tasks

#### 8.1 — Graph projection (AGE)

**What**: Enable AGE and project relational data into the Risk Graph.

**Design**:
- Migration enables `CREATE EXTENSION age;` and a graph `aspm_risk`. `graph/sync.py` projects nodes/edges per Suggestion 4: `(:Asset)-[:EXPOSES]->(:Endpoint)`, `(:Endpoint)-[:ROUTES_TO]->(:Function)`, `(:Function)-[:CALLS]->(:Function)`, `(:Function)-[:IMPORTS]->(:Component)`, `(:Finding)-[:FOUND_AT]->(:Function)`/`[:AFFECTS]->(:Component)`.
- Call graph built with tree-sitter (`graph/` code-analysis helpers) from the scanned repo; endpoint→function mapping from route definitions where parseable, else heuristic.

**Testing**:
- `Integration (testcontainers w/ AGE image): project sample asset → expected node/edge counts in aspm_risk graph`
- `Unit: tree-sitter parses fixture TS file → function nodes + CALLS edges`

#### 8.2 — Reachability computation & risk re-scoring

**What**: Compute `is_reachable` and the call chain per finding, feeding back into risk score.

**Design**:
- Cypher (via AGE) implementing Suggestion 4's reachability query: external endpoint → `[:ROUTES_TO]` entry → `[:CALLS*1..10]` → function with an open finding. Writes `finding.is_reachable` and `reachability_data` (`{source:"static_analysis", call_chain, entry_point, is_internet_facing}`), then triggers `risk_score` recompute (Phase 3.2).
- Runs as a worker task after each scan that updates the graph.

**Testing**:
- `Integration: graph with external endpoint → vuln function path → finding.is_reachable=true, call_chain populated`
- `Integration: vuln function not reachable from any external endpoint → is_reachable=false, risk_score downweighted`
- `Unit: depth limit prevents unbounded traversal (no path > 10 hops returned)`

### Definition of Done
Reachability is computed for ingested findings, populates `reachability_data`, downweights unreachable findings in the risk queue, and the dashboard reachability pill reflects graph results.

---

## Phase 9: SBOM, Supply Chain & SLA Tracking

### Purpose
Round out the should-have feature set: SBOM generation/export for due diligence, supply-chain impact analysis (which assets a new CVE affects through transitive deps), and SLA dashboards for finding age and time-to-remediation.

### Tasks

#### 9.1 — SBOM generation & export

**What**: Generate CycloneDX (primary) and SPDX 3.0 (alternate) SBOMs per asset.

**Design**:
- `sbom/export.py` builds a CycloneDX BOM from `component` rows (purl, version, licences, hashes, known vulns) using `cyclonedx-python-lib`; SPDX export via SPDX tools. Endpoint `GET /api/v1/assets/{id}/sbom?format=cyclonedx|spdx` returns the document (ECMA-424 / ISO 5962 conformant).

**Testing**:
- `Integration: asset with 5 components → valid CycloneDX 1.6 JSON (schema-validated)`
- `Integration: ?format=spdx → valid SPDX 3.0 document`
- `Unit: component with no licence → SBOM omits license block, still valid`

#### 9.2 — Supply chain impact analysis

**What**: Given a CVE, list all affected assets through direct + transitive dependencies.

**Design**:
- Uses the AGE graph (Suggestion 4 supply-chain query): `(:CVE)<-[:KNOWN_VULN]-(:Component)<-[:DEPENDS_ON*0..5]-(...)<-[:IMPORTS]-(:Function)<-...-(:Asset)`. Endpoint `GET /api/v1/cve/{cve_id}/impact` returns affected assets + dependency depth.

**Testing**:
- `Integration: CVE on a transitively-depended component → affected asset listed with correct depth`
- `Integration: CVE not in any dependency → empty impact set`

#### 9.3 — SLA tracking & weekly digest

**What**: SLA deadlines per severity, overdue dashboards, weekly digest email.

**Design**:
- On finding creation set `sla_deadline = first_seen_at + sla_window[severity]` (configurable; defaults critical 7d/high 30d/medium 90d). A Celery beat task sweeps overdue findings, updates an SLA projection cached in Redis. `GET /api/v1/sla` returns open-by-age buckets and mean-time-to-remediate. `notifications/digest.py` emails a weekly summary of new/closed findings.

**Testing**:
- `Unit: critical finding → sla_deadline = first_seen + 7d`
- `Integration: beat sweep marks past-deadline open findings overdue`
- `Integration (mocked SMTP): weekly digest renders new/closed counts`

### Definition of Done
SBOMs export in both formats and validate against schemas; CVE impact analysis traverses transitive deps; SLA dashboard and weekly digest function.

---

## Phase 10: Ticketing, Notifications & Hardening

### Purpose
Close the remediation loop and prepare for production self-hosting: remediation tickets in Jira/ServiceNow/Linear with finding context pre-populated, Slack alerts, and operational hardening (rate limiting, audit completeness, RLS, backups doc).

### Tasks

#### 10.1 — Remediation ticket integrations

**What**: Create tickets in external trackers with finding context.

**Design**:
- `integrations/trackers/` adapters (`jira.py`, `servicenow.py`, `linear.py`) implementing `create_ticket(finding) -> RemediationTicket`. Body pre-populates title, severity, risk score, file/line, CVE, remediation guidance, dashboard link. `POST /api/v1/findings/{id}/ticket?tracker=jira` creates the ticket and persists a `remediation_ticket` row; status synced back via a poll task.

**Testing**:
- `Integration (mocked Jira API): create ticket → remediation_ticket row with external_id + url`
- `Integration: closing the external ticket → poll task transitions finding toward mitigated`
- `Unit: tracker without configured credentials → 400 with actionable message`

#### 10.2 — Slack notifications

**What**: Real-time alerts on critical findings and policy blocks.

**Design**:
- `notifications/` Slack webhook sender triggered by policy `notify`/`block` actions and new critical findings; message includes finding link and risk score.

**Testing**:
- `Integration (mocked webhook): critical finding ingested → Slack message sent with link`
- `Unit: notify policy with no Slack config → logged, no crash`

#### 10.3 — Operational hardening

**What**: Rate limiting, Postgres RLS, audit completeness, ops docs.

**Design**:
- Redis token-bucket rate limiter on auth + ingest endpoints. Enable Postgres RLS on `organisation_id` (Suggestion 1 hardening). Verify every state-changing endpoint writes `audit_log`. Document backup/PITR (WAL archiving) and restore in README.

**Testing**:
- `Integration: exceeding ingest rate limit → 429`
- `Integration: RLS prevents cross-org row access even with forged query`
- `Integration: every PATCH/POST mutation produces an audit_log row (parametrised over endpoints)`

### Definition of Done
Tickets create with full context and sync status; Slack alerts fire; rate limiting and RLS enforced; audit trail complete; ops docs written.

---

## Phase Summary & Dependencies

```
Phase 1: Foundation & Skeleton            ─── required by everything
    │
Phase 2: Connectors & Normalisation       ─── requires Phase 1
    │
Phase 3: Ingestion API, Scoring, Findings ─── requires Phase 2
    │
    ├── Phase 4: Auth & Dashboard          ─── requires Phase 3 (parallel with 5)
    └── Phase 5: SCM & CI/CD Gates         ─── requires Phase 3 (parallel with 4)
            │
Phase 6: Policy Engine & Compliance        ─── requires Phase 3; feeds Phase 5 CI check
    │
Phase 7: AI-Augmented Remediation          ─── requires Phase 3 + Phase 5 (PR surface)
    │
Phase 8: Reachability (Apache AGE)         ─── requires Phase 3 (graph augmentation)
    │
Phase 9: SBOM, Supply Chain, SLA           ─── requires Phase 3; supply-chain needs Phase 8
    │
Phase 10: Ticketing, Notifications, Hardening ─── requires Phase 3, 6
```

**Parallelism opportunities**
- Phases 4 and 5 can be developed concurrently once Phase 3 lands (dashboard vs. SCM/CI are independent surfaces over the same findings API).
- Phase 6 (policy/compliance) can begin in parallel with 4/5; the CI check in 5.2 integrates the policy result once both exist.
- Phase 8 (graph reachability) and Phase 9.1 (SBOM) are independent of 4–7 and can be picked up by a separate contributor after Phase 3.
- Phase 7 fix-patch surfacing depends on Phase 5.2 annotations; narrative generation (7.2) does not and can land earlier.

**Estimated scope: large** — 10 phases, 27 tasks. The MVP (per `features.md`) is delivered by Phases 1–6; Phases 7–10 cover the should-have/nice-to-have differentiators (AI, reachability, SBOM, ticketing).

---

## Definition of Done (per phase)

Every phase must satisfy before being considered complete:

1. All tasks implemented as specified.
2. All unit and integration tests pass (`pytest`), including the named scenarios in each task.
3. `ruff check` and `ruff format --check` pass with no findings.
4. `mypy --strict` passes for all new/changed modules.
5. `docker compose build` and `docker compose up` bring the stack to a healthy state.
6. The phase's headline capability works end-to-end (demonstrated by an integration or E2E test).
7. New config options documented in README and reflected in `.env.example`.
8. New API endpoints appear in the auto-generated OpenAPI 3.1 spec at `/openapi.json`.
9. Alembic migration created and `alembic upgrade head` / `downgrade` round-trip cleanly (where the phase changes schema).
10. New scanner connectors ship with a committed fixture and a fixture-based parse test.
11. Standards adherence verified where relevant: SARIF 2.1.0 ingestion, CVSS v4.0 scoring, CycloneDX/SPDX export schema validation, OpenAPI 3.1 contract.
```