# Developer-first roadmap

## Product contract

Secure Shield is intended to be a public, free, self-hostable application-security project with no paid feature gates. The current MIT license remains in effect; any proposed restriction on commercial resale requires a separate contributor-rights and dependency-license review. See [research catalog](research-catalog.md).

One installation and one application-level registration should be enough to start. Existing applications must not need changes to individual controllers, database queries, routes or templates just to enable monitoring. This is a goal, not a guarantee of universal coverage. Secure coding remains necessary.

- Local enforcement must work without a control center or network access.
- No automatic cloud uploads, background downloads, invasive monkey patching, or secret collection by default.
- Keep existing application parsers, proxy trust, and framework lifecycle intact. Use bounded parsing and avoid reading a request stream twice.
- A monitor profile observes heuristic detections; structural checks, rate limits and configured headers may still enforce independently. A future onboarding profile must clearly document exactly what it changes.
- Preserve current public APIs until an explicit, documented migration.
- Never silently downgrade a configured detector when it fails. Report health and offer explicit, validated fallback configuration.
- Never claim blanket prevention of all attack classes. Publish per-adapter coverage and limitations.

## P0: usable, dependable foundation

- [x] Make the one-call Express middleware expose a shutdown lifecycle.
- [x] Report request validation, inspection-budget and rate-limit blocks through the existing privacy-minimal observer.
- [x] Isolate rejected asynchronous observer callbacks from request execution.
- [x] Add regression tests for these changes (CI verification pending).
- [x] Add an explicit onboarding profile (heuristic monitor and default report-only CSP) and enforce profile; preserve legacy defaults for existing calls. Structural controls remain enforced.
- [x] Add local read-only diagnostics: runtime version, configured detector kind, effective CSP, enabled controls, inspection limits and aggregate counters.
- [ ] Add non-invasive parser availability and supported runtime checks; current diagnostics are a configuration snapshot, not an integration health check.
- [x] Add a versioned diagnostics schema and fixed-size aggregate counters without request content or credentials.
- [ ] Define a separate versioned event schema for optional external export.
- [ ] Document parser order, proxy trust, uploads, webhooks, CSP integration, route parameter limitations, and shutdown.
- [ ] Require passing build, lint, test and package-install smoke tests before release.

## P1: shared detection and framework integration

- [ ] Evaluate verified native libinjection packaging across supported platforms; keep optional native loading explicit until package integrity and portability are proven.
- [ ] Establish shared bounded Node/PHP fixtures and test parity.
- [ ] Review upstream license and maintenance before adding each detector.
- [ ] Benchmark false positives and negatives on controlled, representative data; do not claim a detection percentage before measurement.
- [ ] Add Symfony bundle with documented registration, event priority and lifecycle; then Laravel and PSR-15 adapters.
- [ ] Add Fastify adapter with framework-native request parsing and lifecycle.
- [ ] Publish framework matrix with request fields inspected, supported versions and limitations.
- [ ] Evaluate optional database-driver protection separately; use supported hooks and retain prepared statements.

## P2: self-hosted monitoring

- [ ] Define privacy-safe events, event deduplication, bounded non-blocking queues and dropped-event metrics.
- [ ] Add opt-in authenticated ingestion with per-application credentials and rotation.
- [ ] Build a single-instance Docker Compose deployment with dashboard, event storage, health and retention controls.
- [ ] Add incident grouping and configurable notifications with cooldowns; never send raw credentials.
- [ ] Support OpenTelemetry export and local logging; dashboard downtime must not affect protection.
- [ ] Distinguish suspected attempts, policy blocks, and independently confirmed impact.

## P3: enterprise management

- [ ] Distributed rate limiting with explicit outage behavior.
- [ ] Multi-tenant isolation, role-based access, audit logs, optional SSO.
- [ ] Signed policy updates, versioning, staged rollout and rollback.
- [ ] Optional ingress WAF integration after license and resource review.
- [ ] Reproducible releases, SBOM, signed artifacts, independent security review.

## Definition of done

Every protection feature needs documented scope, safe defaults, bounded work, privacy review, observable errors, legitimate-traffic regression tests, controlled security fixtures, performance measurement where relevant, and a rollback story. All feature flags and metrics must accurately reflect what is enabled. No automatic testing against third-party applications.
