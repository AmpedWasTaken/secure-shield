# Research catalog

175 candidate upstream projects collected for Secure Shield's roadmap. This is a research backlog, not a dependency manifest or a claim that every repository is current, maintained, or license-compatible. Verify the canonical URL, pinned release, license (including transitive code and rule/data licenses), platform support, maintenance, security history, performance, and test coverage before integration.

## First-pass candidates

- libinjection: evaluate packaging the existing native detector with verified builds and shared Node/PHP fixtures.
- Aikido Zen Node/PHP and Snuffleupagus: architecture and ergonomic framework integration references; do not copy code without license review.
- OWASP CRS and Coraza: evaluate optional ingress integration, not mandatory runtime dependencies.
- OpenTelemetry and OCSF: evaluate privacy-safe event formats and optional exporters.
- Helmet, Symfony components, AJV and OpenAPI validators: prefer proven framework-native controls.
- Fast-check and OSS-Fuzz: bounded local regression and robustness testing.
- Sentry, SigNoz, CrowdSec and Alertmanager: self-hosted dashboard, grouping, and alerting references.

## Review checklist

Record exact commit or release, verified license, integration versus inspiration decision, required notices, measurable benefit, resource budget, failure behavior, and owner. No dependency gets added solely because it appears here. Do not copy upstream attack corpora or enable active probing of third-party systems. Tests use controlled fixtures.

## Runtime application protection

- [AikidoSec/firewall-node](https://github.com/AikidoSec/firewall-node)
- [AikidoSec/firewall-php](https://github.com/AikidoSec/firewall-php)
- [AikidoSec/firewall-python](https://github.com/AikidoSec/firewall-python)
- [AikidoSec/firewall-go](https://github.com/AikidoSec/firewall-go)
- [AikidoSec/firewall-dotnet](https://github.com/AikidoSec/firewall-dotnet)
- [baidu/openrasp](https://github.com/baidu/openrasp)
- [jvoisin/snuffleupagus](https://github.com/jvoisin/snuffleupagus)
- [sqreen/go-agent](https://github.com/sqreen/go-agent)
- [DataDog/dd-trace-js](https://github.com/DataDog/dd-trace-js)
- [DataDog/dd-trace-php](https://github.com/DataDog/dd-trace-php)
- [falco-security/falco](https://github.com/falco-security/falco)
- [aquasecurity/tracee](https://github.com/aquasecurity/tracee)
- [cilium/tetragon](https://github.com/cilium/tetragon)
- [osquery/osquery](https://github.com/osquery/osquery)

## Detection and safe parsing

- [libinjection/libinjection](https://github.com/libinjection/libinjection)
- [wallarm/libdetection](https://github.com/wallarm/libdetection)
- [corazawaf/libinjection-go](https://github.com/corazawaf/libinjection-go)
- [wasilibs/go-libinjection](https://github.com/wasilibs/go-libinjection)
- [coreruleset/coreruleset](https://github.com/coreruleset/coreruleset)
- [google/re2](https://github.com/google/re2)
- [uhop/node-re2](https://github.com/uhop/node-re2)
- [rust-lang/regex](https://github.com/rust-lang/regex)
- [intel/hyperscan](https://github.com/intel/hyperscan)
- [cure53/DOMPurify](https://github.com/cure53/DOMPurify)
- [apostrophecms/sanitize-html](https://github.com/apostrophecms/sanitize-html)
- [ezyang/htmlpurifier](https://github.com/ezyang/htmlpurifier)
- [taozhi8833998/node-sql-parser](https://github.com/taozhi8833998/node-sql-parser)
- [tobymao/sqlglot](https://github.com/tobymao/sqlglot)

## WAF and ingress

- [corazawaf/coraza](https://github.com/corazawaf/coraza)
- [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity)
- [owasp-modsecurity/ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx)
- [corazawaf/coraza-proxy-wasm](https://github.com/corazawaf/coraza-proxy-wasm)
- [corazawaf/coraza-caddy](https://github.com/corazawaf/coraza-caddy)
- [corazawaf/coraza-spoa](https://github.com/corazawaf/coraza-spoa)
- [wargio/naxsi](https://github.com/wargio/naxsi)
- [envoyproxy/envoy](https://github.com/envoyproxy/envoy)
- [Kong/kong](https://github.com/Kong/kong)
- [apache/apisix](https://github.com/apache/apisix)
- [traefik/traefik](https://github.com/traefik/traefik)
- [caddyserver/caddy](https://github.com/caddyserver/caddy)

## Node.js SDK

- [arcjet/arcjet-js](https://github.com/arcjet/arcjet-js)
- [davanesh/fortressjs](https://github.com/davanesh/fortressjs)
- [helmetjs/helmet](https://github.com/helmetjs/helmet)
- [express-rate-limit/express-rate-limit](https://github.com/express-rate-limit/express-rate-limit)
- [animir/node-rate-limiter-flexible](https://github.com/animir/node-rate-limiter-flexible)
- [express-rate-limit/rate-limit-redis](https://github.com/express-rate-limit/rate-limit-redis)
- [express-validator/express-validator](https://github.com/express-validator/express-validator)
- [validatorjs/validator.js](https://github.com/validatorjs/validator.js)
- [fastify/fastify-helmet](https://github.com/fastify/fastify-helmet)
- [fastify/fastify-rate-limit](https://github.com/fastify/fastify-rate-limit)
- [fastify/fastify-under-pressure](https://github.com/fastify/fastify-under-pressure)
- [pillarjs/csrf](https://github.com/pillarjs/csrf)
- [pinojs/pino](https://github.com/pinojs/pino)

## PHP SDK

- [nelmio/NelmioSecurityBundle](https://github.com/nelmio/NelmioSecurityBundle)
- [symfony/security-bundle](https://github.com/symfony/security-bundle)
- [symfony/rate-limiter](https://github.com/symfony/rate-limiter)
- [symfony/html-sanitizer](https://github.com/symfony/html-sanitizer)
- [symfony/validator](https://github.com/symfony/validator)
- [symfony/http-foundation](https://github.com/symfony/http-foundation)
- [symfony/event-dispatcher](https://github.com/symfony/event-dispatcher)
- [laravel/framework](https://github.com/laravel/framework)
- [php-middleware/php-middleware](https://github.com/php-middleware/php-middleware)
- [php-fig/http-server-middleware](https://github.com/php-fig/http-server-middleware)
- [Seldaek/monolog](https://github.com/Seldaek/monolog)
- [paragonie/halite](https://github.com/paragonie/halite)
- [paragonie/constant_time_encoding](https://github.com/paragonie/constant_time_encoding)
- [composer/composer](https://github.com/composer/composer)

## API schema and validation

- [ajv-validator/ajv](https://github.com/ajv-validator/ajv)
- [colinhacks/zod](https://github.com/colinhacks/zod)
- [jquense/yup](https://github.com/jquense/yup)
- [hapijs/joi](https://github.com/hapijs/joi)
- [cdimascio/express-openapi-validator](https://github.com/cdimascio/express-openapi-validator)
- [thephpleague/openapi-psr7-validator](https://github.com/thephpleague/openapi-psr7-validator)
- [opis/json-schema](https://github.com/opis/json-schema)
- [cebe/php-openapi](https://github.com/cebe/php-openapi)
- [getkin/kin-openapi](https://github.com/getkin/kin-openapi)
- [graphql/graphql-js](https://github.com/graphql/graphql-js)
- [apollographql/apollo-server](https://github.com/apollographql/apollo-server)
- [stoplightio/spectral](https://github.com/stoplightio/spectral)

## Monitoring and storage

- [getsentry/sentry](https://github.com/getsentry/sentry)
- [SigNoz/signoz](https://github.com/SigNoz/signoz)
- [wazuh/wazuh](https://github.com/wazuh/wazuh)
- [grafana/grafana](https://github.com/grafana/grafana)
- [openobserve/openobserve](https://github.com/openobserve/openobserve)
- [wazuh/wazuh-dashboard](https://github.com/wazuh/wazuh-dashboard)
- [getsentry/sentry-javascript](https://github.com/getsentry/sentry-javascript)
- [getsentry/sentry-php](https://github.com/getsentry/sentry-php)
- [getsentry/relay](https://github.com/getsentry/relay)
- [uptrace/uptrace](https://github.com/uptrace/uptrace)
- [grafana/loki](https://github.com/grafana/loki)
- [grafana/tempo](https://github.com/grafana/tempo)
- [prometheus/prometheus](https://github.com/prometheus/prometheus)
- [ClickHouse/ClickHouse](https://github.com/ClickHouse/ClickHouse)
- [OpenSearch-project/OpenSearch](https://github.com/OpenSearch-project/OpenSearch)
- [OpenSearch-project/OpenSearch-Dashboards](https://github.com/OpenSearch-project/OpenSearch-Dashboards)

## Telemetry

- [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector)
- [open-telemetry/opentelemetry-js](https://github.com/open-telemetry/opentelemetry-js)
- [open-telemetry/opentelemetry-js-contrib](https://github.com/open-telemetry/opentelemetry-js-contrib)
- [open-telemetry/opentelemetry-php](https://github.com/open-telemetry/opentelemetry-php)
- [open-telemetry/opentelemetry-php-contrib](https://github.com/open-telemetry/opentelemetry-php-contrib)
- [open-telemetry/opentelemetry-collector-contrib](https://github.com/open-telemetry/opentelemetry-collector-contrib)
- [open-telemetry/semantic-conventions](https://github.com/open-telemetry/semantic-conventions)
- [vectordotdev/vector](https://github.com/vectordotdev/vector)
- [fluent/fluent-bit](https://github.com/fluent/fluent-bit)
- [nats-io/nats-server](https://github.com/nats-io/nats-server)
- [valkey-io/valkey](https://github.com/valkey-io/valkey)

## Threat intelligence and event standards

- [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec)
- [crowdsecurity/hub](https://github.com/crowdsecurity/hub)
- [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
- [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma)
- [MISP/MISP](https://github.com/MISP/MISP)
- [OpenCTI-Platform/opencti](https://github.com/OpenCTI-Platform/opencti)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [elastic/ecs](https://github.com/elastic/ecs)
- [ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema)
- [zeek/zeek](https://github.com/zeek/zeek)
- [OISF/suricata](https://github.com/OISF/suricata)
- [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x)
- [VirusTotal/yara](https://github.com/VirusTotal/yara)
- [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav)
- [abusech/ThreatFox-IOC-Database](https://github.com/abusech/ThreatFox-IOC-Database)

## Authorization and policy

- [open-policy-agent/opa](https://github.com/open-policy-agent/opa)
- [cedar-policy/cedar](https://github.com/cedar-policy/cedar)
- [casbin/casbin](https://github.com/casbin/casbin)
- [casbin/node-casbin](https://github.com/casbin/node-casbin)
- [php-casbin/php-casbin](https://github.com/php-casbin/php-casbin)
- [openfga/openfga](https://github.com/openfga/openfga)
- [authzed/spicedb](https://github.com/authzed/spicedb)
- [permitio/opal](https://github.com/permitio/opal)
- [keycloak/keycloak](https://github.com/keycloak/keycloak)
- [zitadel/zitadel](https://github.com/zitadel/zitadel)
- [authelia/authelia](https://github.com/authelia/authelia)

## Notifications and incidents

- [prometheus/alertmanager](https://github.com/prometheus/alertmanager)
- [binwiederhier/ntfy](https://github.com/binwiederhier/ntfy)
- [gotify/server](https://github.com/gotify/server)
- [caronc/apprise](https://github.com/caronc/apprise)
- [novuhq/novu](https://github.com/novuhq/novu)
- [TheHive-Project/TheHive](https://github.com/TheHive-Project/TheHive)
- [DFIR-IRIS/iris-web](https://github.com/DFIR-IRIS/iris-web)
- [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma)

## Native bindings

- [napi-rs/napi-rs](https://github.com/napi-rs/napi-rs)
- [neon-bindings/neon](https://github.com/neon-bindings/neon)
- [davidcole1340/ext-php-rs](https://github.com/davidcole1340/ext-php-rs)
- [nodejs/node-addon-api](https://github.com/nodejs/node-addon-api)
- [php/php-src](https://github.com/php/php-src)
- [rustwasm/wasm-bindgen](https://github.com/rustwasm/wasm-bindgen)
- [bytecodealliance/wasmtime](https://github.com/bytecodealliance/wasmtime)
- [serde-rs/serde](https://github.com/serde-rs/serde)
- [tokio-rs/tokio](https://github.com/tokio-rs/tokio)
- [BurntSushi/aho-corasick](https://github.com/BurntSushi/aho-corasick)

## Supply-chain security

- [google/osv-scanner](https://github.com/google/osv-scanner)
- [aquasecurity/trivy](https://github.com/aquasecurity/trivy)
- [anchore/grype](https://github.com/anchore/grype)
- [anchore/syft](https://github.com/anchore/syft)
- [sigstore/cosign](https://github.com/sigstore/cosign)
- [theupdateframework/python-tuf](https://github.com/theupdateframework/python-tuf)
- [theupdateframework/go-tuf](https://github.com/theupdateframework/go-tuf)
- [ossf/scorecard](https://github.com/ossf/scorecard)
- [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
- [CycloneDX/cyclonedx-node-npm](https://github.com/CycloneDX/cyclonedx-node-npm)
- [CycloneDX/cyclonedx-php-composer](https://github.com/CycloneDX/cyclonedx-php-composer)
- [OWASP/ASVS](https://github.com/OWASP/ASVS)
- [OWASP/CheatSheetSeries](https://github.com/OWASP/CheatSheetSeries)

## Testing and performance

- [coreruleset/go-ftw](https://github.com/coreruleset/go-ftw)
- [coreruleset/ftw](https://github.com/coreruleset/ftw)
- [google/oss-fuzz](https://github.com/google/oss-fuzz)
- [rust-fuzz/cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
- [fast-check/fast-check](https://github.com/fast-check/fast-check)
- [proptest-rs/proptest](https://github.com/proptest-rs/proptest)
- [bheisler/criterion.rs](https://github.com/bheisler/criterion.rs)
- [vitest-dev/vitest](https://github.com/vitest-dev/vitest)
- [sebastianbergmann/phpunit](https://github.com/sebastianbergmann/phpunit)
- [mcollina/autocannon](https://github.com/mcollina/autocannon)
- [grafana/k6](https://github.com/grafana/k6)
- [testcontainers/testcontainers-node](https://github.com/testcontainers/testcontainers-node)
