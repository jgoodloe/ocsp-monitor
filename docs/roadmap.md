# Roadmap

Planned enhancements to OCSP Monitor. Each item has a tracking issue; the
"In progress" items are being implemented now, one feature branch / PR each.

## In progress (v1.3 target)

| # | Feature | Issue |
|---|---------|-------|
| 1 | Pluggable notification channels (email/SMTP + generic webhook, transition-based with flap suppression) | [#36](https://github.com/jgoodloe/ocsp-monitor/issues/36) |
| 2 | Scoped / read-only API token for non-interactive (script/CI) access | [#37](https://github.com/jgoodloe/ocsp-monitor/issues/37) |
| 3 | Prometheus `/metrics` endpoint (OpenMetrics, for Grafana/Alertmanager) | [#38](https://github.com/jgoodloe/ocsp-monitor/issues/38) |
| 4 | Persist per-check response-time time series (latency trends) | [#39](https://github.com/jgoodloe/ocsp-monitor/issues/39) |
| 5 | Role-based access — viewer vs admin | [#40](https://github.com/jgoodloe/ocsp-monitor/issues/40) |
| 6 | Bulk import/export & backup of responder config | [#41](https://github.com/jgoodloe/ocsp-monitor/issues/41) |
| 7 | Subject/issuer certificate expiry warning test | [#42](https://github.com/jgoodloe/ocsp-monitor/issues/42) |

## Backlog (not scheduled)

| # | Feature | Issue |
|---|---------|-------|
| 8 | Extended protocol coverage — CRL cross-check / OCSP nonce (RFC 8954) / stapling | [#43](https://github.com/jgoodloe/ocsp-monitor/issues/43) |

## Shipped refinements

- **Notification settings in the UI + Send test** ([#58](https://github.com/jgoodloe/ocsp-monitor/issues/58)).
  The non-secret notification config from #36 (failure threshold, webhook URL,
  SMTP host/port/from/to/STARTTLS/SMTPS/timeout) is now editable in Settings,
  following the cert-expiry pattern: the `OCSPMON_*` env vars **seed** editable
  settings and resolution is DB-over-env. Secrets (`OCSPMON_SMTP_PASSWORD`,
  `OCSPMON_SMTP_USERNAME`, and any token in the webhook URL) stay env-only; the
  webhook URL is stored masked and revealed only via a CSRF-guarded admin
  endpoint. A **Send test** button exercises each configured channel.

## Guiding constraints

All features follow the existing codebase norms:

- **Fail-closed.** New capabilities are no-ops / least-privilege when unconfigured.
- **Egress safety.** Any outbound request (webhooks, etc.) goes through the
  existing `validate_outbound_url` / pinned-IP SSRF policy.
- **Secrets.** Credentials and tokens live in env / secret stores only — never
  committed, never logged in full; tokens stored hashed (argon2).
- **Config prefix.** New settings use the `OCSPMON_` environment prefix.
- **Scale.** Design for the intended ~30-responder, single-container scale.
- **Tested + documented.** Each feature ships unit tests, README, and CHANGELOG updates.
