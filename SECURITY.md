# Security Policy

PulseOps is a self-hosted monitoring tool. It makes outbound HTTP requests to targets you
configure and accepts uploaded log files, so it sits close to sensitive infrastructure. We take
reports seriously and handle them privately.

## Supported versions

PulseOps is in **beta** (pre-1.0). Fixes land on `main` and in the most recent release only.

| Version | Supported |
|---|---|
| `main` | ✅ |
| `0.4.x` | ✅ |
| `0.3.x` | ❌ |
| `0.2.x` | ❌ |
| `0.1.x` | ❌ |
| anything older | ❌ |

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/Caleb-Aheto/pulseops/security/advisories/new)**
(repository → *Security* → *Report a vulnerability*).

Please include:

- the affected component (API, CLI, worker, probes, log audit, container images) and the
  version or commit SHA,
- a description of the impact and the conditions needed to exploit it,
- steps or a minimal proof of concept to reproduce it,
- any suggested fix or mitigation.

Do not include real credentials, tokens or production log data. Use synthetic values.

### What to expect

This project has a single maintainer, so the timelines below are best-effort targets, not
contractual SLAs.

| Stage | Target |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment (valid / severity / scope) | within 7 days |
| Fix for critical or high severity | within 30 days |
| Fix for medium or low severity | in the next regular release |

We practise **coordinated disclosure**. We agree a disclosure date with you, publish a GitHub
Security Advisory (requesting a CVE where appropriate) once a fix is available, and credit you
unless you prefer to stay anonymous. If 90 days pass without a fix, you may disclose publicly
after notifying us.

### In scope

- Authentication bypass or token leakage on `/api/v1/*`
- Ways to make PulseOps bind publicly without a token
- Resource exhaustion through log uploads (memory, disk or CPU beyond the documented limits)
- SQL injection, path traversal, or code execution via any input (API, CLI, uploaded files)
- Secrets written to logs, error responses or the database in clear text where the docs say
  they are masked
- Container image issues: running as root, writable application code, or secrets baked into
  layers

### Out of scope

- The fact that monitors can probe private network addresses. This is intentional (see
  *SSRF scope* below) and is restricted to authenticated users.
- Findings that require an attacker who already holds the API token, a shell on the host, or
  write access to `.env`.
- Missing hardening headers on the JSON API, missing rate limiting on read endpoints, and the
  absence of TLS (terminate TLS at your reverse proxy).
- Vulnerabilities in third-party dependencies without a demonstrated impact on PulseOps. Report
  those upstream. Dependabot tracks them here.

## Security model

This summarises [`ARCHITECTURE.md` §15](ARCHITECTURE.md#15-security). PulseOps is being built
issue by issue ([`BACKLOG.md`](BACKLOG.md)). The **Lands in** column shows which issue
implements and tests each control. Until that issue is merged, the control is a design
commitment, not shipped behaviour.

| Control | Behaviour | Lands in |
|---|---|---|
| **API authentication** | When `PULSEOPS_API_TOKEN` is set, every `/api/v1/*` route requires `Authorization: Bearer <token>`. The token is held as a `SecretStr` and compared with `secrets.compare_digest` (constant time). Missing or invalid tokens get `401` problem+json. `/healthz` and `/readyz` stay open and expose only status, the migration revision and whether and when the worker last reported. | #12 |
| **Non-loopback bind guard** | The default bind is `127.0.0.1`. `pulseops serve` **refuses** to bind any non-loopback address when no token is configured, unless the operator explicitly passes `--insecure-no-auth`. | #12 |
| **SSRF scope** | Monitoring internal services is the purpose of the product, so private and loopback ranges are **allowed by design**. Mitigations: only `http`/`https` URLs, URLs with userinfo (`user:pass@`) rejected, length ≤ 2048, and only authenticated callers can create monitors. Redirects are followed by default (`follow_redirects` per monitor), so a public URL can redirect inward. Restrict egress at the network layer if that matters in your environment. | #5, #6 |
| **Probe bounds** | Hard per-probe deadline (`asyncio.timeout`), body read only when a keyword is set and capped at `PULSEOPS_PROBE_MAX_BODY_BYTES` (1 MiB), global concurrency cap, and no retries on HTTP responses. | #6, #8 |
| **Streamed upload limits** | Audit uploads stream in 64 KiB chunks into a `SpooledTemporaryFile` and are aborted with `413` **as soon as** `PULSEOPS_AUDIT_MAX_UPLOAD_BYTES` (50 MiB) is exceeded, never after buffering the whole body. Lines over 16 KiB are rejected. Files over the reject ratio fail the audit. Parsing runs in a worker thread with bounded memory (key and sample caps). | #11, #13 |
| **Upload data handling** | Uploaded files are never executed, never written to a permanent location, and raw lines are **never persisted**. Only aggregates and top-N evidence are stored, and `source_name` keeps the basename only. Evidence can include client IP addresses, which may be personal data. | #10, #11 |
| **Error responses** | RFC 9457 problem+json with a stable `code`. Unhandled errors return a generic `500` and a `request_id`. Stack traces are logged, never returned. | #12 |
| **Secrets in logs** | Token values and DB passwords are never logged. The DB URL is logged with its password masked. Raw uploaded log lines are never logged. | #3 |
| **SQL** | SQLAlchemy Core/ORM only. No string-built SQL. | #4 onward |
| **Supply chain** | `uv.lock` is committed and CI installs with `--locked`. GitHub Actions are pinned to commit SHAs. Dependabot runs weekly with a release cooldown. pre-commit runs `detect-private-key`. | ✅ in place |
| **Container** | Multi-stage image with no build tools or `uv` at runtime. Runs as non-root `pulseops` (uid 10001). The venv is root-owned, so the app cannot modify its own code. `compose.yaml` adds a read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, and `init`. Postgres is not published to the host. The API is published on `127.0.0.1` only. Secrets come from `.env` with required-variable guards. | baseline ✅, verified in #14 |

### Known limitations (v0.1)

- One shared API token: there are no users, roles or scopes, and rotating it needs a restart.
- No built-in TLS. Run the API behind a reverse proxy that terminates TLS.
- No general API rate limiting. Only manual probes have a per-monitor cooldown.
- The worker can reach anything its network can reach (see *SSRF scope*).

## Operator hardening checklist

- [ ] Set a long random `PULSEOPS_API_TOKEN` (for example `openssl rand -hex 32`) and keep it out
      of shell history and version control.
- [ ] Keep the API on loopback, or behind a TLS-terminating reverse proxy. Never use
      `--insecure-no-auth` outside a disposable lab.
- [ ] Use PostgreSQL with a dedicated, least-privilege role in production. Do not publish port
      5432.
- [ ] Apply egress network policy to the worker if probes must not reach certain ranges.
- [ ] Treat audit reports as potentially containing personal data (client IPs). Restrict API
      access accordingly.
- [ ] Keep the image and dependencies current (Dependabot PRs, rebuild on base-image updates).
