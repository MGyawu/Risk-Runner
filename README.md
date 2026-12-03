# Risk Runner

Business-aware Application Security Posture Management (ASPM). Risk Runner ingests SAST, SCA and DAST results from GitHub Actions, enriches them with live threat intelligence (NVD CVSS, FIRST EPSS, CISA KEV), weighs them against each repository's business context, and uses Claude to refine scores and draft remediation plans. The result is a dashboard of **business-sensitive risk scores** for your work repositories.

```
GitHub Actions ──(SARIF / Trivy / Grype / ZAP)──▶ /api/v1/ingest
                                                    │ parse · dedupe · lifecycle
                                                    ▼
             NVD · EPSS · KEV ──▶ enrichment ──▶ scoring ◀── business context
                                                    │
                                          Claude (bounded ±15 adjustment,
                                          rationale, remediation summary)
                                                    ▼
                                             React dashboard
```

## Quick start

```bash
cd backend && uv sync && RISK_RUNNER_DEV=true uv run risk-runner   # API on :8000
cd frontend && npm install && npm run dev           # dashboard on :5173 (proxies /api)
```

`RISK_RUNNER_DEV=true` turns off the required tokens, so use it only on your own machine.

Or build the frontend once (`npm run build`) and the backend serves it at `http://localhost:8000`.

Docker (with Postgres): `cp .env.example .env`, set the two tokens in it, then `docker compose up --build`.

Server deployment with HTTPS (e.g. AWS EC2): set `DOMAIN` and `RISK_RUNNER_DATABASE_URL` (a managed Postgres such as Amazon RDS) in `.env`, then `docker compose -f docker-compose.aws.yml up -d --build`. Caddy obtains a Let's Encrypt certificate automatically. For automated deploys to AWS on every push to `main` (GitHub OIDC, SSM, Parameter Store, RDS), and optional serverless ingestion (S3 + SQS + Lambda), follow [deploy/aws/README.md](deploy/aws/README.md). A field-test workflow that scans OWASP Juice Shop is in [examples/juice-shop-security-scan.yml](examples/juice-shop-security-scan.yml).

Send a report by hand:

```bash
curl -H "Authorization: Bearer $RISK_RUNNER_INGEST_TOKEN" \
  -F report=@trivy.json -F repository=acme/payments-api -F branch=main \
  http://localhost:8000/api/v1/ingest
```

## GitHub Actions

Add the upload step after any scanner. See [examples/security-scan.yml](examples/security-scan.yml) for CodeQL + Trivy + ZAP, or [examples/juice-shop-security-scan.yml](examples/juice-shop-security-scan.yml) for a ready-made field test.

```yaml
permissions:
  contents: read
  id-token: write             # signs in with GitHub OIDC, so no upload token is stored
```

```yaml
- uses: MGyawu/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA   # a full commit hash you trust
  with:
    server-url: ${{ secrets.RISK_RUNNER_URL }}
    report: trivy.json          # format and scan type are auto-detected
```

With [serverless ingestion](deploy/aws/README.md#h-serverless-ingestion-lambda), use `ingest-url: ${{ secrets.RISK_RUNNER_INGEST_URL }}` instead of `server-url`. The report is uploaded to S3 and processed by Lambda, and the step waits for the result (`wait-seconds`, default 120).

Things to get right in each scanned repository (details in [deploy/aws/README.md § C](deploy/aws/README.md#c-connecting-repositories-to-scan)):

- The repository or its owner is listed in the server's `RISK_RUNNER_GITHUB_REPOSITORIES`.
- `RISK_RUNNER_URL` is a repository **secret**, not a variable.
- Don't store the ingest token in scanned repositories: it can upload for any repository.
- The scanner must write a report file (SARIF, Trivy/Grype JSON or ZAP JSON). Console output isn't uploaded.
- If the scanner fails the job on findings (`semgrep --error`, Trivy `exit-code: 1`), give the upload step `if: always()` or generate the report in a separate, non-failing step first.
- Run uploads on a normal runner. The action needs bash, curl and python3, which minimal scanner containers may not include.
- A rejected upload only shows a warning by default. Check the step log, or set `fail-on-error: "true"`.
- Only default-branch scans change findings. The default branch is recorded on the first upload; change it on the repository page.

| Format | Typical tools | Default type |
|---|---|---|
| SARIF 2.1.0 | CodeQL, Semgrep, Bandit, Snyk Code, Checkmarx | `sast` (override with `scan-type`) |
| Trivy JSON | `trivy fs/image --format json` | `sca` |
| Grype JSON | `grype -o json` | `sca` |
| ZAP JSON | `zap-baseline.py -J report.json` | `dast` |

**Lifecycle.** Posture tracks the default branch. A default-branch scan opens new findings, reopens regressions, and marks findings that disappeared as fixed (per tool and scan type). A clean SARIF scan (an empty `results` list) marks all of that tool's findings as fixed. A SARIF scan that failed, or has no `results`, marks nothing as fixed. Scans of other branches are recorded but don't change findings. Findings that are triaged as *accepted* or *false positive* stay that way.

## Scoring

Every score can be explained, and the dashboard shows each factor for every finding.

```
risk       = clamp(base + ai_adjustment, 0, 100)
base       = 100 · raw / (raw + 0.5)
raw        = technical × likelihood × business
technical  = CVSS / 10, or tool severity mapped to CVSS-like values
likelihood = 1.6 if in CISA KEV
             else 0.6 + 0.9 · min(1, EPSS / 0.3)
             else by type: DAST 1.1, SAST 0.9, SCA 0.8
business   = criticality(1–5: 0.6–1.4) × exposure(internal .85, partner 1.05, internet 1.25)
             × data sensitivity(public .85 … restricted 1.3) × compliance(+5% each, max 15%)
             × revenue impacting(1.1)
```

Repository score = `100 · (1 − Π(1 − (sᵢ/100)³))`. A few severe findings dominate, while many low findings add up slowly. Suggested SLAs: ≥85 → 7 days, ≥65 → 30, ≥40 → 90, otherwise 180.

Threat intel refreshes after each ingest that references CVEs, and every `RISK_RUNNER_ENRICHMENT_INTERVAL_HOURS` hours (default 12). It can also be triggered from the dashboard. NVD is rate limited, so set `RISK_RUNNER_NVD_API_KEY` for faster CVSS backfill.

## AI analysis

Set `RISK_RUNNER_AI_ENABLED=true` and Anthropic credentials (`ANTHROPIC_API_KEY`). Then click **Run analysis** on a repository page, or call `POST /api/v1/repos/{id}/analyze`. Claude (`claude-opus-5-5` by default) reviews the top open findings against the business context. It returns a per-finding adjustment, clamped to ±15 points, with a rationale, plus a prioritized remediation summary. Scanner text is passed as data, and the bounded adjustment limits what a prompt injection hidden in code or scanner output could do. Requests use structured JSON output and server-side refusal fallbacks. Analysis is on-demand to keep costs predictable.

## Security checks

Every pull request to `main` runs [three scans](.github/workflows/security.yml):

| Check | Scans | Fails on |
|---|---|---|
| `Semgrep` | Our code | `ERROR` findings (Semgrep's highest level) |
| `Trivy` | Dependencies and the Docker image | High or critical vulnerabilities that have a fixed version |
| `ZAP` | The running app, attacked inside the GitHub runner | High alerts |

Semgrep and ZAP findings are problems in our own code, so they always count as fixable.

**Turn on blocking (once, needs repo admin).** A failed check doesn't stop a merge by itself. After the
checks have run on one pull request, go to Settings → Rules → Rulesets → **New branch ruleset**:

1. Set enforcement to **Active** and the target to the **default branch**. Leave the bypass list empty.
2. Turn on **Require a pull request before merging**, so nobody can push straight to `main`.
3. Turn on **Require status checks to pass** and add `Semgrep`, `Trivy` and `ZAP` (source: GitHub Actions).
   Add CI's `backend` and `frontend` too, to block on failing tests.

| Problem | Fix |
|---|---|
| A check fails but **Merge** still works | The ruleset isn't active, the check isn't in it, or you're on its bypass list. |
| A check waits forever | Its name in the ruleset doesn't match the job's name, or the workflow file isn't on the pull request's branch. |
| Trivy fails on a pull request that didn't touch dependencies | A new vulnerability was published. Update the package it names. For the Docker image, rerun the job first: each build installs the latest system fixes. |
| ZAP fails at *"Check that ZAP got past the login"* | ZAP only saw login errors, so its result can't be trusted. Check the token steps in the workflow. |
| Semgrep is wrong | Add `# nosemgrep: rule-id` with a reason on that line, so a reviewer sees it. |

**Results go to your Risk Runner server too.** The `Send results to Risk Runner` job uploads every
severity to `https://DOMAIN`, using the `DOMAIN` repository variable the AWS deploy already uses. It signs
in with GitHub OIDC, so there's no token to store.

- **You need:** this repository or its owner in the server's `RISK_RUNNER_GITHUB_REPOSITORIES`.
- **Pull requests** show up in the scan history only. Scans of `main` (each push, and weekly) update the findings.
- **Optional:** set the `RISK_RUNNER_INGEST_URL` variable to use serverless ingestion. Remove `DOMAIN` to send nothing.
- **Don't make this job a required check**, or a stopped server would block every merge.
- A scan that didn't finish sends nothing, so it can't mark findings as fixed by mistake.

| Problem | Fix |
|---|---|
| *"Invalid or missing bearer token"* | The server runs a version without OIDC, or the repository isn't in `RISK_RUNNER_GITHUB_REPOSITORIES`. Deploy, then rerun the job. This is expected on the first merge of this change, because the scan can finish before the deploy. |
| The job is skipped | `DOMAIN` isn't set, or the pull request is from a fork or Dependabot (GitHub gives those no OIDC token). |
| *"No trivy.json"* (or another file) | That scan stopped before its report was ready. Fix that job first. |

A pull request can edit these workflow files, so review any change under `.github/`.

## Configuration

All settings are environment variables prefixed `RISK_RUNNER_` (see [.env.example](.env.example) and [config.py](backend/src/risk_runner/config.py)).

| Variable | Purpose |
|---|---|
| `GITHUB_REPOSITORIES` | Who may upload with GitHub OIDC: owners and `owner/repo` names, comma-separated. |
| `GITHUB_OIDC_AUDIENCE` | Must match the action's `audience` input (default `risk-runner`). |
| `INGEST_TOKEN` | Operator token for uploads by hand; works for any repository. Needed if `GITHUB_REPOSITORIES` is empty, and for the AWS deployment. |
| `API_TOKEN` | **Required.** Dashboard/read API token (enter it via **Token** in the UI). |
| `DEV` | `true` starts without tokens and serves `/docs`. Your own machine only. |
| `HOST` | Address to listen on (default `127.0.0.1`). |
| `DB_CA_FILE` | CA file for database URLs with `sslmode=verify-full`. The Docker image includes Amazon RDS's. |
| `DATABASE_URL` | SQLAlchemy URL. Defaults to SQLite; use `postgresql+psycopg://…` in production. |
| `PENDING_ENRICHMENT_MINUTES` | How often the server enriches CVEs that arrived through serverless ingestion (default 10). |
| `REPORTS_BUCKET`, `DB_POOL` | Set by the serverless stack for its Lambda functions. |
| `AI_ENABLED`, `AI_MODEL`, `AI_EFFORT` | Claude analysis settings. |
| `NVD_API_KEY`, `ENRICHMENT_INTERVAL_HOURS` | Threat intel settings. |

## API

| Method | Path | |
|---|---|---|
| POST | `/api/v1/ingest` | Upload a report (multipart: `report`, `repository`, optional `scan_type`, `format`, `tool`, `branch`, `commit_sha`, `workflow_run_url`) |
| GET | `/api/v1/overview` | Portfolio stats, risk bands, 30-day trend, top findings |
| GET | `/api/v1/repos` · `/repos/{id}` · `/repos/{id}/scans` | Repositories |
| PATCH | `/api/v1/repos/{id}` | Update business context (rescores the repository) |
| POST | `/api/v1/repos/{id}/analyze` | Run AI analysis |
| GET | `/api/v1/findings` | Filters: `repo_id`, `status` (or `all`), `scan_type`, `kev`, `min_score`, `q` |
| PATCH | `/api/v1/findings/{id}` | Triage: `open`, `accepted`, `false_positive`, `fixed` |
| POST | `/api/v1/intel/refresh` | Refresh EPSS/KEV/NVD and rescore everything |

Interactive docs: `http://localhost:8000/docs`.

## Development

```bash
cd backend && uv run pytest        # parsers, scoring, lifecycle, API, mocked AI
cd frontend && npm run build       # type-check + bundle
```

## Roadmap ideas

- SSO / per-user auth and audit log for triage decisions
- Database migrations (Alembic) before the schema changes
- More formats: CycloneDX VEX, Snyk JSON, npm/pip audit, Nuclei
- Import business context from a service catalog (Backstage) or GitHub custom properties
- Reachability signals for SCA and dedupe across tools (same CVE from Trivy and Grype)
- Jira/GitHub Issues sync and Slack alerts for new KEV findings
