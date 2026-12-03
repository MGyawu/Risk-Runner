import re

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RISK_RUNNER_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./risk_runner.db"
    # "queue" (default connection pool) or "none" (one connection per session; used on Lambda,
    # where a pool outlives the request and holds idle connections open on RDS).
    db_pool: str = "queue"
    # Only this machine by default. The Docker image sets 0.0.0.0 (the container's own network).
    host: str = "127.0.0.1"
    port: int = 8000

    # Local development only: start without tokens, and serve the API docs at /docs.
    dev: bool = False
    # Operator token: may upload results for any repository. Don't store it in scanned repositories.
    ingest_token: str = ""
    # Token required for the dashboard/read API.
    api_token: str = ""

    # GitHub Actions OIDC: who may upload without a stored token. Comma-separated owners
    # ("acme", every repository they own) and repositories ("acme/shop").
    github_repositories: str = ""
    github_oidc_audience: str = "risk-runner"
    github_oidc_issuer: str = "https://token.actions.githubusercontent.com"
    github_server_url: str = "https://github.com"

    # CA file used to check the database server's identity when the URL has sslmode=verify-ca/full.
    db_ca_file: str = ""

    # Threat intel
    enrichment_enabled: bool = True
    enrichment_interval_hours: float = 12.0
    # Reports ingested by the serverless pipeline (Lambda has no internet access) don't trigger
    # enrichment. The web server checks this often for CVEs that have no intel yet.
    pending_enrichment_minutes: float = 10.0
    nvd_api_key: str = ""
    epss_url: str = "https://api.first.org/data/v1/epss"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # AI (Claude). Uses the standard Anthropic credential chain (ANTHROPIC_API_KEY, etc).
    ai_enabled: bool = False
    ai_model: str = "claude-opus-5-5"
    ai_effort: str = "medium"
    ai_max_findings_per_repo: int = 40

    # Serverless ingestion (Lambda): S3 bucket holding uploaded reports, upload metadata and results.
    reports_bucket: str = ""

    cors_origins: list[str] = ["http://localhost:5173"]

    @property
    def allowed_github_repositories(self) -> set[str]:
        return {e.strip().lower() for e in self.github_repositories.split(",") if e.strip()}

    def check_credentials(self) -> None:
        """Refuse to start a server that anyone could read or write."""
        if self.dev:
            return
        problems = []
        if not self.ingest_token and not self.allowed_github_repositories:
            problems.append("set RISK_RUNNER_GITHUB_REPOSITORIES and/or RISK_RUNNER_INGEST_TOKEN")
        if not self.api_token:
            problems.append("set RISK_RUNNER_API_TOKEN")
        for name, value in (("INGEST", self.ingest_token), ("API", self.api_token)):
            if value and (len(value) < 16 or value.startswith("change-me")):
                problems.append(f"RISK_RUNNER_{name}_TOKEN must be a random value of at least 16 characters")
        for entry in self.allowed_github_repositories:
            if not re.fullmatch(r"[\w.-]+(/[\w.-]+)?", entry):
                problems.append(f"RISK_RUNNER_GITHUB_REPOSITORIES: {entry!r} is not an owner or owner/repo")
        if problems:
            raise RuntimeError("; ".join(problems) + ". For local development only, set RISK_RUNNER_DEV=true.")


settings = Settings()
