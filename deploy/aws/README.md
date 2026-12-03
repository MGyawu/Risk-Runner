# Deploying Risk Runner to AWS

One EC2 instance runs Caddy (HTTPS) and the Risk Runner web app with
[docker-compose.aws.yml](../../docker-compose.aws.yml). The data lives in **Amazon RDS for
PostgreSQL**, so it survives the instance. Optionally, scanner reports are ingested by **Lambda**
instead of the web server ([part H](#h-serverless-ingestion-lambda)). After a one-time setup,
every push to `main` is tested and deployed by [.github/workflows/deploy-aws.yml](../../.github/workflows/deploy-aws.yml):

```
push to main ─▶ CI tests ─▶ GitHub OIDC token ─▶ AWS role (no stored keys)
                                                     │ SSM Run Command (no SSH)
                                                     ▼
                         EC2: git checkout <sha> ─▶ deploy/deploy.sh
                              reads secrets from SSM Parameter Store (KMS-encrypted)
                              docker compose up --build ─▶ health check

GitHub Actions scans ──▶ EC2 web app ─────────────────────────┐
         or (part H) ──▶ API Lambda ─▶ S3 ─▶ SQS ─▶ Lambda ────┴─▶ RDS PostgreSQL
```

**Already running the older single-server setup** (Postgres in a container on the instance)?
Follow [I. Moving an existing deployment to RDS and Lambda](#i-moving-an-existing-deployment-to-rds-and-lambda)
instead of part A.

**Updating a deployment made before the security update?** Do
[J. Security update](#j-security-update-for-existing-deployments) **before** merging or deploying it.

Contents: [Lessons learned](#lessons-learned-things-to-watch-out-for) ·
[A. One-time setup](#a-one-time-setup) ·
[B. Deploying](#b-deploying) ·
[C. Connecting repositories to scan](#c-connecting-repositories-to-scan) ·
[D. Field test with Juice Shop](#d-field-test-with-owasp-juice-shop) ·
[E. What to check](#e-what-to-check) ·
[F. Troubleshooting](#f-troubleshooting) ·
[G. Pausing, tearing down and rebuilding](#g-pausing-tearing-down-and-rebuilding) ·
[H. Serverless ingestion](#h-serverless-ingestion-lambda) ·
[I. Moving an existing deployment](#i-moving-an-existing-deployment-to-rds-and-lambda) ·
[J. Security update](#j-security-update-for-existing-deployments)

## Before you start

### Placeholders

Replace these everywhere they appear, in commands and in the JSON policy files:

| Placeholder | Example | Where to find it |
|---|---|---|
| `REGION` | `us-east-2` | Region selector, top right of the AWS console |
| `ACCOUNT_ID` | 12 digits | Account menu, top right of the AWS console |
| `GITHUB_OWNER` | your GitHub user or org | Your repository URL |
| `OWNER_ID`, `REPO_ID` | numeric GitHub IDs | Private repos only, see step 8 |
| `INSTANCE_ID` | `i-0abc…` | EC2 → Instances (after step 3) |
| `YOUR_DOMAIN` | `riskrunner.example.com` | Chosen in step 4 |

Before running a command or saving a policy, check that no placeholder is left in it. A
placeholder left in an IAM policy doesn't cause an error when you save it. The policy just
matches nothing, and AWS later reports AccessDenied.

### Use one region for everything

The instance, the Parameter Store values, both IAM policies, the `AWS_REGION` GitHub variable
and the `AWS_REGION=` in the manual deploy command must all use the same region. CloudShell
runs against whichever region the console is set to, so check the region selector before
running commands there.

### Where each command runs

| Where | Used for |
|---|---|
| **CloudShell** (or your machine with the AWS CLI signed in) | Parameter Store (step 5), the permissions script (step 8), IAM checks, troubleshooting |
| **The instance**, through EC2 → Connect → **Session Manager** | Cloning (step 6), container logs |
| **GitHub** (website or `gh`) | Repository variables (step 9) and secrets in scanned repos (section C) |

CloudShell is a separate AWS-hosted machine, not your server. Anything you clone or run there
doesn't affect the instance.

### Lessons learned: things to watch out for

These came up in real deployments. Each one fails quietly or with an unclear message, so check
for them as you go. [F. Troubleshooting](#f-troubleshooting) has the fix for each symptom.

**AWS setup**
- **Region drift.** It's easy to create the instance in one region and the parameters in
  another (CloudShell follows the console's region selector). The deploy then stops with
  *"Missing parameter"*. Pick one region and check it before every command.
- **Placeholders left in policies.** IAM saves a policy that still says `INSTANCE_ID`, `REGION`
  or `ACCOUNT_ID` without complaint. It fails later as AccessDenied. Read each policy back after saving it.
- **The instance role has two parts.** The create wizard only takes the managed policy
  (`AmazonSSMManagedInstanceCore`); the inline parameter policy is added after the role exists.
  The role also has to be **attached to the instance** (IAM instance profile). A role that
  exists but isn't attached gives *"DHMC is not enabled and IAM instance profile is not attached"*.
- **The role name doesn't matter, but the trusted entity does.** The instance role must be
  *AWS service → EC2*, or it won't be offered as an instance profile. Only the deploy role's
  name is referenced anywhere (by the `AWS_DEPLOY_ROLE_ARN` variable).
- **The OIDC provider comes before the deploy role.** Until it exists, the *Web identity*
  wizard has nothing to select.
- **GitHub's OIDC subject format can include numeric IDs.** A trust policy matching only
  `repo:owner/repo:ref:refs/heads/main` can be rejected when GitHub sends
  `repo:owner@OWNER_ID/repo@REPO_ID:…`. The permissions script (step 8) allows both. When in doubt, CloudTrail
  shows the exact subject GitHub sent.

- **There are two separate uses of GitHub OIDC.** One lets *this* repo's workflow sign in to AWS.
  The other lets *scanned* repos sign in to Risk Runner. Setting up one doesn't set up the other.
- **Being able to create roles can mean being admin.** A role that may create other roles and choose
  their permissions can give itself anything. The deploy role may only create roles limited by
  `RiskRunnerIngestBoundary`, so run the permissions script before the first deploy.
- **A tag isn't a fixed version.** `@v4` or `@main` can be changed to point at different code. Use
  full commit hashes for actions in any job that has secrets or can sign in somewhere.

- **A red check doesn't block a merge by itself.** It must be a required check in a ruleset
  ([README: Security checks](../../README.md#security-checks)).
- **A scan that reached nothing looks like a clean scan.** The ZAP job fails if it has no report or
  never got past the login.

- **Send one report per tool.** Risk Runner marks findings missing from a tool's newest report as fixed, so
  two Trivy reports for one repository must be merged first
  ([merge_reports.py](../../.github/scripts/merge_reports.py)). Giving each a different
  `tool` name also works, but a problem in both reports is then listed, and scored, twice.
- **Keep sign-in rights away from scanners.** Only the job that sends results has `id-token: write`.

**Hostname and HTTPS**
- **Use your own IP in the hostname.** Copying an example sslip.io name into the `DOMAIN`
  parameter makes Caddy request a certificate for someone else's IP. The app deploys fine, but
  HTTPS fails with *"tlsv1 alert internal error"*. The `DOMAIN` parameter and the `DOMAIN`
  variable must be the same hostname.
- **Look up the hostname, not the IP.** `nslookup <ip>` returns AWS's `ec2-….amazonaws.com`
  name, which Let's Encrypt won't issue certificates for. Test `nslookup <hostname> 8.8.8.8`;
  some home and office DNS servers block sslip.io/nip.io names even though the public internet resolves them.
- **A successful deploy doesn't mean HTTPS works.** The app can be healthy while Caddy is still
  failing to get a certificate. The Caddy log shows why.

**Secrets and the server**
- **Generated secrets change every time you run the commands.** Rerunning the step 5 block
  creates new tokens. Rerun only the line you mean to change.
- **Let the scripts own the database settings.** `RDS_MASTER_PASSWORD`, `RDS_MASTER_URL`,
  `RDS_APP_PASSWORD` and `RISK_RUNNER_DATABASE_URL` are written by `deploy/aws/database/deploy.sh`. Changing the password
  in the RDS console, or editing the URL by hand, locks the app out. To change the password, `put`
  a new `RDS_MASTER_PASSWORD` and run the workflow.
- **Don't create the database in the RDS console.** The workflow creates `risk-runner` as a
  CloudFormation stack and fails if a database with that name already exists.
- **The app isn't the database administrator.** It signs in as `risk_app`. The administrator `risk` is
  only for the deploy scripts. Keep it out of `.env`, and keep IMDS limited to one hop (step 3), or
  a hacked container could use the instance's role to read it.
- **A shared token is everyone's token.** Whoever has the ingest token can upload for any repository,
  including an empty report that marks all its findings fixed. That's why scanned repos use OIDC.
- **An empty setting must mean "closed".** The server now refuses to start without credentials.
- **Parameters are read only at deploy time.** After changing one, redeploy.
- **Run server commands on the server.** Step 6 runs in Session Manager on the instance (the
  prompt shows `ubuntu@ip-…`), not in CloudShell. Paste one command at a time; two commands run
  together produce odd errors, such as git asking for a password on a public repo.

**Scanned repositories**
- **Secrets, not variables.** `RISK_RUNNER_URL` is read as `secrets.…`. A variable with the same
  name arrives empty.
- **OIDC needs two things:** `id-token: write` in the workflow's `permissions`, and the repository or
  its owner in `RISK_RUNNER_GITHUB_REPOSITORIES` on the server.
- **Setting `permissions` removes the defaults.** Keep `contents: read` next to `id-token: write`, or
  checkout fails.
- **The server decides which branch is the default.** It's recorded on the first upload. If you
  rename the branch, change it on the repository page too.
- **The secret alone does nothing.** The workflow must write a report file and run the upload step.
- **"Fail on findings" blocks the upload.** `semgrep --error` or Trivy `exit-code: 1` stops the
  job before a later upload step runs. Use `if: always()` or a separate report step.
- **A green upload step can still have failed.** Uploads only warn by default. Read the step
  log, or set `fail-on-error: "true"`.
- **A clean scan and a failed scan can look alike.** Both can have zero findings. Risk Runner only marks
  SARIF findings fixed when the scan finished, so a broken scanner can't make a repository look safe.
- **The tool's name is part of a finding's identity.** Changing the `tool` input, or a scanner's own name,
  adds new findings. The ones under the old name stay open, because no newer scan has that name.
- **Two tools, one problem, two findings.** Each tool keeps its own copy with its own status, so triage
  both. Both count toward the risk score.
- **Only the default branch counts.** Pull request and feature branch scans don't change findings.
- **An empty dashboard usually means no token.** Click **Token** and paste the API token.

**Shutting down**
- **Stopping isn't terminating.** A stopped instance keeps its disk and its Elastic IP. The data
  is in RDS, so even a terminated instance doesn't lose findings.
- **A stopped RDS database starts again by itself after 7 days**, and is billed from then on.
- **Disable the deploy workflow before stopping or deleting the instance**, or every push to
  `main` produces a failed deploy. Scanned repos will also show upload warnings until their
  uploads are disabled or the server is back.
- **A new Elastic IP means a new sslip.io/nip.io hostname.** Update the `DOMAIN` parameter, the
  `DOMAIN` variable and `RISK_RUNNER_URL` in each scanned repo.

## A. One-time setup

### 1. Push Risk-Runner to GitHub
Push to the `main` branch. The deploy job stays skipped until step 9, so pushing early is safe.

### 2. Create the instance role
IAM → Roles → Create role → trusted entity type **AWS service**, use case **EC2**.
- In the wizard, attach the managed policy **AmazonSSMManagedInstanceCore**. It lets Session
  Manager and the deploy workflow reach the instance.
- Name it, for example `RiskRunnerInstance`. Nothing depends on the name.
- After the role is created, open it → Add permissions → **Create inline policy** → JSON →
  paste [instance-policy.json](instance-policy.json) with `REGION` and `ACCOUNT_ID` filled in.
  This lets the server read only the `/risk-runner/*` parameters. The wizard only offers
  managed policies, so the inline policy has to be added afterwards.

When you're done, the role's Permissions tab should list both policies.

### 3. Launch the instance
EC2 → Launch instance, in your chosen region:
- **AMI:** Ubuntu Server 24.04 LTS. **Type:** t3.small. **Storage:** 20 GB gp3.
- **Key pair:** optional, since you'll connect through Session Manager instead of SSH.
- **Network:** the default VPC's public subnet is fine. The instance needs outbound internet
  access to reach SSM.
- **Security group:** allow HTTP (80) and HTTPS (443) from anywhere. You don't need port 22.
  Keep the default outbound rule (all traffic).
- **Advanced details → Metadata version:** *V2 only (token required)*. **Metadata response hop
  limit:** `1`. This stops containers from using the instance's AWS role.
- **Advanced details → IAM instance profile:** the role from step 2. This is required. If you
  forget it, see [F. Troubleshooting](#f-troubleshooting).
- **Advanced details → User data:** paste [user-data.sh](user-data.sh). It installs Docker and the AWS CLI.

Then give the instance a fixed public IP:
1. EC2 → **Elastic IPs** → **Allocate Elastic IP address** → Allocate (same region).
2. Select it → Actions → **Associate Elastic IP address** → Resource type **Instance** → pick
   your instance. Leave *Private IP address* at its default and leave *Allow reassociation*
   unchecked → Associate.
3. Check that the instance's Details tab now shows the Elastic IP as its *Public IPv4 address*.

Note the instance ID.

### 4. Choose a hostname
Caddy needs a hostname that resolves to the Elastic IP to get a Let's Encrypt certificate.

- **With a domain:** create an A record such as `riskrunner.yourdomain.com` that points to the Elastic IP.
- **Without a domain:** use `<elastic-ip-with-dashes>.sslip.io`. For an IP of `203.0.113.10`,
  that's `203-0-113-10.sslip.io`. You don't need to create any DNS record. `….nip.io` works
  the same way and is a good fallback.

Check it against a public resolver, which is what Let's Encrypt uses:
`nslookup <hostname> 8.8.8.8`. If this works but a plain `nslookup` returns "non-existent
domain", your local network's DNS is blocking these names. The server is unaffected. To use the
dashboard from that network, switch your machine to a public DNS resolver.

Don't use the instance's `ec2-….amazonaws.com` name, because Let's Encrypt won't issue
certificates for it. Also, `nslookup <ip>` performs a reverse lookup and returns that AWS name.
It doesn't test your hostname.

### 5. Store the secrets in Parameter Store
In CloudShell:

```bash
REGION=REGION   # your region, e.g. us-east-2
put() { aws ssm put-parameter --region "$REGION" --type SecureString --overwrite --name "/risk-runner/$1" --value "$2"; }
put DOMAIN YOUR_DOMAIN
put RISK_RUNNER_INGEST_TOKEN "$(openssl rand -hex 32)"
put RISK_RUNNER_API_TOKEN "$(openssl rand -hex 32)"
put RISK_RUNNER_GITHUB_REPOSITORIES GITHUB_OWNER   # who may upload results
# Optional: Claude analysis
# put RISK_RUNNER_AI_ENABLED true
# put ANTHROPIC_API_KEY sk-ant-...
```

- `openssl rand` generates new random values each time it runs, and nothing is printed.
  Read a value back with
  `aws ssm get-parameter --region "$REGION" --with-decryption --name /risk-runner/<NAME> --query Parameter.Value --output text`.
- **`DOMAIN` must be your real hostname from step 4.** If it's wrong, Caddy requests a
  certificate for a host that isn't your server and HTTPS fails.
- **Don't rerun the whole block later.** It creates new tokens that scanned repos and the
  dashboard don't know about. To change a single value, run just its `put` line.
- `RISK_RUNNER_GITHUB_REPOSITORIES` lists owners (all their repositories) and single `owner/repo`
  names, separated by commas, for example `acme,me/juice-shop`. Only list owners you trust.
- The **ingest token** can upload for any repository. Keep it for uploads by hand; don't put it in scanned repos.
- `RISK_RUNNER_*`, `ANTHROPIC_API_KEY` and `DOMAIN` parameters are copied to the server's `.env`.
  Anything else (such as the database administrator's password) is not. Avoid `$` in values (Docker Compose expands it).
- Check what's stored: `aws ssm get-parameters-by-path --region "$REGION" --path /risk-runner --query 'Parameters[].Name'`.
  This should list at least `DOMAIN`, `RISK_RUNNER_INGEST_TOKEN` and `RISK_RUNNER_API_TOKEN`.
  The first deploy adds `RDS_MASTER_PASSWORD`, `RDS_MASTER_URL`, `RDS_APP_PASSWORD` and `RISK_RUNNER_DATABASE_URL`; don't create those yourself.

### 6. Clone the repo on the server
Connect with EC2 → the instance → **Connect → Session Manager → Connect**. This opens a shell on
the instance itself (not CloudShell). It can take 2–5 minutes after launch before Session
Manager is available. Then switch to the `ubuntu` user:

```bash
sudo -iu ubuntu
```

The prompt should look like `ubuntu@ip-172-…`. Run the following commands one at a time.

For a **public** repo:

```bash
git clone https://github.com/GITHUB_OWNER/Risk-Runner.git ~/Risk-Runner
```

For a **private** repo, give the server a read-only deploy key:

```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub
```

Add the printed key in GitHub → Risk-Runner → Settings → Deploy keys (leave write access off). Then:

```bash
git clone git@github.com:GITHUB_OWNER/Risk-Runner.git ~/Risk-Runner
```

A public HTTPS clone never asks for a password. If git asks for one, the URL is wrong. A common
cause is two commands pasted onto one line. Press Ctrl+C and retry.

That's all the instance needs. The deploy job checks out the right commit here every time.

### 7. Let GitHub sign in to AWS (OIDC provider, once per account)
IAM → Identity providers → Add provider → **OpenID Connect**:
- Provider URL: `https://token.actions.githubusercontent.com`
- Audience: `sts.amazonaws.com`

If the console shows a *Get thumbprint* button, click it. If the provider is already listed,
don't add a second one.

### 8. Create the deploy role and give it permissions
Both parts are required. If `RiskRunnerGitHubDeploy` already exists from an earlier setup,
skip part 1, but **always do part 2**: the deploy fails with *"not authorized"* until it has run.

**1. Create the role (once).** IAM → Roles → Create role → trusted entity type **Web identity**
→ provider `token.actions.githubusercontent.com` (listed after step 7), audience
`sts.amazonaws.com`. If the console asks for a GitHub organization, repository and branch, enter
`GITHUB_OWNER`, `Risk-Runner` and `main`. Add no permissions. Name it `RiskRunnerGitHubDeploy`
and create it.

**2. Give it permissions, in CloudShell.** Repeat this whenever the instance is replaced or the
policy files change. The workflow can't do it itself: it signs in as this role, and a role
can't give itself permissions.

```bash
git clone https://github.com/GITHUB_OWNER/Risk-Runner.git ~/Risk-Runner
```

(If `~/Risk-Runner` already exists in CloudShell, run `cd ~/Risk-Runner && git pull` instead.)

```bash
cd ~/Risk-Runner && AWS_REGION=REGION INSTANCE_ID=INSTANCE_ID GITHUB_OWNER=GITHUB_OWNER ./deploy/aws/bootstrap-permissions.sh
```

The script sets the role's trust policy (only workflows on `main` of your repo can use it), creates
the `RiskRunnerIngestBoundary` policy (the most that roles made by the workflow may ever do), and creates these three inline policies. Don't create them by hand:

| Inline policy | From | Lets the workflow |
|---|---|---|
| `RiskRunnerDeploySsm` | [deploy-role-policy.json](deploy-role-policy.json) | Send deploy commands to this one instance |
| `RiskRunnerDeployDatabase` | [database/deploy-role-policy.json](database/deploy-role-policy.json) | Create and update the RDS database |
| `RiskRunnerDeployIngest` | [serverless/deploy-role-policy.json](serverless/deploy-role-policy.json) | Deploy the serverless ingest stack |

It ends with `Done. Role ARN: arn:aws:iam::…:role/RiskRunnerGitHubDeploy`. Copy that ARN for
step 9.

- **It lists other inline policies** (for example `RiskRunnerDeploy`, pasted by hand in an
  earlier setup)? Delete them; they're replaced by the three above:
  `aws iam delete-role-policy --role-name RiskRunnerGitHubDeploy --policy-name RiskRunnerDeploy`.
- **Private repo:** the script can't look up the repo's numeric IDs. Run
  `curl -s https://api.github.com/repos/GITHUB_OWNER/Risk-Runner -H "Authorization: Bearer $(gh auth token)" | jq '{OWNER_ID: .owner.id, REPO_ID: .id}'`
  on your machine and add `OWNER_ID=… REPO_ID=…` to the command.
- **Check:** `aws iam list-role-policies --role-name RiskRunnerGitHubDeploy` lists exactly the
  three policies above.

### 9. Configure the GitHub repo
These are **variables**, not secrets, because none of them is sensitive. Go to Settings → Secrets
and variables → Actions → **Variables** tab, or use `gh`:

```bash
gh variable set AWS_REGION --body REGION
gh variable set AWS_DEPLOY_ROLE_ARN --body arn:aws:iam::ACCOUNT_ID:role/RiskRunnerGitHubDeploy
gh variable set EC2_INSTANCE_ID --body INSTANCE_ID
gh variable set DOMAIN --body YOUR_DOMAIN
```

Enter plain values, with no `https://`, quotes or trailing spaces. `DOMAIN` must match the
`/risk-runner/DOMAIN` parameter. Setting `EC2_INSTANCE_ID` enables the deploy job.

### 10. First deploy
GitHub → Risk-Runner → Actions → **Deploy to AWS** → **Run workflow** on `main` (or push to
`main`). The first run takes about 20 minutes:

| Job | What it does the first time |
|---|---|
| `database` | Creates the RDS database (about 10 minutes) and the database parameters |
| `migrate` | Prints *nothing to migrate (fresh install)* and creates the app's limited database user, `risk_app` |
| `deploy` | Builds and starts the server on the instance, then checks `https://YOUR_DOMAIN/api/health` |
| `deploy-ingest` | Deploys the serverless ingest stack ([part H](#h-serverless-ingestion-lambda)); the run's **Summary** shows its URL |

If a job fails, fix the cause (see [F. Troubleshooting](#f-troubleshooting)) and run the workflow
again. Every job is safe to rerun. The server's output is in the "Server output" group of the
*Deploy through SSM Run Command* step. The first certificate can take a minute or two after the
deploy finishes.

### Deploying by hand instead (optional)
The workflow runs these same scripts. Running them yourself first shows any setup problem
directly in the terminal.

1. **Database**, in CloudShell, with the repo cloned as in step 8 (about 10 minutes, ends with
   `Database ready at …`):
   ```bash
   cd ~/Risk-Runner && AWS_REGION=REGION INSTANCE_ID=INSTANCE_ID ./deploy/aws/database/deploy.sh
   ```
   It creates the `risk-runner-db` CloudFormation stack: a db.t4g.micro PostgreSQL 17 database
   named `risk-runner` in the instance's VPC, reachable only from the instance's security group,
   encrypted, with 7-day backups and deletion protection. It also generates the passwords and
   stores the database parameters.
2. **Server**, on the instance (Session Manager, `sudo -iu ubuntu`). Create the app's database user first:
   ```bash
   cd ~/Risk-Runner && AWS_REGION=REGION AWS_DEFAULT_REGION=REGION ./deploy/aws/database/setup-app-user.sh
   ```
   ```bash
   cd ~/Risk-Runner && AWS_REGION=REGION ./deploy/deploy.sh
   ```
   The first build takes several minutes and ends with `Deployed.` Then open
   `https://YOUR_DOMAIN/api/health`, which should return `{"status":"ok",…}`.
3. **Serverless ingest:** [part H, step 2](#2-deploying-it-by-hand-optional).

Later workflow runs find these already in place and leave them as they are.

## B. Deploying

- Push to `main`. **CI** runs the tests, then **Deploy to AWS** updates the database stack,
  deploys that exact commit to the server (with a health check) and deploys the serverless
  ingest stack. Each job does nothing when there's nothing to change.
- To redeploy without a code change, go to Actions → Deploy to AWS → **Run workflow** on `main`.
  The server reads Parameter Store only during a deploy, so redeploy after changing any parameter.
- The server's output appears in the "Server output" group of the *Deploy through SSM Run Command* step.
- To undo a change, revert it on `main` and push; the workflow deploys the reverted version.
  Undoing the RDS and Lambda change has extra steps: see [Roll back](#roll-back-if-something-is-wrong).
- To let another repository upload: add it to `RISK_RUNNER_GITHUB_REPOSITORIES`, then run the workflow.
- To rotate the ingest or API token: `put` the new value, then run the workflow. Paste a new API token
  into the dashboard's Token button. If you
  use serverless ingestion, redeploy that stack too ([part H](#h-serverless-ingestion-lambda)),
  since the Lambda gets the token at deploy time.
- To change a database password: `put RDS_APP_PASSWORD "$(openssl rand -hex 24)"` (the app's) or
  `put RDS_MASTER_PASSWORD "$(openssl rand -hex 24)"` (the administrator's), then run the workflow.
  Changing the app's password interrupts the dashboard for a few minutes, until the `deploy` job finishes.

Open `https://YOUR_DOMAIN`, click **Token** (top right), and paste the `RISK_RUNNER_API_TOKEN`
value. Until you do, the dashboard stays empty, because the read API requires the token. The browser
forgets it when you close the tab.

The dashboard has three views:
- **Overview:** portfolio risk, risk bands, the 30-day trend and the top findings.
- **Findings:** every finding, with filters and search. Open a finding to see how its score
  breaks down, or triage it (accepted, false positive, fixed).
- **Repository page** (click a repository): set its business context (criticality, exposure,
  data sensitivity, compliance, revenue impact) and save to rescore. **Run analysis** needs the
  optional Claude parameters from step 5. Without them it reports "AI analysis is disabled".

## C. Connecting repositories to scan

Do this in each repository whose scan results should appear in Risk Runner.

### 1. Let the repository upload
Uploads sign in with **GitHub OIDC**: GitHub gives the workflow a short-lived signed token saying which
repository and branch it is. No upload token is stored, and a repository can't upload for another one.

1. **On the server:** the repository or its owner must be in `RISK_RUNNER_GITHUB_REPOSITORIES` (step 5).
   After changing it, run the Deploy to AWS workflow.
2. **In the scanned repository:** Settings → Secrets and variables → Actions → **Secrets** tab → add
   `RISK_RUNNER_URL` with the value `https://YOUR_DOMAIN`. For
   [serverless ingestion](#h-serverless-ingestion-lambda), add `RISK_RUNNER_INGEST_URL` instead.
3. **In its workflow file**, at the top level (or in the job that uploads):
   ```yaml
   permissions:
     contents: read
     id-token: write
   ```

Pull requests from forks can't upload, because GitHub doesn't give them an OIDC token.

### 2. Make the workflow produce a report and upload it
Having access isn't enough. Each scan job needs to:

1. **Write a report file** in a supported format (SARIF, Trivy JSON, Grype JSON or ZAP JSON).
   Console output alone is not uploaded.
2. **Run the upload step after the scanner:**
   ```yaml
   - name: Upload to Risk Runner
     if: always()        # still upload when the scanner fails the job on findings
     uses: GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA
     with:
       server-url: ${{ secrets.RISK_RUNNER_URL }}
       report: semgrep.sarif
       fail-on-error: "true"   # optional: make a rejected upload fail the step
   ```
   Replace `RISK_RUNNER_COMMIT_SHA` with the full 40-character hash of a Risk-Runner commit you trust
   (Risk-Runner → Commits → copy button). Using `@main` would run whatever is there next time.
3. **Keep any "fail the build" behavior from blocking the upload.** Scanners set to fail on
   findings (`semgrep --error`, Trivy `exit-code: '1'`) stop later steps. Either give the upload
   `if: always()`, or generate the report in a separate non-failing step before the gating scan.
4. **Run on a normal runner with bash, curl and python3.** The upload action uses them, and
   minimal scanner containers such as `semgrep/semgrep` may not include them. Install the
   scanner instead, e.g. `pip install semgrep`.

By default a failed upload only shows a **warning** and the step stays green. Check the step
log, or set `fail-on-error: "true"` while setting things up.

Only scans of the repository's **default branch** create, reopen or fix findings. Scans of
other branches and pull requests are recorded but don't change posture.

#### Example: Semgrep (SAST) that still fails the build on findings

```yaml
permissions:
  contents: read
  id-token: write

jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install semgrep
      - run: semgrep scan --config p/default --sarif --output semgrep.sarif --metrics off --error
      - name: Upload to Risk Runner
        if: always()
        uses: GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA
        with:
          server-url: ${{ secrets.RISK_RUNNER_URL }}
          report: semgrep.sarif
          scan-type: sast
```

#### Example: Trivy image scan (SCA), with all severities sent and HIGH/CRITICAL still failing the build

```yaml
      - run: docker build -t app-image .
      - name: Trivy report for Risk Runner
        uses: aquasecurity/trivy-action@v0.36.0
        with:
          image-ref: app-image
          format: json
          output: trivy.json
          exit-code: "0"
      - name: Upload to Risk Runner
        uses: GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA
        with:
          server-url: ${{ secrets.RISK_RUNNER_URL }}
          report: trivy.json
      - name: Fail on HIGH/CRITICAL
        uses: aquasecurity/trivy-action@v0.36.0
        with:
          image-ref: app-image
          severity: HIGH,CRITICAL
          ignore-unfixed: true
          exit-code: "1"
```

For a job with several images, merge the reports into one before uploading
([merge_reports.py](../../.github/scripts/merge_reports.py)); separate uploads would mark each other's findings fixed. Pin scanner actions to a
commit hash, as the example workflows do, rather than a tag or `@master`.

More complete workflows: [examples/security-scan.yml](../../examples/security-scan.yml)
(CodeQL, Trivy, ZAP) and [examples/juice-shop-security-scan.yml](../../examples/juice-shop-security-scan.yml).

### 3. Check the upload
Push to the default branch and open the run. A successful upload step logs a line like:

```
Risk Runner: semgrep (sast): 42 findings, 42 new, 0 fixed. Repository risk score: 71.3
```

The repository then appears in the dashboard. CVE, EPSS and KEV enrichment follows within a few
minutes. If the log shows a warning instead, see [F. Troubleshooting](#f-troubleshooting).

## D. Field test with OWASP Juice Shop

Juice Shop is deliberately vulnerable, so don't host it on AWS. The workflow runs it only
inside the GitHub runner and scans `localhost`.

1. Fork https://github.com/juice-shop/juice-shop and enable workflows in the fork's **Actions** tab.
2. Add the upload action and the workflow to the fork:
   ```bash
   git clone https://github.com/GITHUB_OWNER/juice-shop.git && cd juice-shop
   mkdir -p .github/actions/risk-runner-upload
   cp ~/GitHub/Risk-Runner/action/action.yml .github/actions/risk-runner-upload/
   cp ~/GitHub/Risk-Runner/examples/juice-shop-security-scan.yml .github/workflows/risk-runner.yml
   ```
3. Let the fork upload ([section C](#1-let-the-repository-upload)) and add the secret:
   ```bash
   gh secret set RISK_RUNNER_URL --repo GITHUB_OWNER/juice-shop
   ```
4. Commit and push to `master`. Semgrep (SAST), Trivy (SCA) and ZAP baseline (DAST) run and upload.

## E. What to check

1. **Findings:** the scanned repository appears with findings from each scanner. Wait a minute or two for CVE/EPSS/KEV enrichment.
2. **Business context:** set criticality 5, internet-facing, restricted data, "PCI", revenue-impacting, then save. Scores should rise.
3. **Ranking:** do Juice Shop's known SQL injection, XSS and auth problems rank near the top? If not, tune the weights in `scoring.py`.
4. **Claude analysis (optional):** add the AI parameters (step 5), redeploy, then click **Run analysis**.
5. **Fixed findings:** remove a vulnerable dependency and push. Those findings should be marked fixed.

## F. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Session Manager: *"DHMC is not enabled and IAM instance profile is not attached"*; agent log: *"unable to acquire credentials … instance management role is not configured"* | The instance has no role. EC2 → instance → Actions → Security → **Modify IAM role** → pick the step 2 role → reboot → wait 2–5 min. Ignore the DHMC suggestion. |
| The role isn't offered in *Modify IAM role* | It wasn't created as *AWS service → EC2*. Its trust relationship must show `ec2.amazonaws.com`. Recreate it. |
| Session Manager still can't connect with the role attached | Confirm the role has `AmazonSSMManagedInstanceCore`, check Systems Manager → Fleet Manager for the instance, and check that the subnet has an internet route and the security group allows outbound traffic. |
| `git clone` asks for a password | The URL is malformed (often two commands pasted together) or the repo is private. Ctrl+C, then see step 6. |
| `deploy.sh`: *"Missing parameter /risk-runner/DOMAIN"* (or another name) | The parameters are in a different region, or that one wasn't saved. On the instance: `aws ssm get-parameters-by-path --region REGION --path /risk-runner --query 'Parameters[].Name'`. An empty list means a region mismatch: recreate the parameters in the right region and delete the others. |
| `deploy.sh`: AccessDenied reading parameters | The instance role's inline policy has the wrong region or account ID, or a placeholder left in it. |
| `deploy.sh`: *"Missing parameter /risk-runner/RISK_RUNNER_DATABASE_URL"* | The database hasn't been created in this region yet. Run the workflow; its `database` job creates it (step 10). |
| Workflow: *"assumed-role/RiskRunnerGitHubDeploy/GitHubActions is not authorized to perform: ec2:DescribeInstances"* (or another `rds:`, `cloudformation:`, `lambda:` action) | The permissions script hasn't run for this setup, or ran for another region or instance. `aws iam list-role-policies --role-name RiskRunnerGitHubDeploy` should list `RiskRunnerDeploySsm`, `RiskRunnerDeployDatabase` and `RiskRunnerDeployIngest`. Run step 8's **Permissions** bullet, then re-run the failed jobs. |
| `database` job: *"risk-runner already exists"* | A database with that name was created outside the stack (for example in the console). Delete or rename it, or import it into the stack, then rerun. |
| `database` job: AccessDenied | The deploy role is missing the database policy. Rerun `bootstrap-permissions.sh`. |
| App unhealthy; its log (`docker compose -f docker-compose.aws.yml logs risk-runner --tail 80`) shows *"connection timed out"* to the RDS host | The database allows the instance's **first** security group. If you changed the instance's security groups, rerun the workflow so the stack picks up the new one. |
| App log: *"password authentication failed"* | The URL and the RDS password don't match, usually after a change in the RDS console. Rerun the workflow: the `database` job sets both from `RDS_MASTER_PASSWORD`. |
| Deploy workflow: *"Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity"* | The trust policy doesn't match what GitHub sent. In the deploy region, open CloudTrail → Event history → Event name `AssumeRoleWithWebIdentity`. The event's `userIdentity.userName` is the exact `sub` GitHub sent; make the trust policy match it. Also check the provider ARN, the audience and the `AWS_DEPLOY_ROLE_ARN` variable. |
| Deploy workflow: *"not authorized to perform: ssm:SendCommand … because no identity-based policy allows"* | The deploy role's inline policy still says `INSTANCE_ID` (or has the wrong region or account). Fill it in and save. |
| Health check: *"TLS connect error … tlsv1 alert internal error"* | Caddy has no certificate yet. On the instance, run `docker compose -f docker-compose.aws.yml logs caddy --tail 100`. A *"Timeout during connect"* for a different hostname or IP means `/risk-runner/DOMAIN` is wrong: fix it and redeploy. A timeout for your own IP means ports 80/443 are blocked. *rateLimited* means a Let's Encrypt limit: switch to `….nip.io` (update the parameter and the variable, then redeploy). If the log shows the certificate is still being obtained, wait and rerun. |
| `nslookup` on an sslip.io name: *"Non-existent domain"* | Your local DNS is blocking it. Test with `nslookup <name> 8.8.8.8`. |
| Upload warning: *"Invalid or missing bearer token"* | The server's log says why (*"Upload refused: …"*): `docker compose -f docker-compose.aws.yml logs risk-runner --tail 80`, or CloudWatch `/aws/lambda/risk-runner-ingest-api`. Usually the repository isn't in `RISK_RUNNER_GITHUB_REPOSITORIES`, that parameter was changed without redeploying, or the workflow still sends an old `token:`. |
| Upload warning: *"no token, and the job can't use OIDC"* | Add `id-token: write` (and `contents: read`) to the workflow's `permissions`. Pull requests from forks can't upload. |
| Upload warning: *"This token is for … and can't upload results for another repository"* | Remove the `repository:` input from the upload step. |
| Server log: *"GitHub token not accepted: Audience doesn't match"* | The step's `audience` must equal the server's `RISK_RUNNER_GITHUB_OIDC_AUDIENCE`. Both default to `risk-runner`. |
| Scans run, but findings don't change after the default branch was renamed | Set the new name on the repository page in the dashboard. |
| App won't start: *"set RISK_RUNNER_API_TOKEN"* or *"must be a random value"* | Set the named parameter to `openssl rand -hex 32` and redeploy. On your own computer, use `RISK_RUNNER_DEV=true` instead. |
| `deploy-ingest` job: *"not authorized to perform: iam:CreateRole"* or *"iam:PutRolePermissionsBoundary"* | `RiskRunnerIngestBoundary` or the new deploy policy is missing. Run step 8's permissions script, then rerun the job. |
| `migrate` job: *"ParameterNotFound"* for `RDS_MASTER_URL` | The `database` job hasn't run with this version. Run the whole workflow. |
| App log: *"password authentication failed for user risk_app"* | The user's password wasn't updated. Run the whole workflow; its `migrate` job sets it. |
| App log: *"certificate verify failed"* or *"root certificate file … does not exist"* | The URL has `sslmode=verify-full`. For a database other than RDS, add `&sslrootcert=system` to the URL, or the path of its CA file. |
| On your own computer, another machine can't open the dashboard | Intended: it only listens on your machine. Use the HTTPS setup, or set `RISK_RUNNER_HOST=0.0.0.0` together with tokens. |
| Upload warning: *"report not found"* | The scanner didn't write the file named in `report:`. Check the scanner's output flags and that both steps run in the same job. |
| Scans run but nothing appears in the dashboard | Check the upload step's log for warnings (uploads stay green by default), check that the push went to the default branch, and check that the dashboard Token is set. |
| Fixed SARIF findings stay open | Check that the scan ran on the default branch and finished. In the SARIF file, `results` must be a list (it can be empty) and `executionSuccessful` must not be `false`. The tool name must also be the same as before. |
| The same problem is listed twice | Two tools reported it (check the tool on each finding). Triage both, or stop uploading one tool. |
| Old findings stay open after a tool was renamed | No newer scan has the old name. Set the upload step's `tool` input back to the old name and scan `main` again, or triage them. |
| Upload fails with a server error (500), and the log shows *"UNIQUE constraint failed"* or *"duplicate key value … fingerprint"* | The server is older than the fix for two tools reporting one problem. Deploy the newest version, then rerun the scan. |
| Many Semgrep findings become fixed right after an update | Expected once: older versions ignored clean SARIF scans. The next clean scan of the default branch catches up. |
| *"AI analysis is disabled"* | Optional feature: add `RISK_RUNNER_AI_ENABLED=true` and `ANTHROPIC_API_KEY` parameters (step 5), then redeploy. |

## G. Pausing, tearing down and rebuilding

Rough monthly costs (us-east-1 list prices):

| Item | Per month |
|---|---|
| EC2 t3.small, running | ~$15 |
| EC2 20 GB disk | ~$1.60 |
| Public IPv4 address (billed even while the instance is stopped) | ~$3.60 |
| RDS db.t4g.micro, Single-AZ, running (free tier covers it on eligible accounts) | ~$11.70 |
| RDS 20 GB storage and backups | ~$2.30 |
| Serverless ingestion (Lambda, SQS, S3, API), at about 1,000 uploads | under $1 |

Parameters, IAM roles, the OIDC provider and the S3 gateway endpoint are free. Without the
Postgres container, a smaller instance (t3.micro, ~$7.60) may be enough. The frontend build on a
1 GB instance can run out of memory, so add swap if you try it.

### Pause (keeps all data and settings)

1. GitHub → Risk-Runner → Actions → **Deploy to AWS** → **⋯** → **Disable workflow**, so pushes
   to `main` don't try to deploy to a stopped instance. (CI still runs.)
2. Optionally disable the scan workflows in scanned repositories. Otherwise their uploads warn,
   or fail if `fail-on-error` is set.
3. EC2 → the instance → Instance state → **Stop**. Don't terminate it.
4. RDS → the database → Actions → **Stop temporarily**. RDS starts it again after 7 days, so
   repeat this weekly or take a snapshot and delete it for longer pauses.

While paused, you pay only for the EC2 disk, the Elastic IP and the RDS storage, about $7 a month.

**Resume:**
1. RDS → the database → Actions → **Start**, and wait until it's *Available*. Then EC2 →
   Instance state → **Start**. The Elastic IP, hostname, certificate and data are all kept, and
   the containers restart on their own.
2. After a minute or two, check `https://YOUR_DOMAIN/api/health`.
3. Re-enable the **Deploy to AWS** workflow and run it once, which deploys any commits pushed
   while paused. Re-enable any scan workflows you disabled.

### Tear down but keep the setup reusable (about $0 a month)

This deletes the server and the database: findings, triage decisions and business context.
Findings come back on the next scans; triage decisions and business context must be re-entered.

1. Disable the **Deploy to AWS** workflow (or unset `EC2_INSTANCE_ID` so the deploy job skips).
2. If you use serverless ingestion: CloudFormation → `risk-runner-ingest` → **Delete**. Empty its
   reports bucket first if the delete stops on it.
3. EC2 → the instance → Instance state → **Terminate**.
4. EC2 → Elastic IPs → select it → Actions → **Release Elastic IP addresses**.
5. RDS → the database → Modify → turn off deletion protection → Apply immediately. Then
   CloudFormation → `risk-runner-db` → **Delete**. A final snapshot is taken automatically (about
   $0.095 per GB-month; delete it under RDS → Snapshots when you no longer need it).
6. Keep the parameters, both IAM roles and the OIDC provider. They cost nothing and make
   rebuilding quick.

**Rebuild later:**
1. Step 3: launch a new instance with the same instance role, and allocate and associate a new Elastic IP.
2. The IP is new, so update the hostname. With your own domain, point the A record at the new
   IP. With sslip.io or nip.io, the hostname changes: update the `/risk-runner/DOMAIN` parameter
   and the `DOMAIN` variable, and `RISK_RUNNER_URL` in scanned repositories.
3. Step 6: clone the repo on the new instance.
4. Update the `EC2_INSTANCE_ID` variable and rerun `bootstrap-permissions.sh` (step 8) with the new `INSTANCE_ID`.
5. Re-enable the **Deploy to AWS** workflow and run it on `main` (step 10). It creates the
   database again and deploys the server and the serverless stack. The tokens are unchanged, so
   your dashboard Token still works.
6. To get the old data back, restore the final snapshot afterwards (RDS → Snapshots → Restore
   creates a separate database; copy the data over with `pg_dump`/`pg_restore` as in
   `deploy/aws/migrate-to-rds.sh`).

### Remove everything

Tear down as above, then:
- Delete the parameters:
  ```bash
  aws ssm delete-parameters --region REGION --names $(aws ssm get-parameters-by-path --region REGION --path /risk-runner --query 'Parameters[].Name' --output text)
  ```
- Delete the `risk-runner-artifacts-ACCOUNT_ID-REGION` S3 bucket (serverless deploy packages).
- Delete both IAM roles, the `RiskRunnerIngestBoundary` policy and, if nothing else uses it, the `token.actions.githubusercontent.com` identity provider.
- Delete the `AWS_REGION`, `AWS_DEPLOY_ROLE_ARN`, `EC2_INSTANCE_ID`, `DOMAIN` and `SERVERLESS_INGEST` variables.
- Remove the `RISK_RUNNER_URL` and `RISK_RUNNER_INGEST_URL` secrets (and an old `RISK_RUNNER_TOKEN`) and the upload steps from scanned repositories.

## H. Serverless ingestion (Lambda)

Optional. Reports go from GitHub Actions to S3 and are processed by Lambda, so uploads don't
depend on the web server and large reports (up to 50 MB) never pass through it.

```
Action ─POST /uploads─▶ API Lambda ─▶ presigned S3 upload        (no VPC, never touches the DB)
Action ─report─▶ S3 reports/ ─▶ SQS ─▶ processor Lambda ─▶ RDS    (in the VPC, no internet)
Action ─GET /uploads/{id}─▶ API Lambda ─▶ result (score, counts)  (polls up to 2 minutes)
```

- The stack is [serverless/template.yaml](serverless/template.yaml): an S3 bucket (private,
  encrypted, files kept 90 days), an SQS queue with a dead-letter queue (3 attempts), two Lambda
  functions, an HTTP API, an S3 gateway endpoint (free) and a security group rule that lets the
  processor reach RDS.
- The processor has no internet access, so it doesn't fetch CVE intel. The web server checks
  every 10 minutes for CVEs without intel (`RISK_RUNNER_PENDING_ENRICHMENT_MINUTES`) and
  enriches them. No NAT gateway (about $33 a month) is needed.
- At most two reports are processed at once. Reports for the same repository wait for each
  other (a database lock), so lifecycle changes don't conflict.
- The web server's `POST /api/v1/ingest` keeps working, and you can ingest while the dashboard is
  in use. Uploads to either one share the same lock, so a web upload and a Lambda upload for one
  repository also take turns. Repos can move over one at a time.

Uses the RDS database named `risk-runner` that the workflow creates (step 10).

### 1. Deploy it
The **Deploy to AWS** workflow deploys the stack on every run (the `deploy-ingest` job). Its
summary page shows the ingest URL and the `gh secret set` command for step 3. To skip it, set
`gh variable set SERVERLESS_INGEST --body false`.

The script reads `RISK_RUNNER_DATABASE_URL`, `RISK_RUNNER_INGEST_TOKEN` and
`RISK_RUNNER_GITHUB_REPOSITORIES` from Parameter Store,
finds the VPC, subnets and security group from the RDS instance, builds the Lambda package and
deploys the `risk-runner-ingest` stack. The first deploy takes about 5 minutes. If you change one of them,
run the workflow again: the functions get the values at deploy time.

### 2. Deploying it by hand (optional)
From CloudShell, with the repo cloned as in step 8:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh && source ~/.local/bin/env
```

```bash
cd ~/Risk-Runner && git pull && AWS_REGION=REGION ./deploy/aws/serverless/deploy.sh
```

It ends with `Deployed. Ingest URL: https://abc123.execute-api.REGION.amazonaws.com`.

### 3. Point scanned repositories at it
In each scanned repository, add the secret and the `ingest-url` input:

```bash
gh secret set RISK_RUNNER_INGEST_URL --repo OWNER/REPO --body https://abc123.execute-api.REGION.amazonaws.com
```

```yaml
- name: Upload to Risk Runner
  if: always()
  uses: GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA
  with:
    ingest-url: ${{ secrets.RISK_RUNNER_INGEST_URL }}
    report: trivy.json
```

When `ingest-url` is set, `server-url` isn't needed. The step log looks the same as before. If
processing takes longer than `wait-seconds` (default 120), the step reports the upload as queued
and the results appear on the dashboard when they're done.

### 4. Check it
- The upload step logs `Risk Runner: … Repository risk score: …` and the dashboard shows the scan.
- Logs: CloudWatch → Log groups → `/aws/lambda/risk-runner-ingest-api` and `…-processor`.
- Failed messages: SQS → `risk-runner-ingest-dlq` → Send and receive messages → Poll. It should be empty.

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `deploy.sh`: *"Missing parameter /risk-runner/…"* | Run step 5 for that parameter, in this region. |
| `deploy.sh`: *"DBInstanceNotFound"* | The database isn't named `risk-runner`, or it's in another region. Set `DB_INSTANCE_ID=<name>` before the command. |
| `deploy.sh`: *"uv: command not found"* | Run the uv install line, or `source ~/.local/bin/env` in a new CloudShell session. |
| Stack fails on `S3GatewayEndpoint`: *"route table … already has a route with destination-prefix-list-id"* | The VPC already has an S3 gateway endpoint for some route tables. Add those route tables to it instead (VPC → Endpoints), then rerun. |
| Upload warning: *"ingest endpoint rejected the upload: {"detail":"Invalid or missing bearer token"}"* | See the same message in [F. Troubleshooting](#f-troubleshooting). After changing `RISK_RUNNER_GITHUB_REPOSITORIES` or the ingest token, rerun `deploy.sh`. |
| Upload stays *queued*; processor log shows a timeout connecting to RDS | The processor's security group rule is missing. Rerun `deploy.sh`. If the database has several security groups, check that the first one listed in RDS is attached to it. |
| Upload stays *queued*; processor log is empty | Check the queue (messages in flight or in the DLQ) and that the bucket's event notification points at the queue (S3 → bucket → Properties → Event notifications). |
| Upload warning: *"report was rejected: …"* | The report isn't a supported format. Same causes as a 422 from the web server. |
| CVEs show no EPSS/KEV for a while | Expected for up to 10 minutes after a Lambda ingest. Check the web server's log for *"Enriching N new CVEs"*. |

## I. Moving an existing deployment to RDS and Lambda

For a server set up with the older guide (Postgres in a container on the instance). The workflow
does the move: it creates the database, copies the data, deploys the new server and the
serverless stack. The old database volume stays on the instance, untouched, so you can roll back.

### 1. Allow the workflow to do it (once, in CloudShell)
The role from step 8 can only send commands to the instance. Give it the new permissions:

```bash
git clone https://github.com/GITHUB_OWNER/Risk-Runner.git ~/Risk-Runner
```

(If `~/Risk-Runner` already exists in CloudShell, run `cd ~/Risk-Runner && git pull` instead.)

```bash
cd ~/Risk-Runner && AWS_REGION=REGION INSTANCE_ID=INSTANCE_ID GITHUB_OWNER=GITHUB_OWNER ./deploy/aws/bootstrap-permissions.sh
```

It ends with `Done. Role ARN: …`. It may list an inline policy from your earlier setup (for example `RiskRunnerDeploy`); that one is
now covered by `RiskRunnerDeploySsm` and can be deleted.

To try a branch before merging it, clone that branch (`git clone -b BRANCH …`) and add
`BRANCH=BRANCH` to the command, then run the workflow on that branch. Rerun the command without
`BRANCH=` afterwards so only `main` can deploy. While a branch is deployed, a push to `main`
puts `main`'s version back on the server.

### 2. Run the workflow
GitHub → Risk-Runner → Actions → **Deploy to AWS** → **Run workflow** on `main` (a push to
`main` does the same). It takes about 20 minutes the first time:

| Job | What it does | Typical time |
|---|---|---|
| `database` | Creates the RDS database and the database parameters | ~10 min first time |
| `migrate` | On the instance: dumps the old Postgres container and restores it into RDS, then prints row counts from both. Skips if RDS already has data. | ~1 min |
| `deploy` | Checks out the commit on the instance, starts the new version (no Postgres container) and runs the health check | ~5 min |
| `deploy-ingest` | Deploys the Lambda stack. The run's **Summary** shows the ingest URL | ~5 min |

Check the result:
- The `migrate` job's *Server output* shows the row counts (old | RDS); they should match.
- The dashboard still shows your repositories, findings, triage decisions and business context.

### 3. Try serverless ingestion on one repository
First let it upload ([section C](#1-let-the-repository-upload)). In a scanned repository: add the `RISK_RUNNER_INGEST_URL` secret with the command from the run's
Summary, and change its upload step to

```yaml
uses: GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA
with:
  ingest-url: ${{ secrets.RISK_RUNNER_INGEST_URL }}
  report: …
```

Push to its default branch and check the upload step's log and the dashboard. Repositories that
still use `server-url` keep working.

### Doing it by hand instead
The same scripts work without the workflow, one at a time: `deploy/aws/database/deploy.sh` in
CloudShell ([Deploying by hand](#deploying-by-hand-instead-optional)), then on the instance (Session Manager, `sudo -iu ubuntu`, `cd ~/Risk-Runner`):
`git fetch origin && git checkout main && git pull`, then with
`export AWS_REGION=REGION AWS_DEFAULT_REGION=REGION`: `./deploy/aws/migrate-to-rds.sh`,
`./deploy/aws/database/setup-app-user.sh` and `./deploy/deploy.sh`, and part H
step 2 for the Lambda stack.

To look inside the RDS database from the instance:

```bash
PGURL=$(aws ssm get-parameter --region REGION --with-decryption --name /risk-runner/RDS_MASTER_URL --query Parameter.Value --output text)
```

```bash
docker run --rm -it --network host -v ~/Risk-Runner/deploy/aws/database/rds-ca.pem:/rds-ca.pem:ro postgres:17 psql "$PGURL&sslrootcert=/rds-ca.pem"
```

Then for example `select count(*) from findings;`.

### Roll back if something is wrong
Revert the change on `main`: on GitHub, open the merged pull request and click **Revert**, then
merge the revert pull request. Or from a clone:

```bash
git checkout main && git pull && git log --merges --oneline -5
```

```bash
git revert -m 1 MERGE_COMMIT_SHA && git push origin main
```

The push runs the old workflow, which starts the old Postgres container again.
- **Moved from the older setup:** the container uses its untouched volume, so it has the data
  from before the move. Anything uploaded while on RDS isn't in it; rerun those scans.
- **Fresh install** (no old volume): it starts empty, and needs a `/risk-runner/POSTGRES_PASSWORD`
  parameter (`put POSTGRES_PASSWORD "$(openssl rand -hex 24)"`).
- Change scanned repositories that use `ingest-url` back to `server-url`.
- The RDS database and the `risk-runner-ingest` stack keep running and cost money. Delete them
  as in part G if you won't come back to them.
- To bring the change back later, revert the revert commit (`git revert REVERT_COMMIT_SHA`).
  Merging the old branch again does nothing, because Git treats its commits as already merged.
  When rerun, the `migrate` job skips the copy because RDS already has data, so anything uploaded
  to the old database after the first copy stays there.

### Clean up once you're sure
After a week or two on RDS, on the instance:

```bash
docker volume rm risk-runner_pgdata && rm -f ~/risk_runner-*.dump
```

```bash
aws ssm delete-parameter --region REGION --name /risk-runner/POSTGRES_PASSWORD
```

Optionally move the instance to a smaller type (part G).

## J. Security update for existing deployments

Do these steps in order. Scans keep working throughout, because the old shared token stays valid until step 5.

### 1. Update the permissions, before merging
In CloudShell, using the security update's branch. Don't add `BRANCH=` to the second command: leaving
it out also removes deploy access from any branch you allowed earlier.

```bash
cd ~/Risk-Runner && git fetch origin && git checkout fix/security-hardening && git pull
```

```bash
AWS_REGION=REGION INSTANCE_ID=INSTANCE_ID GITHUB_OWNER=GITHUB_OWNER ./deploy/aws/bootstrap-permissions.sh
```

**If you skip this**, the `deploy-ingest` job fails with *"not authorized"*.

### 2. Say who may upload, and protect the instance's role

```bash
aws ssm put-parameter --region REGION --type SecureString --overwrite --name /risk-runner/RISK_RUNNER_GITHUB_REPOSITORIES --value GITHUB_OWNER
```

```bash
aws ec2 modify-instance-metadata-options --region REGION --instance-id INSTANCE_ID --http-tokens required --http-put-response-hop-limit 1
```

### 3. Merge to `main`
The workflow deploys by itself. The `migrate` job creates the `risk_app` database user and the app
switches to it. Check that all jobs are green and that the dashboard still shows your data. You need
to paste the dashboard token again.

### 4. Move each scanned repository to OIDC
1. Add `id-token: write` next to `contents: read` under `permissions`.
2. Change the upload step to `GITHUB_OWNER/Risk-Runner/action@RISK_RUNNER_COMMIT_SHA` (use the merge
   commit's hash) and remove its `token:` line. For a copied action (Juice Shop), copy `action.yml` again.
3. Push, and check that the upload step works.
4. Delete the repository's `RISK_RUNNER_TOKEN` secret.

Check each repository's default branch on its dashboard page. Uploads can't change it any more.

### 5. Replace the old shared token
**Until you do this, anyone with the old token can still change any repository's findings.**

```bash
aws ssm put-parameter --region REGION --type SecureString --overwrite --name /risk-runner/RISK_RUNNER_INGEST_TOKEN --value "$(openssl rand -hex 32)"
```

Then run **Deploy to AWS** on `main`.

### 6. Delete old database copies
On the instance, as `ubuntu`, once you're sure you don't need them:

```bash
rm -f ~/risk_runner-*.dump
```

### Undoing it
Revert the merge on `main`. The old server works with the new database user's tables. The
`deploy-ingest` job will fail, because the workflow isn't allowed to remove a permissions boundary:
set `SERVERLESS_INGEST` to `false`, or delete the `risk-runner-ingest` stack and then rerun the
*old* version of the permissions script before deploying again. If you rotated the token in step 5,
put the new one in the scanned repositories, and use the old version of the action there.
