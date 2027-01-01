# Terraform State Bootstrap

This Terraform configuration creates the central S3 bucket used as the remote
state backend by the infrastructure repositories. State locking uses S3 lock
files, so no DynamoDB table is required.

It also manages the `julian` operator IAM identity (`operator.tf`) — see the
"Operator Identity" section below. The two live in the same root
deliberately: both this bucket and that identity are foundational,
essentially-bootstrap-once resources applied only by root, unlike
`repo-infra`, which is applied routinely (by `julian`, once its policy here
is live).

## Prerequisites

- Terraform 1.10 or newer
- AWS credentials with permission to create and configure the S3 bucket
- An AWS account in which the bucket name is globally unique

Use short-lived credentials where possible, such as an AWS IAM Identity Center
profile or an assumed role. Do not put credentials in Terraform files.

To use an existing AWS CLI profile:

```bash
export AWS_PROFILE=terraform
aws sts get-caller-identity
```

The AWS CLI is useful for verifying credentials but is not required by
Terraform itself.

## Current Backend

This project originally used local state to create the bucket. It now uses the
existing bucket as its own remote backend:

```text
bucket: jkandler-terraform-state
key: terraform-state/terraform.tfstate
region: eu-central-1
locking: native S3 lock file
```

For normal work with the existing backend:

```bash
terraform init
terraform plan
terraform apply
terraform output
```

Or `scripts/roll-out.sh plan`/`apply` (extra arguments go to `terraform`,
e.g. `-replace=...`), which re-exports
`TF_VAR_repo_infra_local_pgp_key`/`TF_VAR_k3s_bootstrap_local_pgp_key`
automatically (both required variables with no default, so Terraform
otherwise prompts for them on every apply in this root, even ones that
don't touch either access key) and runs `fmt`/`validate`/`plan`/`apply`
-- deliberately does **not** set up AWS credentials, unlike
[`repo-infra`](https://github.com/KandlerLi/repo-infra)'s and [`k3s-bootstrap`](https://github.com/KandlerLi/k3s-bootstrap)'s own
`scripts/roll-out.sh`. This root manages the identities those two use,
so it stays applied only via an interactive `aws login` as root/an
admin-equivalent identity, run yourself first (ADR 0018).

After merging a PR, `scripts/update.sh plan`/`apply` switches to a fresh
`main`, refusing a dirty tree, and runs `roll-out.sh` with the same arguments.
`terraform init` there picks up changed provider and module versions.

Do not remove or change the backend block, reinitialize with `-reconfigure`, or
migrate state unless the existing remote state and recovery path have first
been verified. Terraform state and plan files must not be committed.

## Bootstrap a New Backend

A new account or replacement bucket has a dependency cycle: the S3 backend
cannot be initialized until the bucket exists. Resolve that with a deliberate,
temporary local-backend bootstrap and then run `terraform init -migrate-state`
after configuring the new backend. Preserve and protect the migration copy
until remote-state recovery has been verified.

The defaults create `jkandler-terraform-state` in `eu-central-1`. Override them
when necessary:

```bash
terraform apply \
  -var="aws_region=eu-central-1" \
  -var="state_bucket_name=my-unique-terraform-state-bucket"
```

## Configure a Repository Backend

Each consuming repository should use a unique state key and enable native S3
locking:

```hcl
terraform {
  required_version = ">= 1.10.0"

  backend "s3" {
    bucket       = "jkandler-terraform-state"
    key          = "dyndns/terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}
```

After adding or changing a backend, initialize it explicitly:

```bash
terraform init -migrate-state
```

Change `key` for every independent Terraform root module so their state files
do not overlap.

## Backend IAM Permissions

A role that only accesses state under this bucket needs the following S3
permissions. Its deployment permissions for the infrastructure it manages are
separate.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListStateBucket",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::jkandler-terraform-state"
    },
    {
      "Sid": "ReadWriteStateAndLocks",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Resource": "arn:aws:s3:::jkandler-terraform-state/*"
    },
    {
      "Sid": "DeleteLockFiles",
      "Effect": "Allow",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::jkandler-terraform-state/*.tflock"
    }
  ]
}
```

For CI, prefer workload identity federation, such as GitHub Actions OIDC, over
long-lived access keys stored as repository secrets.

## Security and Recovery

- S3 versioning retains previous state object versions for recovery.
- Server-side encryption with Amazon S3 managed keys is enforced at the bucket.
- All forms of public access are blocked.
- S3 lock files prevent concurrent Terraform runs from writing the same state.

Terraform state can contain secrets. Restrict both read and write access to the
bucket and never publish state files or plan files.

The bucket deliberately stays on SSE-S3 (`AES256`), not the shared KMS key,
with trivy AWS-0132 suppressed (decided 2026-10-26, see
[`home-infra-docs`](https://github.com/KandlerLi/home-infra-docs)' `decisions.md`). Two reasons:

- **Access logging.** The bucket logs to itself under `access-logs/`
  (trivy AWS-0089), and an S3 server access log target must use SSE-S3;
  with SSE-KMS default encryption, delivered log objects end up encrypted
  with a key the log delivery can't use. Switching would first need a
  separate log bucket.
- **Little to gain.** Every identity that reads or writes state here (each
  repo's CI plan/apply role from `repo-infra`, plus `julian`,
  `repo-infra-local` and `k3s-bootstrap-local`) would need
  `kms:GenerateDataKey`/`kms:Decrypt` on the shared key, or plan and apply
  fail account-wide the moment it applies. Those are exactly the identities
  the KMS layer would have to admit, so it would lock out almost no one
  while widening who can use the shared key. State is already encrypted at
  rest with SSE-S3.

## Operator Identity (`julian`)

`operator.tf` brings the pre-existing IAM user `julian` (created 2021,
previously managed only by hand, carrying `AdministratorAccess`) under
Terraform, and attaches a policy scoped to exactly what running
`repo-infra` locally needs — the shared state bucket's `repo-infra/*`
prefix (plus `fritzbox/*` and `stalwart-config/*`: `KandlerLi/fritzbox` and
`KandlerLi/stalwart-config` are applied only interactively as `julian` from
the LAN, so they get no identity of their own, unlike the scripted `repo-infra-local`/`k3s-bootstrap-local`), the GitHub
Actions OIDC provider, and IAM role/policy management
restricted to the `*-github-actions`/`*-github-plan` naming convention
`repo-infra`'s `modules/repo` uses. See
`home-infra-docs/docs/adr/0018-scoped-operator-identity.md` for the full
reasoning, including why this identity is deliberately given no access to
*this* root's own state (`terraform-state/*`) or to itself.

Applying this root always needs the AWS root identity (or another already
admin-equivalent identity) — never `julian`. That's what makes the
guarantee hold: the resources managing `julian`'s own identity live
somewhere `julian` has no access to. It also keeps these identity
resources out of `repo-infra`'s routine plans, which run under `julian`'s
restricted credentials.

The scoped policy is a customer-managed policy, not an inline one: adding
the Secrets Manager statement pushed it past AWS's fixed 2048-byte cap for
inline user policies (managed policies allow 6144). Its
`AllowLocalDevelopmentSignIn` statement grants the two `signin:` actions
`aws login`'s browser OAuth flow needs for an IAM user; without them,
`aws login` as `julian` failed at token exchange once `AdministratorAccess`
was detached. The Secrets Manager statement includes `PutSecretValue`,
since `julian` rotates the values, and uses wildcard ARNs because the
containers live in `secrets-manager`. `julian` also applies `secrets-manager`
locally (ADR 0044), so the policy covers that root's state, which holds no
values, and creating and writing parameters, but not deleting them.

### First apply: importing `julian`

```bash
cd terraform-state
terraform init
terraform plan
terraform apply
```

The `import` blocks bring the existing `julian` user and its
`AdministratorAccess` attachment under management with no live change; the
same apply attaches the new `terraform-operator` scoped inline policy.
After this, `julian` has **both** `AdministratorAccess` and the scoped
policy — deliberately, so nothing breaks mid-migration.

### Removing `AdministratorAccess`: a second, deliberate apply

Terraform can only stop managing a resource already in its state, so
detaching `AdministratorAccess` needs a second pass: once the apply above
has run cleanly and `julian`'s scoped policy is confirmed to work, delete
the `import` block and the `aws_iam_user_policy_attachment.julian_admin`
resource block from `operator.tf`, then run `terraform plan && terraform
apply` again. Terraform will show exactly one planned change — detaching
the policy — and nothing else.

### Enabling console sign-in and MFA for `julian`

Neither can be done via Terraform (a login profile password and an MFA
device both need direct human interaction) — do this once via the AWS
Console:

1. IAM → Users → `julian` → Security credentials tab → "Console access" →
   enable it and set a password.
2. Same tab → "Assign MFA device" → scan the QR code with an authenticator
   app and enter two consecutive codes to confirm.
3. Next time you run `aws login`, choose "IAM user" sign-in (not "Root
   user"), enter this account's ID, `julian`, and the password, then the
   MFA code.

Confirmed set up and working 2026-09-14, at which point
`aws_iam_group_policy.julian_require_mfa` (operator.tf) started actually
*requiring* it, not just supporting it: every action except
`sts:GetCallerIdentity`, the standard MFA self-management actions, and
the two `signin:` actions julian's own `aws login` sign-in itself needs
is denied without an MFA-authenticated session
(`aws:MultiFactorAuthPresent`, checked with `BoolIfExists` as AWS's own
example does, since the key is absent rather than false on a request that
never used MFA). Exempting the two `signin:` actions matters: they are the
exchange that creates the MFA-backed session, so denying them would lock
`julian` out with only root as a way back in. Deliberately its own separate group
policy, not folded into `julian_terraform_operator` — a Deny of this
shape can be detached in one step if it ever needs rolling back
(`terraform state rm` won't do it since it'd still exist in config; the
real rollback is deleting the resource block and re-applying as root),
without touching julian's actual permission grants at all. The AWS
resource that would represent the virtual MFA device object itself
(`aws_iam_virtual_mfa_device`) still isn't managed here, deliberately --
its Terraform schema has no way to represent the actual user
association at all (that's inherently the `EnableMFADevice` API call
above, not any Terraform resource), so importing it would only add the
bare device metadata while risking Terraform "correcting" a name
mismatch by deleting and recreating the live device -- breaking the
authenticator app pairing for zero real benefit.

### Read access vs. write access

`julian`'s *write* permissions (the `terraform-operator` managed policy)
are scoped to exactly what `repo-infra` touches today — nothing broader.
`julian` cannot manage this bucket or apply `terraform-state` itself; only
root can. `julian` also has AWS's managed `ViewOnlyAccess` policy attached
(added 2026-08-24), which covers the kind of ad-hoc, cross-service
read-only verification (Route 53 health checks, CloudWatch alarms, IAM
role/policy configs, most `List`/`Describe`/`Get` calls) that root had
been used for throughout this workspace's history — deliberately not the
broader `ReadOnlyAccess`, since `ViewOnlyAccess` excludes any action that
returns actual data (`s3:GetObject`, `secretsmanager:GetSecretValue`,
`dynamodb:GetItem`, `kms:Decrypt`, etc.), so it can't be used to read this
root's own Terraform state or any secrets. Being read-only, it doesn't
weaken the self-escalation guarantee above — it can reveal permissions,
never grant them.

A few things `ViewOnlyAccess` still doesn't cover, since AWS's own policy
excludes them: AWS Budgets (no `budgets:*` actions at all) and a handful
of per-resource `Get*` calls that aren't paired with a `List*` action
(for example `sns:GetSubscriptionAttributes` — only `sns:List*` is
included). Those specific gaps still need root, or a small additional
grant here if they come up often enough to be worth adding.

## Secrets Manager

`secrets_manager.tf` used to create 10 secret *containers* (the
SOPS-to-Secrets-Manager cutover, `decisions.md`) — name
and `lifecycle { prevent_destroy = true }` only, never a value; real
secret material was (and still is, wherever it lives now) set
out-of-band via `aws secretsmanager put-secret-value`, the same way
SOPS kept it out of plaintext git.

**All 10 have since migrated** to [`secrets-manager`](https://github.com/KandlerLi/secrets-manager), one
group at a time, via the ADR 0006 / ADR 0010 no-destroy handoff
(`home-infra/authelia`, the last, on 2026-09-12); `secrets_manager.tf`
itself — by then nothing but `removed { ... destroy = false }` blocks
and a `locals` entry only those referenced — was deleted outright in
the campaign's final sweep, confirmed with a clean plan. `julian`'s
grant on every one of these secrets stays here permanently in
`operator.tf`'s `ManageSecretsManagerSecrets` statement regardless —
that grant was never really about which repo owns the container, only
about `julian` needing read/write on the values themselves (and
`k3s_bootstrap_local.tf`'s own `ReadK3sBootstrapSecrets` statement for
`home-infra/argocd` and `home-infra/monitoring`, same reasoning). See
[`secrets-manager/README.md`](https://github.com/KandlerLi/secrets-manager/blob/main/README.md) for the migration-status table,
the per-group docs (moved there too), and
[`home-infra-docs/docs/runbooks/rotate-secrets.md`](https://github.com/KandlerLi/home-infra-docs/blob/main/docs/runbooks/rotate-secrets.md) for rotation.

## Scripted identities

`repo-infra-local`, `k3s-bootstrap-local` and `home-infra-local` follow one
design. Each serves one repo's scripted, non-interactive local runs with a
static access key stored in `pass`, instead of `julian`'s MFA-backed
`aws login`. That is a deliberate, narrow exception to ADR 0018's rule
against static operator credentials, not a weakening of `julian`'s own
guarantee:

- Same self-escalation guarantee as `julian`: no IAM action over users,
  groups or themselves, and defined in this root, which none of them can
  touch.
- Each user sits in a single-member group (trivy AWS-0143). AWS-0123 (MFA
  not enforced) is suppressed on the group: a static-key identity never
  signs in, so there is no session an MFA condition could attach to.
- Secret access is read-only; only `julian` edits or rotates values.
- The access key has no `prevent_destroy`, unlike the user: rotation is
  `terraform apply -replace=...`, which `prevent_destroy` blocks (it also
  blocked recovering a first apply's tainted state). Only the identity
  needs protecting, not the key.

`repo-infra-local`'s policy is `julian`'s minus `AllowLocalDevelopmentSignIn`
and `ViewOnlyAccess`, plus `kms:ListAliases` and `kms:DescribeKey` for
`repo-infra`'s `alias/shared` lookup.

## repo-infra-local Identity

`repo_infra_local.tf` brings a second, narrower identity for the same
`repo-infra` local-apply use case `julian` already covers, but for
`repo-infra`'s own `scripts/roll-out.sh` (scripted, non-interactive)
instead of `julian`'s MFA-backed browser `aws login` flow. Its policy is
`julian`'s own `terraform-operator` policy, minus the two things a
scripted identity doesn't need: the `AllowLocalDevelopmentSignIn`
statement (browser OAuth only) and `ViewOnlyAccess` (ad-hoc human
investigation only). Same self-escalation guarantee as `julian`: no IAM
action over IAM users/groups/itself, and this root's own state stays
out of reach either way.

### First apply: creating `repo-infra-local` and its access key

Needs `repo_infra_local_pgp_key` — a base64-encoded **raw binary** PGP
public key (not `--armor`'d — confirmed live: `aws_iam_access_key`'s
`pgp_key` wants `base64(binary key packet)`, and base64'ing the
ASCII-armored text instead double-encodes it, failing with `openpgp:
invalid data: tag byte does not have MSB set`), reusing this
workspace's existing `pass`/`sops` GPG key
(`6D8B16CB662983A54B4AF1466F0B5C2AB1509600`):

```bash
export TF_VAR_repo_infra_local_pgp_key="$(gpg --export 6D8B16CB662983A54B4AF1466F0B5C2AB1509600 | base64)"
terraform plan
terraform apply
```

Then, once, decrypt the new access key's secret and store both halves in
`pass` (`repo-infra/scripts/roll-out.sh` reads from these two entries):

```bash
pass insert --force --multiline aws/repo-infra-local/access-key-id <<< "$(terraform output -raw repo_infra_local_access_key_id)"
terraform output -raw repo_infra_local_encrypted_secret_access_key \
  | base64 -d | gpg -d \
  | pass insert --force --multiline aws/repo-infra-local/secret-access-key
```

Nothing above writes the decrypted secret to a file or this repo — it
only ever passes through this one pipeline into `pass`.

### Rotating `repo-infra-local`

Every 90 days; the reminder is `pass:aws/repo-infra-local` in
[`secrets-manager`](https://github.com/KandlerLi/secrets-manager)'s `rotation-schedule.json`. After `aws login` as root:

```bash
scripts/roll-out.sh apply -replace=aws_iam_access_key.repo_infra_local
```

then repeat the `pass insert` pair above — the old key stops working
the moment the new one is created (AWS allows at most two access keys
per user, and this identity only ever has one managed here), so there's
no separate deactivation step.

## k3s-bootstrap-local Identity

`k3s_bootstrap_local.tf` is the same shape as `repo-infra-local` above,
for [`k3s-bootstrap`](https://github.com/KandlerLi/k3s-bootstrap)'s own `scripts/roll-out.sh` instead.
Simpler policy — that repo's Terraform only ever needs S3 read/write on
its own `k3s-bootstrap/*` state prefix, never IAM/OIDC management (it
manages Kubernetes RBAC and PersistentVolumes via the `kubernetes`
provider, not AWS resources). Only removes the `aws login` step from
that repo's own `roll-out.sh` — applying it still needs the k3s node's
own cluster-admin kubeconfig regardless, since it manages
privilege-defining Kubernetes RBAC (see that repo's own README).

### First apply: creating `k3s-bootstrap-local` and its access key

```bash
export TF_VAR_k3s_bootstrap_local_pgp_key="$(gpg --export 6D8B16CB662983A54B4AF1466F0B5C2AB1509600 | base64)"
terraform plan
terraform apply
```

```bash
pass insert --force --multiline aws/k3s-bootstrap-local/access-key-id <<< "$(terraform output -raw k3s_bootstrap_local_access_key_id)"
terraform output -raw k3s_bootstrap_local_encrypted_secret_access_key \
  | base64 -d | gpg -d \
  | pass insert --force --multiline aws/k3s-bootstrap-local/secret-access-key
```

### Rotating `k3s-bootstrap-local`

Same procedure and cadence as `repo-infra-local` above:

```bash
scripts/roll-out.sh apply -replace=aws_iam_access_key.k3s_bootstrap_local
```

then repeat the `pass insert` pair above.

## home-infra-local Identity

`home_infra_local.tf` is the same shape as the two identities above, for
[`home-infra`](https://github.com/KandlerLi/home-infra)'s own `ansible-playbook site.yml` runs instead. The
simplest of the three: [`home-infra`](https://github.com/KandlerLi/home-infra) has no Terraform state of its
own at all (pure Ansible) — no S3 statements needed. Its only AWS
touchpoint is the `lookup('amazon.aws.secretsmanager_secret', ...)`
call in `site.yml` (`home-infra/nextcloud-backup`),
previously read under whatever ambient AWS session happened to be
active locally — in practice, `julian`'s own `aws login`. This identity
removes that dependency the same way `repo-infra-local`/
`k3s-bootstrap-local` already removed it for their own repos.

### First apply: creating `home-infra-local` and its access key

```bash
export TF_VAR_home_infra_local_pgp_key="$(gpg --export 6D8B16CB662983A54B4AF1466F0B5C2AB1509600 | base64)"
terraform plan
terraform apply
```

```bash
pass insert --force --multiline aws/home-infra-local/access-key-id <<< "$(terraform output -raw home_infra_local_access_key_id)"
terraform output -raw home_infra_local_encrypted_secret_access_key \
  | base64 -d | gpg -d \
  | pass insert --force --multiline aws/home-infra-local/secret-access-key
```

Then, before running `site.yml`, export the two standard AWS SDK
environment variables from `pass` (matching how `repo-infra`'s/
`k3s-bootstrap`'s own `scripts/roll-out.sh` source their identities —
[`home-infra`](https://github.com/KandlerLi/home-infra) has no equivalent wrapper script yet; export these
by hand, or add one):

```bash
export AWS_ACCESS_KEY_ID="$(pass show aws/home-infra-local/access-key-id)"
export AWS_SECRET_ACCESS_KEY="$(pass show aws/home-infra-local/secret-access-key)"
```

### Rotating `home-infra-local`

Same procedure and cadence as `repo-infra-local` above:

```bash
scripts/roll-out.sh apply -replace=aws_iam_access_key.home_infra_local
```

then repeat the `pass insert` pair above.

## Shared KMS key

`shared_kms_key.tf` holds one customer managed key for every AWS resource
in the account that wants KMS encryption, a deliberate choice (2026-09-14)
for one ~$1/month base charge instead of one per repo or bucket. Other
repos look it up by `alias/shared`.

The key policy's root statement lets IAM principals use the key through
their own IAM policies, which covers S3 bucket encryption. Services that
authenticate as their own service principal get explicit statements, each
in the shape AWS documents for that case and scoped to this account:

- **CloudWatch Logs**, for every encrypted log group in this region.
- **CloudTrail**, to encrypt log files, plus decrypting them back for
  principals in this account, both scoped to this trail's encryption
  context.
- **CloudFront**, for OAC-protected S3 origins with SSE-KMS (`website`),
  any distribution in the account.
- **CloudWatch Alarms** publishing to SSE-KMS SNS topics, guarded by
  `aws:SourceAccount` against the confused-deputy problem.

## Account Baseline Security Hardening

`account_baseline.tf` manages a handful of account-wide, essentially
set-once security settings with no natural per-repository owner:

- **CloudTrail** — one trail (`account-baseline`) covering management
  events across all regions, logging to its own dedicated
  `jkandler-cloudtrail-logs` bucket (public access blocked, versioned,
  encrypted with the shared KMS key, logging its own access under a
  separate prefix, current and noncurrent versions expiring after 365
  days, since these logs are for investigation, not audit retention). The
  trail also delivers to CloudWatch Logs and encrypts its log files with
  the shared key itself. The bucket policy is AWS's documented shape,
  scoped to this trail by `SourceArn`; the trail `depends_on` it because
  CloudTrail checks write access at creation. Free from CloudTrail itself; the only
  cost is that bucket's S3 storage, fractions of a cent/month at this
  account's event volume.
- **IAM Access Analyzer** (`account-baseline`, account-scoped) — flags
  any IAM user, role, or S3 bucket reachable from outside the account.
  Zero cost.
- **S3 Block Public Access at the account level**
  (`aws_s3_account_public_access_block`) — a blanket safety net on top
  of whatever each individual bucket's own public-access block already
  does, so a future bucket created without one still can't be made
  public by accident.

Deliberately excludes GuardDuty, AWS Config, and Security Hub: real
ongoing cost, disproportionate to this account's own $10/month budget,
and largely redundant with everything already going through Terraform.

Root account MFA has no Terraform resource and isn't managed here —
check it by hand via IAM → Users (or the account root user's own
security credentials page) in the console.

Applies at the same cadence and trust level as everything else in this
root — root identity only, run alongside a normal `terraform plan`/
`terraform apply` here.

## k3s OIDC federation

`k3s_oidc_federation.tf` makes the k3s cluster an OIDC identity provider for
AWS, so the External Secrets Operator reads Secrets Manager with short-lived
ServiceAccount tokens instead of static keys
([ADR 0032](https://github.com/KandlerLi/home-infra-docs/blob/main/docs/adr/0032-cluster-secrets-through-external-secrets.md)).
It lives here because it defines who may assume AWS identities.

- **Issuer.** A private S3 bucket (`jkandler-k3s-oidc`, shared CMK) behind
  CloudFront with Origin Access Control serves the discovery document and the
  JWKS. The issuer is the distribution's own `*.cloudfront.net` name (output
  `k3s_oidc_issuer`); the distribution has `prevent_destroy`, since a new one
  would change the issuer in every token and in the IAM provider.
- **Roles.** `k3s-eso-apps`, `k3s-eso-auth` and `k3s-eso-monitoring` (output
  `k3s_eso_role_arns`). Each trusts only
  `system:serviceaccount:<namespace>:external-secrets` with audience
  `sts.amazonaws.com` and may only `GetSecretValue` the groups listed in
  `local.k3s_eso_secret_groups`, the ones that namespace's Pods consume.
  Groups that moved to Parameter Store
  ([ADR 0044](https://github.com/KandlerLi/home-infra-docs/blob/main/docs/adr/0044-secrets-in-ssm-parameter-store.md))
  are in `local.k3s_eso_parameter_groups` instead; a group is in both while it moves.
  Adding a group to a namespace is a change here, applied by root.
- **JWKS.** `k3s-oidc/jwks.json` is the cluster's public service-account key,
  from `kubectl get --raw /openid/v1/jwks`. It only changes if k3s'
  service-account signing key changes; then refresh the file and apply, or
  ESO's logins fail.
- **Consumers.** `home-infra`'s `k3s_node` role sets the issuer as k3s' first
  `--service-account-issuer`; `k3s-bootstrap` creates the ServiceAccounts and
  SecretStores with the role ARNs.
- **Outage.** If CloudFront is unreachable and AWS has no cached keys, ESO
  can't refresh; existing Kubernetes Secrets stay and Pods keep running.

## Decommissioning

The bucket is not configured with `force_destroy`, so Terraform will refuse to
delete it while it contains state or retained object versions. Before any
decommissioning, back up the state and confirm that every dependent Terraform
configuration has been migrated elsewhere. Emptying a versioned bucket requires
deleting all object versions and delete markers, not only the current objects.
