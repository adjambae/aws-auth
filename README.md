# aws-auth

Refreshes temporary AWS credentials with MFA and assumes a role on every configured account.

1. Opens an MFA session (`sts:GetSessionToken`) with the permanent keys of `base_profile`, or reuses the one
   stored in `mfa_profile` while it has more than 5 minutes left.
2. Assumes each account role (`sts:AssumeRole`) in parallel with that session.
3. Writes every profile to `~/.aws/credentials` in one atomic write (mode `0600`), under a `credentials.lock`
   file lock. Comments, other profiles and a symlinked credentials file are preserved. The file as it was before the
   first run is kept once as `credentials.bak`.

The stored MFA session records the `mfa_serial` that opened it and is only reused with the same device.

The role session name is `aws-auth-<IAM user name>` unless `session_name` is set, so each user is visible in CloudTrail.

## Install

```sh
go install github.com/adjambae/aws-auth/cmd/aws-auth@latest
```

Or from a clone: `make install` (copies to `/usr/local/bin`, `PREFIX=$HOME` for `~/bin`).

## Setup

```sh
aws-auth setup
```

`setup` checks that `base_profile` works (`sts:GetCallerIdentity`), detects your MFA device (`iam:ListMFADevices`,
with a choice when you have several and a manual prompt when the call is denied), asks for the accounts to assume
and offers a first login. Run it again at any time: the current config is the starting point and the changes are
shown before it is replaced.

A team can share its accounts in a config file kept outside this repository; each member only adds their MFA device:

```sh
aws-auth setup --from team-accounts.yaml          # interactive
aws-auth setup --from team-accounts.yaml --yes    # accept every default, no prompt
```

The config lives in `~/.config/aws-auth/config.yaml` (or `$XDG_CONFIG_HOME/aws-auth/config.yaml`, `$AWS_AUTH_CONFIG`, `--config`):

```yaml
base_profile: default          # profile holding your permanent IAM keys
mfa_profile: mfa               # profile receiving the MFA session
mfa_serial: arn:aws:iam::123456789012:mfa/jane
region: us-east-1
session_duration: 12h          # 15m to 36h
role_duration: 1h              # 15m to 12h, capped by the role's max session duration
# session_name: aws-auth-jane  # optional, derived from your IAM user otherwise
# credentials_file: ~/.aws/credentials
accounts:
  - profile: production
    role_arn: arn:aws:iam::111111111111:role/OrganizationAccountAccessRole
```

## Usage

```sh
aws-auth                       # prompts for the MFA code only when the stored session is expired
aws-auth -m 123456             # code on the command line, always opens a new MFA session
aws-auth -f                    # force a new MFA session
aws-auth -p production         # refresh some accounts only
aws-auth status                # expiry of every managed profile
aws-auth version
```

The exit code is `1` when any account fails; the other accounts are still written.

## Development

```sh
make verify    # gofmt, go vet, golangci-lint, tests with -race and coverage, build
```

STS is behind the `stsclient.Client` interface; tests use fakes and never call AWS.
