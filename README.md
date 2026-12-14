# aws-auth

[![Latest release](https://img.shields.io/github/v/release/adjambae/aws-auth)](https://github.com/adjambae/aws-auth/releases/latest)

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

### Homebrew (macOS and Linux)

```sh
brew install --cask adjambae/tap/aws-auth
brew upgrade --cask aws-auth      # later, to update
```

The cask installs the binary and the shell completion, and clears the macOS quarantine flag.

### Prebuilt binary

Download the archive for your platform from the **[latest release](https://github.com/adjambae/aws-auth/releases/latest)**:
`darwin_arm64` (Apple Silicon Mac), `darwin_amd64` (Intel Mac), `linux_amd64` or `linux_arm64`. It contains a single
binary with no other dependency. From a terminal:

```sh
FILE=aws-auth_darwin_arm64.tar.gz    # or aws-auth_darwin_amd64, aws-auth_linux_amd64, aws-auth_linux_arm64
curl -fsSLO https://github.com/adjambae/aws-auth/releases/latest/download/$FILE
curl -fsSL https://github.com/adjambae/aws-auth/releases/latest/download/checksums.txt | grep " $FILE$" | shasum -a 256 -c -
tar -xzf $FILE aws-auth && sudo install -m 0755 aws-auth /usr/local/bin/ && aws-auth version
```

The third line checks the download against the release checksums and prints `OK`.

Releases up to v1.0.1 name their archives `aws-auth_<version>_<os>_<arch>.tar.gz`.

The macOS binaries are not signed by Apple. Downloaded with `curl` they run as is; downloaded with a browser, macOS
blocks them until you remove the quarantine flag: `xattr -d com.apple.quarantine aws-auth`.

### With Go

```sh
go install github.com/adjambae/aws-auth/cmd/aws-auth@latest
```

Requires Go 1.26 or later. Or from a clone: `make install` (copies to `/usr/local/bin`, `PREFIX=$HOME` for `~/bin`).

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
aws-auth setup --from https://intranet.example.com/aws/team-accounts.yaml
```

`--from` also takes an `https://` URL (1 MiB at most, HTTPS only, redirects included). A downloaded config is always
shown in full and confirmed before it is written, so `--yes` is refused with a URL; it cannot set `credentials_file`.
Whatever the source, `aws-auth` never overwrites a profile that holds permanent keys (no `aws_session_token`).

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
aws-auth doctor                # check config, base profile, MFA device and clock
aws-auth credential-process production   # JSON credentials for credential_process (see below)
aws-auth version
```

The exit code is `1` when any account fails; the other accounts are still written. Common AWS errors (refused MFA
code, role trust policy, unknown access key, clock skew, role duration too long, network) are followed by a `hint:`
line saying what to check.

### Automatic refresh with `credential_process`

The AWS CLI and SDKs can ask `aws-auth` for credentials themselves, so an expired role is renewed on the fly while the
MFA session (12 h by default) is valid. Add a profile with **another name** than the one `aws-auth` writes, otherwise the
static keys of `~/.aws/credentials` take precedence:

```ini
# ~/.aws/config
[profile production-auto]
credential_process = /opt/homebrew/bin/aws-auth credential-process production
region = eu-west-1
```

Then `aws s3 ls --profile production-auto` works for the whole MFA session. `credential-process` returns the stored role
while it has more than 5 minutes left, otherwise assumes it again with the stored MFA session and stores the result. It
never asks for an MFA code (no terminal is attached): once the MFA session has expired, it fails with a message telling
you to run `aws-auth`. Use the absolute path of the binary (`command -v aws-auth`), since the AWS CLI does not always
inherit your shell `PATH`.

### Troubleshooting

`aws-auth doctor` runs every check at once and prints one line per check (`✓` fine, `!` worth a look, `✗` broken),
with a hint under each problem: config, credentials file and its permissions, base profile keys (with a live
`sts:GetCallerIdentity`), system clock compared with AWS, MFA device (`iam:ListMFADevices`) and MFA session. The exit
code is `1` when a check is broken.

### New version notice

After a successful login in a terminal, `aws-auth` checks at most once a day whether a newer release exists (one
request to the public GitHub API, 2 s timeout, cached in `~/.cache/aws-auth/latest-version.json` or
`$XDG_CACHE_HOME/aws-auth/`) and prints one line on stderr when there is one. Nothing is sent besides the request
itself, and nothing is installed. Set `AWS_AUTH_NO_UPDATE_CHECK=1` to turn it off; development builds never check.

### Shell completion

Commands and flags complete with Tab once the completion script is loaded. Homebrew sets it up for you; otherwise
add the line for your shell to its startup file, then open a new terminal:

```sh
source <(aws-auth completion zsh)          # ~/.zshrc (needs compinit, enabled by Oh My Zsh and most setups)
source <(aws-auth completion bash)         # ~/.bashrc (needs the bash-completion package)
aws-auth completion fish | source          # ~/.config/fish/config.fish
```

`aws-auth completion <shell> --help` shows how to install the script as a file instead.

## Development

```sh
make verify    # gofmt, go vet, golangci-lint, tests with -race and coverage, build
```

Releases are built by [GoReleaser](https://goreleaser.com) in GitHub Actions: pushing a `v*` tag runs the checks,
builds the archives and attaches them, with `checksums.txt`, to a draft release to review and publish.
The Homebrew cask is pushed to [adjambae/homebrew-tap](https://github.com/adjambae/homebrew-tap) when the
`HOMEBREW_TAP_TOKEN` secret (a fine-grained token with write access to that repository's contents) is set; without it
the step is skipped.
`make snapshot` builds the same archives locally in `dist/` without publishing anything.

STS is behind the `stsclient.Client` interface; tests use fakes and never call AWS.
