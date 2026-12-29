# oidc-trust-check

[![CI](https://github.com/Harjeet2411/oidc-trust-check/actions/workflows/ci.yml/badge.svg)](https://github.com/Harjeet2411/oidc-trust-check/actions/workflows/ci.yml)

Audit AWS IAM role **trust policies** for GitHub Actions OIDC mistakes, and fail CI before a role that any repository can assume gets deployed.
Standard library only, no AWS credentials: it reads JSON you already have.

## Why

A role that trusts `token.actions.githubusercontent.com` without a tight `sub` condition can be assumed by a workflow in *any* GitHub repository, including one an attacker owns. These are the checks:

| Rule | Severity | Meaning |
|---|---|---|
| `no-sub-condition` | high | no `:sub` condition: any repo on GitHub can assume the role |
| `sub-wildcard` | high | `:sub` is `*` |
| `owner-wildcard` | high | pattern like `repo:*/app:*` matches other owners |
| `repo-wildcard` | medium | `repo:org/*` matches every repo of the org |
| `ref-wildcard` | medium | `repo:org/app:*` allows any branch, tag, PR or environment |
| `pull-request-sub` | medium | pull-request workflows can assume the role |
| `no-aud-condition` | medium | no `:aud` condition |

Only `Allow` statements for `sts:AssumeRoleWithWebIdentity` on the GitHub provider are checked. Roles for other principals are ignored.

## Install and use

```bash
pip install .
aws iam list-roles > roles.json
oidc-trust-check roles.json                 # or a directory of trust policies
oidc-trust-check roles.json --fail-on medium --format json
```

Input can be a single trust policy, `aws iam get-role` or `list-roles` output, or `{"RoleName": policy}`. Exit codes: `0` nothing at or above `--fail-on` (default `high`), `2` findings or unreadable input, `64` bad arguments.

## Demo

`examples/` holds synthetic trust policies (account `111122223333`, org `example-org`).

```
$ oidc-trust-check examples
examples/any_branch.json  [MEDIUM] ref-wildcard  role=(policy)
    statement 0: ':sub' pattern 'repo:example-org/deploy-app:*' allows any branch, tag, pull request or environment.
    fix: Restrict to ref:refs/heads/main or an environment: repo:ORG/REPO:environment:prod.
examples/any_branch.json  [MEDIUM] no-aud-condition  role=(policy)
    statement 0: no :aud condition.
    fix: Add StringEquals token.actions.githubusercontent.com:aud = sts.amazonaws.com.
examples/any_repo.json  [HIGH  ] no-sub-condition  role=(policy)
    statement 0: trusts the GitHub OIDC provider with no :sub condition, so a workflow in ANY GitHub repository can assume this role.
    fix: Add StringEquals/StringLike on token.actions.githubusercontent.com:sub, e.g. repo:ORG/REPO:ref:refs/heads/main.
examples/list_roles.json  [HIGH  ] sub-wildcard  role=gh-deploy-prod
    statement 0: :sub is '*', which matches every repository.
    fix: Pin the repo: repo:ORG/REPO:ref:refs/heads/main.
examples/list_roles.json  [MEDIUM] pull-request-sub  role=gh-pr-plan
    statement 0: ':sub' 'repo:example-org/infra:pull_request' lets pull-request workflows assume the role.
    fix: Use a read-only role for pull requests; keep write roles on protected refs or environments.
examples/org_wildcard.json  [MEDIUM] repo-wildcard  role=(policy)
    statement 0: ':sub' pattern 'repo:example-org/*' matches every repository of the owner, including future and forked-in ones.
    fix: List the specific repositories this role is for.

5 file(s), 6 finding(s), 0 error(s)
$ echo $?
2
```

## Tests

```bash
python -W error -m unittest discover -s tests
```

27 tests cover every rule and its non-trigger case, the three input shapes, case-insensitive condition keys and the CLI exit codes. CI runs them on Python 3.9, 3.11 and 3.13.

## Limits

It checks the trust policy only. It does not read the role's permissions, SCPs or the OIDC provider's own thumbprint settings, and it cannot know which repositories you consider trusted.

MIT licensed.
