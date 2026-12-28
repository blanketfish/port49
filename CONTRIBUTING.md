# Contributing to port49

port49 is a TACACS+ server in Go (Apache-2.0). Before a first change, a contributor needs to build and test it,
set up the hooks once, and know the rule that decides what the docs may say about a device.

## Build and test

You need Go 1.26 or later. The module is `github.com/blanketfish/port49`, and the build is static, with no cgo.

```sh
make build
make test && make vet
```

- `make test` runs the lab harness's unit tests (no device), the Python client and Ansible collection tests
  (Python 3.10 or later), and the whole Go suite, with the slowest tests in parts side by side. A full run takes about 8 minutes.
- `make vet` fails on any file `gofmt` would change, then runs `go vet`. A change is not ready until both
  commands pass, and you should report their real output in the pull request.
- Anything that needs a device image, a container runtime or the lab is a separate `make lab-*` target and
  is never part of `make test`. A pull request does not need the lab. Leave those targets to a maintainer
  with the lab; see [Qualification](docs/qualification.md).

## Once per clone: the hooks

```sh
make hooks
```

`make hooks` points this clone's `core.hooksPath` at `.githooks`. That enables two checks on every commit:
a secret scan of the staged changes (`gitleaks`), and a check that the commit message carries no session
link or trailer. The setting lives in the clone's git configuration, which its worktrees share, so run it
once per clone. Never bypass a finding with `--no-verify`; fix it.

## Conventions

- **Branches and commits.** Branch from `main` as `feature/<slug>` or `fix/<slug>` and open a pull request.
  Commit with [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`,
  `chore:`, `refactor:`, `test:`). Keep commits small and atomic.
- **snake_case wherever it is data.** YAML keys, JSON log keys, configuration keys and metric names.
- **Reason codes are a closed list.** A decision's `reason` comes from the table in
  [spec §5.7](https://github.com/blanketfish/port49/blob/main/docs/design/2026-08-23-policy-engine-spec.md)
  and `internal/decision/reasons.go`. To add one, add it to the spec table first.
- **Keep secrets out of the log.** Never log a token, a challenge, a response or what a person typed at a
  password prompt. A port49 token appears only as `credential_sha256`. Never log a hash of anything else a
  person typed: a password can be guessed from it. A body that has not been validated is never logged.
  People also type passwords where a username or a command belongs. The log leaves out a username port49d
  doesn't know, but it [can't recognize every password](https://blanketfish.github.io/port49/latest/reference/decision-log/#where-a-password-can-still-end-up).
- **No device identity in a metric label.**

## The lab register

Every claim about how a device behaves has an entry, `L<N>`, in the lab register: the table in
[spec §15](https://github.com/blanketfish/port49/blob/main/docs/design/2026-08-23-policy-engine-spec.md).
The register, not memory or a vendor manual, is the source of truth for device behavior. Four rules:

1. **A claim cited to an open entry is unmeasured.** Do not "fix" a doc to assert it.
2. **A decision marked provisional on `L<N>` stays provisional** until that row closes.
3. **Closing an entry** means all of these:
    - the lab test passed;
    - `tests/lab/results/L<N>-<platform>.md` exists, with the platform, the image version, the observation
      and a capture pointer;
    - the row's Status in spec §15 is edited to
      `closed — measured <date>; tests/lab/results/L<N>-<platform>.md`;
    - the change is committed as `docs: close lab register entries ...`.

    A row with one platform measured and others open stays open.
4. **If a lab result contradicts a doc, the doc is wrong.** Fix the doc, cite the results note, and say so
   in the commit message. A results note wins over a doc.

On the documentation site, a device claim links its results note, or it sits in an "Unmeasured" box worded as unknown.

## Where the design lives

- [The architecture](https://github.com/blanketfish/port49/blob/main/docs/design/2026-08-21-port49-design.md)
  and [the policy engine spec](https://github.com/blanketfish/port49/blob/main/docs/design/2026-08-23-policy-engine-spec.md)
  (§13 records decisions, §15 is the register).
- `docs/superpowers/plans/`: one implementation plan per build step, and its `README.md` is the roadmap.
- `tests/lab/`: the lab harness, and `tests/lab/results/` for the notes the register cites.

## More

- [Test a new platform](https://blanketfish.github.io/port49/latest/install/device/test-a-platform/): try port49 with your own device and report the result. No lab needed.
- [Qualification](docs/qualification.md): vetting a firmware, adding a platform, and the lab regression run.
- [Writing the docs](docs/docs-style.md): where a page goes, how it is written, and the words it avoids.
- [Deployment design](docs/deployment-design.md): the choices behind the systemd units, the Compose stack and the chart.
- [Releasing](RELEASING.md): how a release is cut and published.
