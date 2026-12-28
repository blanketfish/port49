# L111 — Nautobot

- **Date measured:** 2026-12-28
- **Product and version:** Nautobot **2.4.43**
- **Image:** `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
- **Compose file:** `tests/lab/sot/compose/nautobot-2.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-2 source-token`
- **Capture pointer (the session as it printed, tool output, not edited):** `tests/lab/sot/source-token/nautobot-2/session.txt`
- **Status:** 16 of 16 checks passed on 2026-12-28. The register row's Status (spec §15, row L111) is edited when the row is closed.

## Claim

The steps of the page "Replace the token for NetBox or Nautobot" work against a real NetBox or Nautobot: a new token with the same rights, put in the file and read after a restart, read the devices in a dry run, and a sync after the old token is deleted ends well and publishes nothing new. Before the restart the service still uses the old token. A token deleted before a new one exists makes each sync fail while the service goes on serving its devices, holds and removes nothing, and a new token and a restart repair it. A token that is valid and sees fewer devices, or none, is judged by the removal limit like a source that lost devices.

## Observation

| check | what must be seen | what was seen | |
|---|---|---|---|
| the service starts on the first token | ready, and its first sync published the fleet | ready true | ok |
| the first sync reads the devices | exit 0, 100 devices or more | exit 0, outcome unchanged, served list "port49 inventory export: bundle 1, 120 device(s)" with 120 devices | ok |
| before the restart the service still works with the old token | a sync ends well with the new token in the file and no restart | exit 0, outcome unchanged | ok |
| before the restart a sync fails once the old token is gone | the sync fails (exit not 0), because the service reads the token only when it starts | exit 1, outcome failed: failed; still publishing bundle 1: source lab: GET /api/status/ answered HTTP 403: the token is wrong or has expired: check the one token_secret_ref names | ok |
| the service goes on serving its devices after that failure | the list in force is the same | served list "port49 inventory export: bundle 1, 120 device(s)" with 120 devices (before: 120) | ok |
| after the restart the new token works | ready, a sync exits 0 and publishes nothing new | ready true, exit 0, outcome unchanged, bundle 1 (before: 1) | ok |
| the dry run reads the devices | exit 0, the dry run says nothing would change and does not say it failed or was refused | ready true, exit 0, outcome unchanged | ok |
| a sync after the old token is deleted ends well and publishes nothing new | exit 0, the same bundle number | exit 0, outcome unchanged, bundle 1 (before: 1) | ok |
| a deleted token makes the sync fail | exit not 0, a reason that names the source | exit 1, outcome failed: failed; still publishing bundle 1: source lab: GET /api/status/ answered HTTP 403: the token is wrong or has expired: check the one token_secret_ref names | ok |
| nothing is held or removed because of it | no device waits, no approval is asked for | held removals 0, held changes 0 | ok |
| the service goes on serving its devices | the same list as before, all its devices | served list "port49 inventory export: bundle 1, 120 device(s)" with 120 devices (before: 120) | ok |
| the failure says the same again, and nothing more happens | exit not 0 again | exit 1: failed; still publishing bundle 1: source lab: GET /api/status/ answered HTTP 403: the token is wrong or has expired: check the one token_secret_ref names | ok |
| a new token and a restart repair it | ready, exit 0, nothing new published | ready true, exit 0, outcome unchanged, bundle 1 (before: 1) | ok |
| a valid token that sees nothing does not remove anything | the sync is not a success that removes devices: nothing is published without approval, the list in force keeps its devices | ready true, exit 1, outcome failed, held removals 0, bundle 1, served list "port49 inventory export: bundle 1, 120 device(s)" with 120 devices (before: 120). Words: failed; still publishing bundle 1: source lab: GET /api/dcim/devices/ answered HTTP 403: the token works, but its user lacks view permission on dcim.device | ok |
| a token that sees fewer devices waits for approval and removes nothing | the removals wait (Waiting for approval or a refusal), no device goes without approval | ready true, exit 0, outcome unchanged, waiting 112, served list "port49 inventory export: bundle 2, 120 device(s)" with 120 devices (before: 120). Words: unchanged: bundle 2 is current Waiting for approval: 112 devices remove leaf-01 arista_eos 10.0.1.5 no longer in lab; left of a longer list that waited remove leaf-010 arista_eos no longer in lab; left of a longer list that waited remove leaf-011 arista_eos no longer in lab; left of a longer list that waited remove leaf-012 arista_eos no longer in lab; left of a longer list that waited remove leaf-013 arista_eos no longer in lab; left of a longer list that waited remove leaf-014 arista_eos no longer in lab; left of a longer list that waited remove leaf-015 arista_eos no longer in lab; left of ... | ok |
| the full token puts it right | exit 0, nothing waits | ready true, exit 0, outcome unchanged, waiting 0 | ok |

### Not measured

- port49d and a device login: the service's signed list is read through the same reader endpoint port49d uses (`port49 inventory export`), and port49d is not run here.
- A token with one permission fewer than the connector needs (L99's limits session records what each permission hides).
