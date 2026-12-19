# L27, L30 and L99: NetBox and Nautobot fixtures

What NetBox's and Nautobot's APIs return for one device, recorded from real stacks (spec §15 L27,
plan 6a Task 2), and how their device lists page, with Nautobot 3.x's answers to every L27 question
(spec §15 L30, plan 6b Task 2). The connector tests replay `fixtures/` and `l30/`; the notes are
`tests/lab/results/L27-netbox.md`, `L27-nautobot.md`, `L30-netbox.md` and `L30-nautobot.md`.

| path | what |
|---|---|
| `compose/<stack>.yml` | one product at one version, its Postgres and Valkey, images pinned by digest, API on `127.0.0.1`; an nginx reverse proxy in the `l30` profile on `127.0.0.1:<port+1000>` |
| `compose/l30-proxy.conf` | the proxy's config: forwards the client's `Host` and sets `X-Forwarded-Proto: https` (`run.sh` points it at the stack's product) |
| `compose/l32-proxy-host.conf`, `l32-proxy-xfh.conf`, `l32-proxy-plain.conf` | the `l32` profile's three TLS proxies: `proxy_host` (`127.0.0.1:<port+2000>`) forwards the client's `Host`; `proxy_xfh` (`<port+3000>`) sends the upstream's name as `Host` and the client's as `X-Forwarded-Host`, both with `X-Forwarded-Proto: https`; `proxy_plain` (`<port+4000>`) is `proxy_pass` alone, so the upstream's name is `Host` and no `X-Forwarded-*` is sent |
| `../cmd/sot-pki/` | the run's throwaway PKI: a CA, the proxies' certificate, port49-inventory's webhook certificate (in the run's temporary directory, removed on exit) |
| `l32/<stack>/` | L32: `connector.json`, what `next` named through each of the three proxies and what the connector as built read through each |
| `run.sh` | records one stack end to end: credentials, up, wait, record, `down -v` |
| `../cmd/sot-record/` | the recorder: seeds leaf-01, reads it over REST and GraphQL, round-trips a webhook; with `-devices`, bulk-creates more, follows the REST list's `next` to its end, reads one page through the proxy, and lists over GraphQL |
| `fixtures/<stack>[-legacy]/` | L27: the recorded exchanges, one JSON file per read |
| `l30/<stack>/` | L30: every L27 file, plus `seed-bulk.json`, `rest-pages.json`, `rest-page-proxied.json`, `graphql-list.json` |

## Running

From the repository root, as a user in the docker group (or under `sg docker -c "…"`), one stack
at a time:

```bash
tests/lab/sot/run.sh netbox-3.7
tests/lab/sot/run.sh netbox-3.7 legacy    # fresh stack, -prefer-legacy, fixtures/netbox-3.7-legacy
tests/lab/sot/run.sh netbox-4
tests/lab/sot/run.sh nautobot-1.6
tests/lab/sot/run.sh nautobot-1.6 legacy
tests/lab/sot/run.sh nautobot-2
tests/lab/sot/run.sh netbox-3.7 l30       # L30: 120 devices, pages of 50, the proxy; l30/netbox-3.7
tests/lab/sot/run.sh netbox-4 l30
tests/lab/sot/run.sh nautobot-1.6 l30     # adds -prefer-legacy: 1.6 took only the legacy spelling (L27)
tests/lab/sot/run.sh nautobot-2 l30
tests/lab/sot/run.sh nautobot-3 l30       # also every L27 file for Nautobot 3.x
tests/lab/sot/run.sh netbox-4 l32         # L32: the connector as built through both TLS proxies; l32/netbox-4
tests/lab/sot/run.sh netbox-4 l33         # L33: webhook deliveries to port49-inventory; l33/netbox-4
tests/lab/sot/run.sh netbox-4 e2e         # a device admitted end to end from the stack (with the vEOS topology)
tests/lab/sot/run.sh netbox-3.7 fields    # L99: see "The fields session"; fields/netbox-3.7
tests/lab/sot/run.sh netbox-3.7 limits    # L99: see "The limits session"; limits/netbox-3.7
tests/lab/sot/run.sh netbox-3.7 places    # see "The places session"; places/netbox-3.7
make lab-unit                              # the notes still name every recorded version and directory
```

`l32`, `l33` and `e2e` (plan 6c) seed 120 devices into `tests/lab/logs/<mode>-<stack>-seed/`, which
is never committed, bring up the `l32` profile's three TLS proxies, and run one Go test against the
stack: `TestL32Connector` writes `tests/lab/sot/l32/<stack>/connector.json`, `TestL33Webhooks` writes
`tests/lab/sot/l33/<stack>/webhooks.json`, and `TestSoTDeviceEndToEnd` (with the vEOS topology)
writes its results note.

Each run takes 2–4 minutes once the images are pulled. The script gives `/api/status/` 10 minutes and
the recorder 10 minutes, and tears the stack down with `down -v` on every exit, failure included. The
log is `tests/lab/logs/l27-<stack>.log` (`l30-<stack>.log` for an `l30` run), with the compose log beside it and every generated credential
in it replaced by `<redacted>`.

## The fields session

L99 records what the connector needs before it can read tenants, the site above a room and virtual
machines, and which permissions its token needs. One command for each release. Each leaves a whole
recording and no container, so you can stop after any of them:

```bash
tests/lab/sot/run.sh netbox-3.7 fields
tests/lab/sot/run.sh netbox-4 fields
tests/lab/sot/run.sh nautobot-1.6 fields
tests/lab/sot/run.sh nautobot-2 fields
tests/lab/sot/run.sh nautobot-3 fields
```

The Nautobot 2 run took under 4 minutes on 2026-12-18. The recorder may take up to 30 minutes.

| file in `fields/<stack>/` | what |
|---|---|
| `seed.json`, `seed-bulk.json` | the objects: tenant `blue` on leaf-01, devices without a tenant, an address or a platform, two clusters, virtual machines `fw-01`, `fw-02`, `leaf-01` (a device's name too) and 120 more; on Nautobot 2.x and 3.x Region > Site > Building > Room, with a `Room 1` under each of two sites |
| `graphql.json`, `rest.json` | every answer as the superuser, in full. A query with a field or argument the release refuses is asked again without it, and both answers are kept |
| `permissions.json` | the same reads with a token that can't write: with every view permission, without each in turn, with every one again, and with none. Each is recorded as what differs from the superuser's answer. `write` is a change that must be refused |
| `webhooks.json` | a virtual machine changed, created and deleted |
| `look-at.json` | what did not go as planned, such as a refused object. The run prints each as `LOOK AT`. An empty list is a clean run |

The run exits 0 when it recorded, even with things to look at. On any other exit an older recording
stays as it was. Exit 4 means that a credential of the run was found in the recording or its log, and
both were deleted.

## The limits session

A shorter follow-up to the fields session, for the same five releases. It records how a forbidden
object looks next to one that isn't there:

```bash
tests/lab/sot/run.sh netbox-3.7 limits
tests/lab/sot/run.sh netbox-4 limits
tests/lab/sot/run.sh nautobot-1.6 limits
tests/lab/sot/run.sh nautobot-2 limits
tests/lab/sot/run.sh nautobot-3 limits
```

| file in `limits/<stack>/` | what |
|---|---|
| `limits.json` | the device list over GraphQL and REST, one device by id, 2, 20 and 50 ids in one request and one that is gone, one interface and one address, and the count of devices with a field empty (`count <filter>`), read with a token that can't write. Each case changes its permissions one way: without interfaces or addresses, with a permission limited to some objects or to none, with devices alone, with two missing at once on NetBox, and with no permission. An answer that is the same as with every permission is marked so, without its body |
| `vm-counts.json` | the count of virtual machines, and on Nautobot of clusters, with a field empty, as the superuser. On Nautobot also with a tag that is made for devices alone and with one that doesn't exist; the recordings so far don't have these two |
| `wrong-token.json` | the reads of `limits.json`, without the counts, with a token the product doesn't know. NetBox 4 is asked with both kinds of token |
| `seed.json` | the objects: those of the fields session without the 120 virtual machines, a second platform and tag on leaf-02, an IPv6 address on leaf-01, and on Nautobot leaf-03, whose platform has no `network_driver` |
| `look-at.json` | as in the fields session |

Nautobot may drop the request with 50 ids without an answer, because its URL is too long. That is recorded as
status 0 and `no answer`. Any other request without an answer ends the run, and `run.sh` prints its step, method and path.

The exit codes are the same too, and the recordings of the fields session are not touched.

## The places session

It records what the connector needs before it can read NetBox's regions and site groups (#154), and what each release
answers when it is asked for one virtual machine by its id. One command for each release:

```bash
tests/lab/sot/run.sh netbox-3.7 places
tests/lab/sot/run.sh netbox-4 places
tests/lab/sot/run.sh nautobot-1.6 places
tests/lab/sot/run.sh nautobot-2 places
tests/lab/sot/run.sh nautobot-3 places
```

| file in `places/<stack>/` | what |
|---|---|
| `seed.json` | the objects: those of the fields session without the 120 virtual machines. On NetBox also regions `emea` > `netherlands` > `amsterdam` and site groups `production` > `edge` > `edge-small`, a site in each region and its group with a device and a virtual machine, and a cluster that belongs to `emea` with a virtual machine in it (3.7 has no such clusters and ignores the region). `apac` and the group `test` hold a second region and group with the slugs `amsterdam` and `edge-small`, if the release takes them. `site-region-only` is in a region and in no group. `dc1`, with leaf-01 and fw-01, is in neither |
| `graphql.json` | every GraphQL query as the superuser and its answer. A query with a field the release refuses is asked again without it. 3.7 refuses a cluster's `scope` |
| `counts.json` | NetBox only: how many sites, devices and virtual machines REST counts in a region or group, or in none, as the superuser |
| `places.json` | every read with a token that can't write: with every view permission, with each change to them, and with none. `vm_by_id` and `vm_gone_by_id` ask GraphQL for one virtual machine and for one that isn't there. The changes hide the virtual machine itself or one thing it names, and on NetBox also some or all regions and site groups. An answer that is the same as with every permission is marked so, without its body. `count <path>` asks REST how many virtual machines have a field empty, and on NetBox how many sites, devices and virtual machines have no region or group |
| `changes.json` | NetBox only: what the superuser reads after `amsterdam` is renamed, then deleted, and after `emea` is deleted, and the same for the site groups. The cluster in `emea` may keep it from being deleted, so `emea` is deleted once more without the cluster: 404 means that the first delete worked |
| `look-at.json` | as in the fields session |

The exit codes are the same as in the fields session, and no other recording is touched.

## Credentials

`run.sh` generates every value fresh per run into a 0600 env file outside the repository and never
prints one. No compose file holds a value: each reads `${L27_…:?}` and fails without it.

| variable | used by | value |
|---|---|---|
| `L27_DB_PASSWORD`, `L27_SECRET_KEY`, `L27_ADMIN_PASSWORD` | every stack | random `[A-Za-z0-9]`, 24/60/24 characters |
| `L27_TOKEN` | the recorder; NetBox 3.7 and both Nautobots' superuser token | 40 hex, sent as `Authorization: Token <L27_TOKEN>` |
| `L27_API_KEY`, `L27_API_TOKEN`, `L27_TOKEN_PEPPER` | NetBox 4 only (netbox-docker 5.1.1 provisions a v2 token, and only with a pepper) | 12, 40 and 60 random `[A-Za-z0-9]` |
| `L27_TOKEN` (NetBox 4) | the recorder, with `-auth-scheme Bearer` | `nbt_<L27_API_KEY>.<L27_API_TOKEN>`, sent as `Authorization: Bearer <L27_TOKEN>` |
| `L27_WEBHOOK_SECRET` | the recorder's webhook | `l27-lab-webhook-secret`: **public, lab only**, never use it anywhere else. It is fixed so 6b's verifier can be tested against the recorded `X-Hook-Signature`. |
| `L99_VIEW_TOKEN` (Nautobot, `fields`, `limits` and `places` only) | the view-only user | 40 hex, handed to Nautobot's shell on standard input. On NetBox the recorder asks the API for this token and keeps it in memory alone, as it does the user's password |

Set `L27_ENV_DIR=<dir>` to keep the env file after the run, for a count-only audit that no value
reached a committed file:

```bash
for v in $(cut -d= -f2- "$L27_ENV_DIR"/*.env); do grep -rFc -- "$v" tests/lab/sot tests/lab/results/L27-*.md tests/lab/results/L30-*.md tests/lab/results/L32-*.md tests/lab/results/L33-*.md; done \
  | awk -F: '{s+=$NF} END{print s+0}'   # must print 0
```

The recorder never records a request's `Authorization` header, and replaces any credential a response
or webhook delivery echoes (including a token the product issues during the run) with `<redacted>`.

## Per-stack recorder flags

`run.sh` sets these; a version bump that adds a stack adds its line to the `case` in `run.sh`.

| stack | flags |
|---|---|
| `netbox-4` | `-auth-scheme Bearer -probe-v1-token` (also issues a v1 token over the API and tries it: `auth-v1.json`) |
| `nautobot-2`, `nautobot-3` | `-depth1-read` (also reads the device with `?depth=1`: `rest-device-depth1.json`) |
| `… legacy` | `-prefer-legacy` |
| `… l30` | `-devices 120 -page-limit 50 -proxy http://127.0.0.1:<port+1000>`, and `--profile l30` to compose; `nautobot-1.6 l30` adds `-prefer-legacy` |
| `… l32`, `… l33`, `… e2e` | `-devices 120 -page-limit 50`, output to `tests/lab/logs/<mode>-<stack>-seed/`, and `--profile l32` to compose; `nautobot-1.6` adds `-prefer-legacy` |
| `… fields`, `… limits`, `… places` | `-fields`, `-limits` or `-places` alone, output to `tests/lab/logs/<mode>-<stack>/` until the run succeeds; `nautobot-1.6` adds `-prefer-legacy` |
