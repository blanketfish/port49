# port49 alert rules

<!-- --8<-- [start:intro] -->
`port49.rules.yaml` holds one Prometheus alerting rule for each alarm port49 defines. Load it in
one of two ways:

- into Prometheus, with `rule_files:`
- through the Helm chart, with `prometheusRule.enabled: true`. The chart renders the same file as a
  Prometheus Operator `PrometheusRule`. `deploy/helm/port49/files/port49.rules.yaml` is a byte copy,
  because Helm cannot read outside the chart, and `tests/alerts` fails if the two differ.

`make alerts-check` runs `promtool check rules` and `promtool test rules` on it. `go test
./tests/alerts/` checks that every metric an expression names is one port49 registers.

There are two severities; route on the `severity` label.

- `page`: a fault that is refusing devices or losing records now.
- `ticket`: one that costs nothing yet, or that a person fixes in working hours.

**The job names are the rules' parameter.** Three rules read Prometheus's own `up` series for
`job="port49d"` and `job="port49-broker"`: `port49_target_down`, `port49_target_absent` and
`port49_broker_target_absent`. The chart's PodMonitors (rendered with `prometheusRule.enabled`) set
those names. If you scrape another way, give the jobs those names or edit the rules. Without them,
`port49_target_absent` and `port49_broker_target_absent` fire, which is the point of them.

The absent rules are fleet-wide: `absent()` stays quiet while any scrape of that job exists. So use
one Prometheus per port49 fleet, or add a namespace matcher to the two expressions.

No expression names a device, and none groups by one. The series carry no device identity, and the
decision log answers "which devices". The labels used are bounded: `instance`,
`key_ref`, `version`, `server`, `issuer`, `outcome`, `feed`, `pool`, `component`.

<!-- --8<-- [end:intro] -->

## The rules

Each row pairs what an alert covers with the rule that answers it.

**A threshold that follows a setting assumes that setting's default.** The defaults are `close_after`
5, `broker.refresh_interval` 5m, `jwks_max_age` 24h, `expiry_warning_fraction` 0.33 and
`staleness_ceiling` 4h. Edit the rule if you set another. The `hold_ttl` rules are the exception: they
use multiples of the 15s `hold_ttl` default that hold at any allowed setting (10s to 1m), so they need
no edit.

**Edit in the safe direction.** A setting lowered below the default can silence its alarm:

- With `close_after: 3`, the page on `port49_store_health_failures >= 5` never fires.
- With `jwks_max_age: 6h`, the 12h keys rule fires after tokens are already refused.

Recompute each such threshold when you change the setting it follows.

| Statement | Alert | Severity | for | Why this threshold |
|---|---|---|---|---|
| A port49d or broker that is down raises no alarm of its own, because every other rule reads series it no longer exports | `port49_target_down` | page | 2m | `up == 0` for a scrape target of either job; two minutes outlasts a restart's missed scrapes. |
| A port49d target Prometheus is not scraping at all has no `up` series, so `== 0` never matches | `port49_target_absent` | page | 5m | `absent()` of port49d's `up`. Prometheus's pod discovery keeps a target only while its pod exists, so a StatefulSet with every pod Pending or deleted leaves no series for `== 0` to match, and every device has lost port49: a page. Five minutes outlasts a rollout. A mislabelled scrape config shows here too. |
| The same for the broker: no `up` series for `port49-broker` at all | `port49_broker_target_absent` | ticket | 10m | `absent()` of the broker's `up`: no token can be minted, but held tokens still log in. On the memory-store trial, which runs no separate broker, the broker rule fires; drop it there or silence it. |
| Connections reset at accept because the global connection cap is full: `port49_connections_shed_total{reason="global_cap"}` increasing | `port49_global_cap_shedding` | page | none | Any shed connection is a device refused, so any increase pages; five minutes smooths one scrape. |
| Connections from a source address not in the inventory: `increase(port49_unvalidated_packets_total{diagnosis="unadmitted_source"}[10m]) > 0` | `port49_unadmitted_source` | ticket | none | A device whose source address changed (an unpinned source-interface, an uplink failover, a renumbered loopback, the wrong VRF) looks exactly like this: its token logins fail and break-glass works. The `unvalidated` records carry the address in `unvalidated.source`. |
| A warning before shedding starts: `port49_connections` near the cap | `port49_connections_near_cap` | ticket | 10m | Ten minutes at 80% is a trend, not a burst; the page above covers the cap itself. |
| A key version's secret file that changed or cannot be read: `port49_key_secret_files_changed > 0` for 10m | `port49_key_secret_files_changed` | ticket | 10m | A rotated file is expected for minutes while the rollout restarts; ten minutes is a forgotten restart. |
| A broker set to issue certificates that has no usable issuing CA, or whose CA has expired: `port49_issuing_ca_not_after_timestamp_seconds <= time()` while `broker.identity.issuance` is configured | `port49_issuing_ca_missing` | page | 5m | A broker started without its CA says so and keeps serving; five minutes outlasts a rollout and nothing else clears it. The gauge is 0 with no CA loaded and the CA's end time otherwise, so one comparison covers both, including a CA that expires while the broker runs. What to do for a missing or expired CA is under [Keys and the issuing CA](https://blanketfish.github.io/port49/latest/reference/alerts/#keys-and-the-issuing-ca). |
| The issuing CA expires within 90 days | `port49_issuing_ca_expiring` | ticket | none | Ninety days is a CA rollover's lead time; a CA already at 0 is the page above, not this ticket. |
| A key version that devices still present nears its `retire_after`: the first step of an alarm whose severity rises as the date approaches | `port49_key_retirement_within_7d` | ticket | none | A week is a change window; the series carry no device identity, the log names the devices. |
| The same key version within a day of its `retire_after`, or past it: the alarm's last step | `port49_key_retirement_within_1d` | page | none | A day is the last working shift; a version past retire_after with devices on it is refusing them now. |
| An admin call refused its hardware-key touch proof: `port49_admin_touch_total{outcome="refused"}` | `port49_admin_touch_refused` | page | none | Someone may hold an admin credential without the security key, so one is enough to ask about. A prompt that expired or a call made with a bearer token counts too; `admin.why` in the `admin_touch` record says which. |
| A policy in force with users whose grants port49 cannot express exactly on a device platform, so their sessions there may run only the commands port49 could express: `port49_policy_fail_closed_compositions` > 0 | `port49_policy_fail_closed_compositions` | ticket | none | A standing condition of the policy, not an incident; a ticket the author sees. |
| A policy file on disk that is refused or will not settle: `port49_policy_file_refused == 1` | `port49_policy_file_refused` | ticket | 5m | An edit in progress is refused for seconds; five minutes is a file that stayed wrong. |
| A policy swap or grant expiry that has not yet reached every live login context: 1 from the change until its settle pass | `port49_policy_refresh_pending` | ticket | 2m | A pass takes seconds; two minutes is a stuck settle pass. |
| A broker serving a policy bundle other than the one the broker running the store's upkeep holds: `port49_policy_bundle_matches_runner` 0 for longer than twice `broker.policy_watch_interval` | `port49_policy_bundle_mismatch` | ticket | 5m | Five minutes outlasts twice the watch interval and the settle delay at their defaults; raise it if the intervals are raised. |
| A broker that mints nothing: `port49_broker_mint_gate_closed` at 1 for a minute | `port49_broker_mint_gate_closed` | ticket | 1m | The gate is closed from a start until a takeover of the store's upkeep is done for the bundle it serves (its own or another broker's), so a minute is where a restart ends and a fault begins; a ticket, since other replicas keep minting. |
| A process that cannot read the directory store: `port49_store_directory_reachable == 0` for 1m | `port49_store_directory_unreachable` | page | 1m | A region that cannot reach the directory keeps logging devices in on stale marks, so one minute is a real partition. |
| A process whose copy of the directory store is unconfirmed for over a minute: `time() - port49_store_directory_confirmed_timestamp_seconds > 60` | `port49_store_directory_stale` | ticket | 1m | The series exists only under etcd, at 0 until the first confirmation, so a 0 is skipped here: port49_store_directory_unreachable and port49_store_feed_down cover a process that never confirmed. |
| Back-channel logouts accepted but not yet in the directory store: `port49_store_logouts_pending > 0` for 5m | `port49_store_logouts_pending` | ticket | 5m | A region that cannot reach the directory holds logouts the others have not seen; five minutes is longer than a blip. |
| The marks feed down, so revocation marks written elsewhere do not arrive: `port49_store_feed_up{feed="marks"} == 0` | `port49_store_marks_feed_down` | page | 1m | Revocation rides this feed; a minute is four times the 15s `hold_ttl` default and the longest `hold_ttl` allows (10s to 1m), so at any setting the feed has been down for a full hold. |
| A store feed other than marks down: `port49_store_feed_up{feed}` 0 for longer than `hold_ttl` | `port49_store_feed_down` | ticket | 1m | A minute is four times the 15s `hold_ttl` default and the longest `hold_ttl` allows (10s to 1m). Every feed but marks, which pages, so a feed added later is covered. |
| Both watch connections for one set of records on one etcd member: `port49_store_feed_legs_colocated` at 1 for 10m | `port49_store_feed_legs_colocated` | ticket | 10m | Two watch connections on one member give no protection if that member stops answering; port49 tries to move one apart, from 2 s doubling to 30 s, so ten minutes is a cluster where no other member is reachable for these records. A client with one etcd endpoint never moves a connection and holds the gauge at 0 (colocation is not a fault there); port49d logs once at start that the watches share one member. |
| port49 has stopped sending one kind of request to the store for a short while, so those calls fail at once | `port49_store_circuit_open` | ticket | 1m | The rule fires for every `{component, pool}` series, and what the stop costs depends on which. On port49d (`component="daemon"`), a `token` or `context` pool open for `hold_ttl` (the 15s `hold_ttl` default) closes the listeners, so a minute is four times that and this ticket follows the close; it does not warn before it. A `bulk` pool never closes them: logins and commands are unaffected and the scans (the refresh, a revocation by principal, a start's purge) fail until a probe succeeds. On port49-broker (`component="broker"`) a stopped pool closes nothing, because its guards never stop; mints, refreshes and revocations through that pool fail. The component `broker_enrollments` refuses password sign-in and second-factor enrollment through its stopped pool, and closes nothing. |
| Live login contexts found missing from the index: any increase of `port49_contexts_reindexed_total` | `port49_contexts_reindexed` | ticket | none | No benign path deletes an index record. |
| A login context that could not be re-indexed or judged: any increase of `port49_contexts_reindex_failures_total` | `port49_contexts_reindex_failures` | ticket | none | Each failure leaves a context for the next pass; a mis-set key repeats it. |
| etcd's roles refusing port49's store calls: any increase of `port49_store_calls_total{outcome="refused"}` | `port49_store_calls_refused` | page | none | A refused call is a role or credential fault that retries cannot fix. |
| No broker replica running the store's upkeep: the sum of `port49_store_keyspace_held` over port49-broker's replicas 0 for twice `hold_ttl` | `port49_store_keyspace_unheld` | ticket | 2m | Two minutes is eight times the 15s `hold_ttl` default, and exactly twice the longest `hold_ttl` allows (1m), so it holds at any setting. The series exists only on a process that runs the store's upkeep, so the memory backend, which has none, raises nothing. The second arm covers every broker gone (a crashed fleet exports no 0): series seen in the last day and none now, so it fires for a day after the brokers vanish, then stops. |
| A store client certificate within 30 days of expiry | `port49_store_client_cert_expiring` | ticket | none | Thirty days is the stated lead time. |
| The store's current encryption key is one this port49d or port49-broker does not hold, at its start or changed while it runs: `port49_crypt_store_key_unknown` at 1 | `port49_crypt_store_key_unknown` | page | none | Sessions saved under the missing key are being refused. A key rotation done in order never raises it, and a store that does not answer leaves it as it was. A cleared page does not mean every session works. On port49d it clears by itself once the store's key is again one it holds, but sessions saved under the other key stay refused, and their users log in again. A broker that took over the store's upkeep without the key stays at 1 until that broker restarts; it may not be the one whose key was wrong. The page misses a process that already seals under a new key others lack, until a broker with that key takes over: `port49_crypt_context_open_failures` covers that. |
| An open session's record that would not decrypt: any increase of `port49_crypt_open_failures_total{record="context"}` | `port49_crypt_context_open_failures` | ticket | none | A ticket and not a page, because one altered record raises it too, and so do sessions left under a key a rotation retired too early. Those last clear as the sessions end. Where another process seals under a key this one lacks, it keeps firing as those sessions are used, and it is the only alert until a broker with that key takes over the store's upkeep. |
| A stored token that would not decrypt: any increase of `port49_crypt_open_failures_total{record="token"}` | `port49_crypt_token_open_failures` | ticket | none | The counter is the only witness; the token is dropped from its candidates with no error. |
| A record tying a principal to its directory entry that opens under neither encryption key: `port49_directory_pins_unopenable` above 0 on the replica running the store's upkeep | `port49_directory_pins_unopenable` | ticket | none | One principal is locked out until the key that sealed the record is back as `encryption.previous` or the record is forgotten; the pass never deletes it. Gated on `port49_store_keyspace_held == 1`, since a replica that handed over keeps its last value. |
| A feed whose watch was compacted and rescanned the store: any increase of `port49_store_feed_rescans_total` | `port49_store_feed_rescans` | ticket | none | A rescan means a watch fell behind compaction; repeated, the feed is too slow. |
| The ledger record kept by the broker running the store's upkeep is behind: `port49_ledger_pending` above 0 for a minute | `port49_ledger_pending` | ticket | 1m | A write takes a round trip; a minute is a record that cannot be written. |
| The ledger keeper in the broker running the store's upkeep, running with its watch on contexts stopped: `port49_ledger_behind` at 1 | `port49_ledger_behind` | ticket | 1m | One minute rides out a watch reconnect. |
| port49d closing its TACACS+ listeners after its store health checks fail: `port49_store_health_failures >= <close_after>` | `port49_store_health_failures_close` | page | none | 5 is close_after at its default; set it to yours. The gauge is held through the outage, so the page stays up and resolves when the listeners reopen. Not above 0: a defragmenting member fails an occasional check. close_after x interval is shorter than any scrape, so nothing warns first. |
| Store health checks failing often, short of closing the listeners: `increase(port49_store_health_checks_total{outcome="fail"}[10m])` above a threshold the operator picks | `port49_store_health_check_failing` | ticket | none | At the default 1s interval 60 is a tenth of the checks in ten minutes; a defragmenting member measured 4 to 7 of 18. Set your own. |
| Commands answered from login contexts the store did not confirm: any increase of `port49_context_cache_lookups_total{outcome="stale"}` | `port49_context_cache_stale` | ticket | none | Every stale read is a command authorized on unconfirmed state. |
| TLS listener handshakes failing, by outcome: `rate(port49_tls_handshakes_total{outcome!~"ok\|resumed"}[5m])` | `port49_tls_handshake_failures` | ticket | 5m | Scanners cause the odd failure; five minutes of them is a device or a certificate. |
| A device certificate whose renewal is late: `port49_tls_device_certificate_lifetime_left_ratio < 0.33` | `port49_tls_device_certificate_renewal_late` | ticket | none | 0.33 is the default expiry_warning_fraction; a ratio holds for any lifetime, a fixed number of days would fire forever on short-lived certificates. |
| The TLS listener's certificate, its renewal late: `port49_tls_server_certificate_lifetime_left_ratio < 0.33` | `port49_tls_server_certificate_renewal_late` | ticket | none | As for the device certificates. |
| The TLS listener's certificate expired: `port49_tls_server_certificate_lifetime_left_ratio < 0` pages | `port49_tls_server_certificate_expired` | page | none | Below 0 is expired. |
| The TLS listener unable to establish a certificate's revocation status: `increase(port49_cert_status_unavailable_total{component="tls_listener"}[10m]) > 0` while TLS devices are admitted | `port49_tls_cert_status_unavailable` | ticket | none | The series carries only the component; with no TLS devices admitted it does not move. |
| A CRL the TLS listener relies on within an hour of its next update, or past it: `time() - port49_crl_next_update_timestamp_seconds{component="tls_listener"} > -3600` | `port49_crl_next_update_passed` | ticket | none | An hour is time to fix a failed fetch before the list stops serving. |
| A sync that changed a device's transport: `increase(port49_inventory_changes_total{kind="transport_changed"}[1h]) > 0` | `port49_inventory_transport_changed` | ticket | none | A downgrade is silent otherwise. |
| An OIDC provider outage that keeps its keys from being fetched: `time() - port49_oidc_keys_last_success_timestamp_seconds > jwks_max_age / 2 or absent(...)`, with a `for:` of a few minutes | `port49_oidc_keys_stale` | ticket | 5m | Half of jwks_max_age (24h by default): one more failed cycle and every token for that issuer is refused. Set it to yours. Not `or absent()`: the series exists only for configured issuers, so on a deployment with no OIDC it would fire forever. |
| OIDC back-channel logouts not fully applied: logouts `store_error\|partial` | `port49_oidc_logouts_failing` | ticket | none | Each is a logout the store did not take whole. |
| A port49d that cannot tell whether its store was restored: `port49_redemption_restore_unjudged` at 1 | `port49_redemption_restore_unjudged` | page | 2m | The one refusal state the restore floor keeps: port49d cannot read `meta/witness`, so it refuses every token login with an `ERROR`, which IOS XE and Junos under `tacplus` alone treat as final. A failed read clears in seconds; two minutes is a store or a role that stayed wrong. |
| A broker's clock runs ahead of a port49d's: `port49_token_minted_ahead_total` increasing | `port49_token_clock_skew` | ticket | none | Expiry on etcd is the record's, read against port49d's clock, so a skewed pair shifts every token's life by the skew. A token minted more than a second in port49d's future is read directly from the record. A broker behind by a token_ttl cannot be seen this way (its tokens are already expired when minted); the fix is the same, NTP on every broker and port49d host. |
| A session store restored from a snapshot: `port49_store_restore_detected_timestamp_seconds` above 0 | `port49_store_restore_detected` | ticket | none | Fires for a day after port49d finds its store restored (the gauge holds the time); the restore runbook on the backup and restore page is the work, and revocations made after the snapshot are lost until it is followed. The 0 of a port49d that never found one is skipped. |
| Bearer tokens refused because their issuer's keys are unavailable: tokens `unavailable` | `port49_oidc_tokens_unavailable` | ticket | none | The identity provider is unreachable and the held keys have expired. |
| Workload certificates presented with their renewal late: `increase(port49_workload_certificates_renewal_late_total[1h]) > 0`, summed over replicas | `port49_workload_certificates_renewal_late` | ticket | none | Each replica counts a certificate once per 24h, so any increase of the sum is a late renewer. |
| No scheduled directory refresh completed for three intervals: `time() - port49_directory_refresh_last_complete_timestamp_seconds > 3 × refresh_interval` | `port49_directory_refresh_stale` | ticket | 15m | 300 is broker.refresh_interval at its default (5m); set 3x yours. The freshest refresh anywhere, so a broker that stopped running the store's upkeep does not alarm on its old value; and only once the newest process with the series is also that old, so a restart does not, but a restart in the middle of an outage does (the gauge reads 0 until a pass completes). 15 minutes covers a failover: the new upkeep broker's series sits at 0 until its first pass completes. last_over_time keeps the rule firing for a day after every broker is gone. |
| No directory refresh completed for half the staleness ceiling: `time() - port49_directory_refresh_last_complete_timestamp_seconds > session.staleness_ceiling / 2` | `port49_directory_refresh_half_ceiling` | page | 15m | 7200 is half the default `session.staleness_ceiling`; set half yours. Same form and 15m `for:` as port49_directory_refresh_stale. A page: once `session.staleness_ceiling` is reached, sessions are denied. If you cannot fix it in time, read [Directory and password sign-in](https://blanketfish.github.io/port49/latest/reference/alerts/#directory-and-password-sign-in) before you stop or restart port49d. |
| Directory lookups that match more than one principal: `port49_directory_lookups_total{outcome="ambiguous"}` increasing | `port49_directory_lookups_ambiguous` | ticket | none | Each is a user refused; the directory holds two entries for one name. |
| A directory server down: `port49_directory_server_up == 0` for a while | `port49_directory_server_down` | ticket | 10m | Ten minutes: one server down is a degraded pool, not an outage. |
| Group names that two directory groups share: `port49_directory_group_names_ambiguous > 0` | `port49_directory_group_names_ambiguous` | ticket | 5m | A gauge over the last hour; the grants naming those groups are not given. |
| The broker's password enrollment store lost or never reached: `port49_directory_enrollment_store_ok == 0 or absent()` | `port49_directory_enrollment_store_lost` | page | 2m | The gauge is absent until the store first answers, and a broker that has never reached it is the case to catch. `port49_directory_password_configured` is 1 only on a broker with the verifier, so a broker without one never matches the absent arm. |
| An accounting spool dropping records | `port49_accounting_spool_drops` | page | none | Accounting records are an audit trail; no drop is acceptable. The `stage` label says what it cost: `offer_refused` was answered `ERROR`, so the device may send the record again; `drain_unparseable` and `drain_set_aside` were answered `SUCCESS` and are missing from the log. |
| Decision log writes refused: the log must be complete, never sampled | `port49_decision_log_write_failures` | page | none | The log is the audit trail; a refused write counts per attempt. |
| An inventory sync that failed: the service retains the previous bundle and alarms | `port49_inventory_sync_failing` | ticket | 10m | Syncs repeat; ten minutes is several failed ones. |
| An inventory sync that was refused: the service keeps the last good snapshot and alarms | `port49_inventory_sync_refused` | ticket | 5m | A refused sync is a bad source document; five minutes is not a race with its fix. |
| An inventory document port49d refused: the fleet keeps the last good snapshot and alarms | `port49_inventory_bundle_refused` | ticket | 5m | The old bundle serves, so a ticket; five minutes outlasts a rollout. |
| The inventory mirror behind the published bundle | `port49_inventory_mirror_behind` | ticket | 10m | A write is quick; ten minutes behind is a mirror that fails. |
| The inventory document in force not written to the state directory | `port49_inventory_persist_failed` | ticket | 5m | The state directory is full or unwritable. |
| A stale inventory snapshot: `port49_inventory_snapshot_age_seconds` raises an alarm and never refuses a login | `port49_inventory_snapshot_stale` | ticket | 5m | 86400 is a day; set your sync cadence times a few. The NaN arm (no snapshot yet) is the spec's own expression. Not gated: a process that never watches the inventory reads 0, and one that waits for its first snapshot reads NaN from before its listener opens, which is the case the NaN arm is for. |
| Accounting for sessions port49 never saw begin: the `foreign` series, not rate-limited, because a burst of `foreign` is itself the signal | `port49_accounting_foreign` | page | none | Any foreign record is the detection the spec names for a local login the policy did not see; it pages. |
| Admitted devices served by the generic adapter: `port49_devices_generic_platform`, naming no device | `port49_devices_generic_platform` | ticket | 5m | A standing condition of the inventory, not an incident; the start line names the platforms and counts. |
| An inventory bundle built against a policy other than port49d's: the hash mismatch is logged and alarmed | `port49_inventory_policy_mismatch` | ticket | 5m | Five minutes outlasts a policy rollout reaching both. |
| A login context a policy refresh could not carry onto the policy in force: counted `failed` in `port49_context_refreshes_total` | `port49_context_refreshes_failed` | ticket | none | Each failure is one context left on an older policy or revoked. |
| Source-of-truth edits that move privilege: `increase(port49_inventory_changes_total{kind}[1h]) > 0 or (port49_inventory_changes_total{kind} > 0 and on(instance, job) (time() - process_start_time_seconds) < 3600)`, over the same kinds | `port49_inventory_privilege_changes` | ticket | none | Every kind but transport_changed, which has its own alert. A device_added during onboarding raises it too: expected, and it is the only place a new capture target shows. A restart onto a changed inventory is seen by every process that kept its earlier bundle ([Inventory](https://blanketfish.github.io/port49/latest/admin/inventory/#who-may-write-the-inventory)); a first start is not. |
| An address moved from one device to another in one swap or one restart: `increase(port49_inventory_changes_total{kind="address_moved"}[15m]) > 0 or (port49_inventory_changes_total{kind="address_moved"} > 0 and on(instance, job) (time() - process_start_time_seconds) < 900)` | `port49_inventory_address_moved` | page | none | On an RFC 8907 device with a shared CIDR or attribute key, the move lets the new name's grants be used from hardware that held another's. Onboarding never raises it (a new device on a fresh address is `device_added`). The same swap also raises `port49_inventory_privilege_changes` through the `address_added` it writes, or the `device_added` for a new name (no ticket if that device is refused or quarantined, since that `device_added` is not a security change). A move across two swaps, removed in one and added in the next, is not seen. A restart onto a changed inventory is seen by every process that kept its earlier bundle ([Inventory](https://blanketfish.github.io/port49/latest/admin/inventory/#who-may-write-the-inventory)); a first start is not. |
| A run of per-login MFA proofs that did not verify: `per_login_mfa_refused`, alerted on its own, because a run of them is someone trying another token or another person's sign-in | `port49_per_login_mfa_refused` | page | none | More than two in ten minutes is a run; a mistyped touch is one. |
| Password sign-ins being throttled: a rise of `throttled` | `port49_sign_ins_throttled` | ticket | none | A throttle needs failures_per_* failed attempts: a guessing run, or one user's stale password on a script. |
| Password sign-ins refused because the enrollment store is lost: any `enrollment_store_lost` | `port49_sign_ins_enrollment_store_lost` | page | none | Any one is an operator or user refused; the gauge alert above covers a store that is lost with no sign-in in flight. |
| An etcd member with no leader: `etcd_server_has_leader == 0` | `etcd_no_leader` | page | 1m | A minute rides out an election. |
| An etcd database nearly at its quota: `etcd_mvcc_db_total_size_in_bytes / etcd_server_quota_backend_bytes > 0.8` | `etcd_db_nearly_full` | ticket | 10m | Defragment or compact before the quota: ten minutes is not a spike. |
| etcd changing leader too often: `increase(etcd_server_leader_changes_seen_total[1h]) > 3` | `etcd_leader_changes` | ticket | none | Occasional changes are rollouts; four in an hour is a fault. |
| An etcd disk too slow, by port49's own threshold: p99 of `etcd_disk_wal_fsync_duration_seconds` over 10 ms, or of `etcd_disk_backend_commit_duration_seconds` over 25 ms | `etcd_disk_slow` | ticket | 10m | etcd's own guidance is a WAL fsync p99 under 10 ms; a drive that stalls can push store calls past the 500 ms call timeout in bursts: on a CT1000P3PSSD8 drive the session etcd logged 7974 to 9244 slow applies in cells d and e (tests/lab/results/load-beehive.md), against 1 and 0 in RAM (tests/lab/results/load-beehive-ram.md) and at most 74 on a GCE pd-ssd (operator-declared; a 44, c 74, d 1, e 0) with a WAL fsync mean of 0.72 to 0.86 ms (tests/lab/results/load-p49-gce-n2s16.us-central1-a.c.port49.internal.md). Ten minutes over a 5m rate is a drive, not a compaction. |
| An accounting spool disk too slow, by port49's own threshold: p99 of `port49_accounting_spool_sync_seconds` over 10 ms for 10m | `port49_accounting_spool_disk_slow` | ticket | 10m | Every accounting ack waits on the spool's fsync; with the session etcd and the spool on a CT1000P3PSSD8 drive, account p99 was 152 ms at 170/s (tests/lab/results/load-beehive.md, cell c, `step_1_account_p99_ms`); with both in RAM the spool's capacity was 1291/s (tests/lab/results/load-beehive-ram.md, cell c), and on a GCE pd-ssd (operator-declared) 2905/s with account p99 3.67 ms at 170/s (tests/lab/results/load-p49-gce-n2s16.us-central1-a.c.port49.internal.md, cell c). |

## Notes

**The `component` label.** `port49_cert_status_checks_total`, `port49_crl_loads_total`,
`port49_crl_next_update_timestamp_seconds` and `port49_cert_status_unavailable_total` carry
`component` (`broker`, `tls_listener`), and the store metrics carry `component` and `pool`. A rule
that divides or compares two such series one-to-one fails to match across components: aggregate with
`sum by (...)` or match with `ignoring(component)`. Every rule here names its component or needs
no match.

**An etcd member that stops answering costs up to 12 s.** gRPC raises a keepalive below 10 s to 10 s, plus a 2 s
timeout, so a dropped link to one member stalls the marks watch (events resume on another member)
and an unhedged call for that long. Reads and the opted-in mark writes are hedged, other writes are
not, so no alert can fire faster than that; the `for:` of the store rules is longer than 12 s
for this reason.

**Nothing warns before the listener closes.** `close_after` x `interval` (5 s at the defaults) is
shorter than any scrape interval, so no alert can fire between the first failed health check and
the close. `port49_store_health_failures_close` pages once the listeners are closed: the gauge is
held by the process, not the run, so the page stays raised through the whole outage and resolves
when the listeners reopen.

**Series that exist only where the thing does.** `port49_store_directory_reachable`,
`port49_store_directory_confirmed_timestamp_seconds`, `port49_store_keyspace_held` and
`port49_directory_refresh_last_complete_timestamp_seconds` are created by the code that starts what
they watch (the etcd store, the store's upkeep, the scheduled refresh), at 0. On the memory backend,
the default, they do not exist, so no alert on `== 0` or on age has a series to fire on. Where a gauge
cannot work that way, a `*_configured` gauge says whether to expect it: `port49_issuing_ca_configured`,
`port49_directory_password_configured`.

**Where the rules differ from the statement they answer.**
- `port49_oidc_keys_stale` drops the statement's `or absent()`: every configured issuer's series is
  created at 0, so an issuer that never fetched already shows `time() - 0`, and the series is absent
  only where OIDC is not configured, where `absent()` would fire forever.
- `port49_directory_enrollment_store_lost` keeps it, as `port49_directory_password_configured == 1
  unless on(instance) port49_directory_enrollment_store_ok`: the gauge is absent until the store
  first answers, and a broker that never reached it is the case to catch.
- `port49_issuing_ca_expiring` also requires the CA gauge above 0, so the page for a missing CA is
  not doubled by a ticket for a CA "expiring" in 1970.
- `port49_store_directory_stale` requires its timestamp above 0 (a process that has not yet confirmed
  is `port49_store_directory_unreachable` and `port49_store_feed_down`).
- `port49_directory_refresh_stale` and `port49_directory_refresh_half_ceiling` take the freshest
  refresh across all replicas that can run the store's upkeep, so a replica that stopped running it, whose gauge stops
  moving, does not alarm; and they require the newest such process to have been up as long as the
  threshold, so a restart is quiet but a restart in the middle of a directory outage (the gauge reads 0
  until a pass completes) still fires. Both wait 15 minutes (`for:`), which covers a failover of the
  store's upkeep: the new upkeep broker's series sits at 0 until its first pass completes. They read `last_over_time(...[1d])`,
  so they keep firing for a day after every broker is gone, when no series is left to read.
- `port49_inventory_snapshot_stale` is the spec's expression with its NaN arm and no gate: a process
  that never watches the inventory reads 0, and one waiting for its first snapshot reads NaN before
  its listener opens, which is the case the NaN arm exists for.
- `port49_store_keyspace_unheld` sums over the processes that run the store's upkeep, and fires for a
  day after the last one disappears (a crashed fleet exports no 0): `count(last_over_time(...[1d]))
  unless count(...)`. A memory-backend install never had the series, so it never fires.
- The key-retirement rules leave out the spec's uptime gate (spec, key rotation: line 5578). That only makes them
  fire more. A restart blanks `port49_key_version_devices` (it counts devices whose latest validated
  connection since start used the version), so a rule that resolves after a restart is not evidence
  the devices have moved: read the decision log.
- `enrolled` sign-ins outside a rollout are not alerted: "outside a rollout" is yours to define.

### What to do, by family

A `page` alert means port49 is refusing devices or losing records now; a `ticket` costs nothing yet. Each
family below is a group of rules in the file, in its order.

#### Scrape and process

**Do this:** check the process (`systemctl status`, `docker compose ps`, `kubectl get pods`) and
`curl :9049/readyz`, and that the Prometheus job names are `port49d` and `port49-broker`.

**Don't:** read `port49_target_absent` as "port49d is down" before you check the scrape config: a wrong job
name fires it too ([monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/#scraping)).

#### Connections

**Do this:** for the two cap alerts, see [Shedding](https://blanketfish.github.io/port49/latest/operate/troubleshooting/#shedding). For `port49_unadmitted_source`, find the `unvalidated` records with
`unvalidated.diagnosis: unadmitted_source` in the [decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/): each
carries the address in `unvalidated.source`. Either that address belongs to a device the inventory does not
list, or a listed device now sources from another address (an unpinned `source-interface` that moved with an
uplink failover, a renumbered loopback, the wrong VRF). Pin the device's source (see the
[device reference configuration](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md))
or put the new address in the source of truth.

**Don't:** restart port49d to clear it: a restart resets every open connection and does not change the cap
([monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/#shedding)).

#### Keys and the issuing CA

**Do this:** for a retirement, read the decision log for the devices still on the key and move them to the
current one before `retire_after`. For a missing CA, read the `issuance:` lines in the broker's log, then:

- **Files missing:** copy `issuing-ca.pem` and `issuing-ca.key` from another broker, or from your backup if
  you run only one, into `broker.state_dir`, and restart the broker.
- **CA expired:** run `port49-broker rotate-issuer` twice, restarting every broker after each run
  ([key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#rotate-issuer)).
- **CA not valid yet:** check the broker's clock, then restart the broker.
- **Every broker lost the CA and no copy exists:** this is the one case for `forget-issuer`
  ([key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#the-issuing-ca)).

**Don't:** run `init-issuer` on a second broker (it makes a different CA), and don't run `forget-issuer`
while any copy of the CA exists (every certificate the old CA issued stops working). Don't take a `port49_key_version_devices` gauge that
fell after a restart as proof the devices moved: a restart blanks it. Don't restart to "apply" a changed key
file until it holds the key you intend.

#### Policy, mint and admin calls

**Do this:** for `port49_admin_touch_refused` (an admin command failed its security-key check) and
`port49_per_login_mfa_refused` (several MFA checks failed), read the `admin_touch` or
`per_login_mfa` records for the principal and ask the person; revoke if it was not them. For a policy ticket,
`port49 policy test` names the users whose sessions are limited this way. With a refused policy file, a process that was
already running keeps the previous policy, and a broker that has just started issues no tokens: fix the file or its
directory's mode.

**Don't:** restart port49d or a broker while `port49_policy_file_refused` is firing. port49d does not start on a file it
cannot load. But some checks run only on a reload, such as the one that stops a file refusing too many of your devices
at once: a restarted port49d loads that file, and those devices are refused. A restarted broker repeats that check
and issues no tokens, but it can load a file rejected for its `per_login_mfa` settings. Don't write off a touch refusal as a flaky key. Don't read `port49_policy_file_refused` as "the change
took effect".

#### Stores

**Do this:** run `port49d store-status`, then follow [a cut region at 3am](https://blanketfish.github.io/port49/latest/operate/stores/#a-cut-region-at-3am).
While a region cannot read the directory, revocations made elsewhere do not reach it: to remove someone's access
there now, remove their grants from the policy file that region loads, or stop its port49d. For
`port49_store_health_failures_close` the listeners reopen by themselves once the store answers. For
`port49_crypt_store_key_unknown` and `port49_crypt_context_open_failures`, compare `encryption.current` on every
port49 process before you change a key (a mis-set `PORT49_ENC_V1` is one cause).

**Don't:** restart port49d to clear a store alert: a process that restarts while it cannot reach the directory serves from a saved copy
only up to `session.staleness_ceiling`. Don't alert on or probe `/readyz` for store health. Don't point a new
key at an old store: give a new key a new id.

#### TLS (RFC 9887)

**Do this:** read the handshake alert's `outcome` and find its row in
[TLS: What you see at 3am](https://blanketfish.github.io/port49/latest/operate/tls/#what-you-see-at-3am). Replace the listener's certificate only for the two
server-certificate alerts.

**Don't:** switch devices to plain TCP as a workaround: a device speaks one transport, and the other
listener declines it.

#### Identity providers and restores

**Do this:** for `port49_redemption_restore_unjudged`, fix the store or the daemon role's read of
`meta/witness`; the log line carries the store's own error. Stop port49d only to make devices use their local login
at once, and first check that you have a working one: no port49 login works until you start it again. For a detected restore, follow [backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/).

**Don't:** expect a restart to clear the unjudged page: it clears when a read of `meta/witness` answers.
Don't skip re-issuing the revocations a restore lost.

#### Directory and password sign-in

**Do this:** for the refresh page, restore the directory servers before `session.staleness_ceiling` is reached: then every
session port49 could not check is denied `context_stale`. If you cannot restore them in time, there are two ways to
keep people working, and each has a cost:

- **Stop port49d,** so devices use their local accounts. First check that you have a working local login for them. No
  port49 login works until you start it again.
- **Set `session.staleness_ceiling: 0s` and restart port49d, one replica at a time.** Someone removed from the directory
  can then keep access, so undo it afterwards. With the memory store, a restart ends every session.

Do not use `0s` while `port49_store_directory_unreachable` is firing. If the directory store is a separate etcd, a
port49d that restarts then serves from a saved copy, and it closes its listeners once that copy is 4 hours old, even
with `0s`. One that was not restarted keeps its listeners open. With a single etcd, port49d closes its listeners while
etcd is down, and restarting it does not help. Do not restart port49d while `port49_policy_file_refused` or
`port49_inventory_persist_failed` is firing either: it may not start, or may start with the wrong policy or an older
device list.

For a lost enrollment store, restore the file or run
`port49 directory import` from the export ([backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/)). When the
broker's line names a check instead (an owner, a mode, a link, a size), fix what it names: after a restore
left `/var/lib/port49/enrollments.json` owned by uid 1000, it reads
`the file /var/lib/port49/enrollments.json: owner uid 1000, wants uid 999 or root - chown it`. The file is
`enrollments.json` in `broker.state_dir`, or beside `broker.revocations_file` when that is unset.

A burst of slow mints with `port49_directory_server_up` still 1 is a directory server that stopped answering
([The directory](https://blanketfish.github.io/port49/latest/admin/directory/#a-server-that-stops-answering)).

**Don't:** run `init-enrollments` to fix a lost store on an install that had enrolled people: it makes an
empty store, and everyone enrolls again. Restore the export instead. Don't use either of the two ways above as a
routine fix. Don't expect `port49 directory unlock` to clear a blocked address: it clears one person's count,
and the block on an address ends by itself.

#### Accounting and the decision log

**Do this:** for write failures, fix the sink (a full disk, a mode): decisions are not being recorded until
you do. The `stage` label of the spool alert says where records were discarded. For `foreign`, look for
break-glass and console logins: a local login during an outage is expected.

**Don't:** ignore the write-failure page: a decision that is not recorded cannot be reconstructed. Don't
treat `foreign` as a port49 bug before you check the device's local accounts
([monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/#accounting-is-delivered-at-least-once)).

#### Inventory

**Do this:** read the inventory service's log. The fleet keeps authenticating on the snapshot in force, and
no login is refused because of it. The exception is a process that has no snapshot yet
(`port49_inventory_snapshot_age_seconds` is NaN): port49d does not serve devices, and a broker issues no tokens, until it
gets one. port49-broker raises these alerts too, so check the `job` label before you pick a log. When a bundle is refused
for its signing key, find out who replaced the key. If nobody did, someone else may have signed that device list: do
not add the key to `inventory.service.verify_key_files`. For `port49_inventory_privilege_changes`, the `inventory_change` record names the
device: review it.

For the page `port49_inventory_address_moved`, an address left one device and landed on another in a single
swap or restart. Find the `inventory_change` record with `change.kind: address_moved`: `change.address` is the address,
`change.from` the device that held it and `change.to` the device that holds it now. Two separate edits, one that
removes the address and a later one that adds it elsewhere, do not raise this alert. On an RFC 8907
(`transport: tcp`) device whose key comes from a CIDR or attribute key group, the shared key admits the whole
range, so the move lets the new name's grants be used from hardware that held another's. Ask who edited the
source of truth; a real RMA or re-IP raises it too. For a crown-jewel device, use `transport: tls` or give the device its own
key by name, which a moved address does not reach.

**Don't:** restart port49d to refresh the inventory: the bundle in force keeps serving until a good one
arrives.

#### etcd

**Do this:** bring back a quorum. A member that stops answering costs up to 12 seconds; a lost quorum stops the store, and
port49d answers `store_unavailable` and then closes its listeners. For a full database, compact and
defragment as etcd's documentation describes, before it reaches its quota. For a slow disk, see
[monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/#disks).

**Don't:** restart every member at once. Don't leave etcd on a disk that cannot hold a WAL fsync p99 under
10 ms.
