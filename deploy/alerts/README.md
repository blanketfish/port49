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

There are two severities, in the `severity` label. Use it to decide who gets the alert.

- `page`: port49 is refusing devices or losing records now, or someone may be attacking it. Wake someone.
- `ticket`: nothing is lost yet, or it can wait for working hours.

**The rules need your Prometheus job names.** Three rules read Prometheus's own `up` series for
`job="port49d"` and `job="port49-broker"`: `port49_target_down`, `port49_target_absent` and
`port49_broker_target_absent`. The chart's PodMonitors (rendered with `prometheusRule.enabled`) set
those names. If you scrape another way, give the jobs those names or edit the rules. Without them,
`port49_target_absent` and `port49_broker_target_absent` fire, because Prometheus is then not watching port49.

Those two rules stay quiet as long as Prometheus scrapes any port49d or any broker. If one Prometheus
watches several port49 installs, add a namespace matcher to both expressions.

No alert names a device, because port49's metrics don't. To find out which devices are affected, read
the decision log. The labels in use are `instance`, `key_ref`, `version`, `server`, `issuer`, `outcome`,
`feed`, `pool`, `component` and `member`. `member` is the place of an etcd member in `etcd.endpoints`, counting
from 1, never its address. The two backup rules also carry the labels of the exporter they read: `namespace` and
`owner_name` (kube-state-metrics), or `name`, the unit's name (node_exporter).

<!-- --8<-- [end:intro] -->

## The rules

**Some thresholds depend on a port49 setting, and assume its default.** If you change one of these settings,
change the rule too: `close_after` (default 5), `broker.refresh_interval` (5m), `jwks_max_age` (24h),
`expiry_warning_fraction` (0.33) and `stale_after` (4h). The rules that depend on `hold_ttl` work
with any value it can have, so leave them alone.

**A lower setting can silence its alert:**

- With `close_after: 3`, the page on `port49_store_health_failures >= 5` never fires.
- With `jwks_max_age: 6h`, the 12h keys rule fires after tokens are already refused.

| Statement | Alert | Severity | for | Why this threshold |
|---|---|---|---|---|
| A port49d or broker that is down raises no alarm of its own, because every other rule reads series it no longer exports | `port49_target_down` | page | 2m | A restart takes less than two minutes. |
| A port49d target Prometheus is not scraping at all has no `up` series, so `== 0` never matches | `port49_target_absent` | page | 5m | A rollout takes less than five minutes. `port49_target_down` can't see this case: on Kubernetes, Prometheus forgets a target when its pod is gone, so there is nothing left for `up == 0` to match. |
| The same for the broker: no `up` series for `port49-broker` at all | `port49_broker_target_absent` | ticket | 10m | A ticket, because tokens already issued still work. Ten minutes is longer than a rollout. |
| Connections reset at accept because the global connection cap is full: `port49_connections_shed_total{reason="global_cap"}` increasing | `port49_global_cap_shedding` | page | none | Every connection counted here is a device that was turned away, so one is enough. |
| Connections from a source address not in the inventory: `increase(port49_unvalidated_packets_total{diagnosis="unadmitted_source"}[10m]) > 0` | `port49_unadmitted_source` | ticket | none | One is enough, because it may be a device whose source address changed: no source interface is set, an uplink failed over, a loopback has a new address, or it uses the wrong VRF. Its token logins fail, and only its local login works. |
| A warning before shedding starts: `port49_connections` near the cap | `port49_connections_near_cap` | ticket | 10m | Ten minutes at 80% is more than a short burst. `port49_global_cap_shedding` pages when the limit is reached. |
| A key version's secret file that changed or cannot be read: `port49_key_secret_files_changed > 0` for 10m | `port49_key_secret_files_changed` | ticket | 10m | A file can differ for a few minutes while you roll out a change. After ten minutes, something was probably forgotten. |
| A broker set to issue certificates that has no usable issuing CA, or whose CA has expired: `port49_issuing_ca_cert_expiry_timestamp_seconds <= time()` while `broker.identity.issuance` is configured | `port49_issuing_ca_missing` | page | 5m | A rollout takes less than five minutes, and this does not fix itself. The metric is 0 when no CA is loaded and the CA's expiry time otherwise, so the rule covers a missing CA and an expired one. What to do for a missing or expired CA is under [Keys and the issuing CA](https://blanketfish.github.io/port49/latest/reference/alerts/#keys-and-the-issuing-ca). |
| The issuing CA expires within 90 days | `port49_issuing_ca_expiring` | ticket | none | Ninety days leaves time to plan the change of CA. A missing CA raises `port49_issuing_ca_missing` instead. |
| A key version that devices still present nears its `retire_after`: the first step of an alarm whose severity rises as the date approaches | `port49_key_retirement_within_7d` | ticket | none | A week leaves time to change the key on the devices that are left. |
| The same key version within a day of its `retire_after`, or past it: the alarm's last step | `port49_key_retirement_within_1d` | page | none | A day is the last chance to change the devices that are left. Once `retire_after` has passed, port49 already refuses them. |
| An admin call refused its hardware-key touch proof: `port49_admin_touch_total{outcome="refused"}` | `port49_admin_touch_refused` | page | none | Someone may have an admin's login but not their security key, so one is enough to ask about. |
| A policy in force with users whose grants port49 cannot express exactly on a device platform, so their sessions there may run only the commands port49 could express: `port49_policy_role_sets_restricted` > 0 | `port49_policy_role_sets_restricted` | ticket | none | It stays until someone changes the policy, so it is a ticket for whoever writes it. |
| A policy in force that gives no person or group the right to end another person's access: `port49_policy_no_admin == 1` for 5m | `port49_policy_no_admin` | ticket | 5m | Logins still work. It stays until someone gives a person or group `revoke_others`, so it is a ticket. |
| A policy file on disk that is refused or will not settle: `port49_policy_file_refused == 1` | `port49_policy_file_refused` | ticket | 5m | While you edit the file, it may be wrong for a few seconds. After five minutes, the file is probably wrong. |
| A policy swap or grant expiry that has not yet reached every live login context: 1 from the change until its settle pass | `port49_policy_refresh_pending` | ticket | 2m | It normally takes seconds to reach every open session. |
| A broker serving a policy bundle other than the one the broker running the store's upkeep holds: `port49_policy_matches_upkeep_broker` 0 for longer than twice `policy_watch_interval` | `port49_policy_bundle_mismatch` | ticket | 5m | Every process normally loads a new policy within five minutes. Raise the time if you raise `policy_watch_interval` or `policy_watch_interval`. |
| A broker that mints nothing: `port49_broker_minting_paused` at 1 for a minute | `port49_broker_minting_paused` | ticket | 1m | A broker issues no tokens for a short time after a start or a policy change. More than a minute is a fault. A ticket, because the other brokers still issue tokens. |
| A process that cannot read the directory store: `port49_store_directory_reachable == 0` for 1m | `port49_store_directory_unreachable` | page | 1m | A region that can't reach the directory store still lets people log in, with the revocations it last saw. One minute is longer than a short network fault. |
| A process whose copy of the directory store is unconfirmed for over a minute: `time() - port49_store_directory_confirmed_timestamp_seconds > 60` | `port49_store_directory_stale` | ticket | 1m | Normally the copy is confirmed again well within a minute. The rule skips a process that has never confirmed it; `port49_store_directory_unreachable` and `port49_store_feed_down` cover that. |
| Back-channel logouts accepted but not yet in the directory store: `port49_store_logouts_pending > 0` for 5m | `port49_store_logouts_pending` | ticket | 5m | Five minutes is longer than a short network fault. |
| The marks feed down, so revocation marks written elsewhere do not arrive: `port49_store_feed_up{feed="revocations"} == 0` | `port49_store_revocations_feed_down` | page | 1m | A page, because new revocations don't arrive. port49 normally reconnects within a minute. |
| A store feed other than marks down: `port49_store_feed_up{feed}` 0 for longer than `hold_ttl` | `port49_store_feed_down` | ticket | 1m | A minute is four times the 15s `hold_ttl` default, and `hold_ttl` can't be longer than that. It covers every feed except `marks`, which has its own page. |
| Both watch connections for one set of records on one etcd member: `port49_store_feed_legs_colocated` at 1 for 10m | `port49_store_feed_legs_colocated` | ticket | 10m | port49 tries at least every 30 seconds to move one connection to another member. After ten minutes, it probably can't reach another one. With a single etcd endpoint this alert never fires. |
| port49 has stopped sending one kind of request to the store for a short while, so those calls fail at once | `port49_store_circuit_open` | ticket | 1m | A short pause is normal while etcd recovers. What fails depends on the `component` and `pool` labels. On port49d (`port49d`), `token` and `context` mean logins and commands; port49d closes its listeners after `hold_ttl` (the 15s `hold_ttl` default), so this alert comes after that, not before. `bulk` means only scans of many records, and logins still work. On a broker (`broker`), new tokens, refreshes and revocations fail, and nothing closes. `broker_enrollments` means password sign-in and enrollment fail. |
| Live login contexts found missing from the index: any increase of `port49_contexts_reindexed_total` | `port49_contexts_reindexed` | ticket | none | port49 never removes these records while a session is open, so one is enough. |
| A login context that could not be re-indexed or judged: any increase of `port49_contexts_reindex_failures_total` | `port49_contexts_reindex_failures` | ticket | none | Each one is a session that a revocation may not find. With a wrong encryption key it happens again on every pass. |
| etcd's roles refusing port49's store calls: any increase of `port49_store_calls_total{outcome="refused"}` | `port49_store_calls_refused` | page | none | Trying again does not help when etcd refuses a user, so one is enough. |
| No broker replica running the store's upkeep: the sum of `port49_store_upkeep_held` over port49-broker's replicas 0 for twice `hold_ttl` | `port49_store_upkeep_stopped` | ticket | 2m | If one broker stops, another takes over within `hold_ttl`, which is at most one minute. The second half of the expression covers the case where every broker is gone and no metric is left; it fires for a day after that, then stops. With the memory store, the alert never fires. |
| A store client certificate within 30 days of expiry | `port49_store_client_cert_expiring` | ticket | none | Thirty days leaves time to renew the certificate. port49 uses the new files within two minutes. |
| The store's current encryption key is one this port49d or port49-broker does not hold, at its start or changed while it runs: `port49_crypt_store_key_unknown` at 1 | `port49_crypt_store_key_unknown` | page | none | Sessions saved under the missing key are being refused. A key rotation done in order never raises it, and a store that does not answer leaves it as it was. A cleared page does not mean every session works. On port49d it clears by itself once the store's key is again one it holds, but sessions saved under the other key stay refused, and their users log in again. A broker that took over the store's upkeep without the key stays at 1 until that broker restarts; it may not be the one whose key was wrong. If one process already encrypts with a new key that the others don't have, this page comes only when a broker with that key takes over; `port49_crypt_context_open_failures` fires before that. |
| An open session's record that would not decrypt: any increase of `port49_crypt_open_failures_total{record="context"}` | `port49_crypt_context_open_failures` | ticket | none | A ticket, because one changed record is enough to raise it. Sessions encrypted with a key that was removed too early also raise it, until they end. If another process encrypts with a key this one does not have, it keeps firing as people use those sessions, and it is the only alert until a broker with that key takes over the store's upkeep. |
| A stored token that would not decrypt: any increase of `port49_crypt_open_failures_total{record="token"}` | `port49_crypt_token_open_failures` | ticket | none | Nothing else tells you: port49 skips the token without an error. |
| A record tying a principal to its directory entry that opens under neither encryption key: `port49_directory_entries_unreadable` above 0 on the replica running the store's upkeep | `port49_directory_entries_unreadable` | ticket | none | Each record locks out one person or workload until someone fixes it, so one is enough. The rule looks only at the broker that runs the store's upkeep (`port49_store_upkeep_held == 1`), because the others may show an old value. |
| A revocation of a kind this port49 does not know, so it does not act on it: `port49_revocations_in_force{by="unknown"}` above 0 | `port49_revocations_unknown_kind` | ticket | none | A newer port49 wrote it, or it predates a rename. It locks nobody out, so someone must end the access again. One is enough. |
| A feed whose watch was compacted and rescanned the store: any increase of `port49_store_feed_rescans_total` | `port49_store_feed_rescans` | ticket | none | It means etcd had already discarded (compacted) changes that port49 had not read. If it repeats, port49 is too slow to keep up. |
| The ledger record kept by the broker running the store's upkeep is behind: `port49_session_changes_unsaved` above 0 for a minute | `port49_session_changes_unsaved` | ticket | 1m | A write normally takes well under a second, so after a minute port49 probably can't write it. |
| The ledger keeper in the broker running the store's upkeep, running with its watch on contexts stopped: `port49_session_changes_behind` at 1 | `port49_session_changes_behind` | ticket | 1m | port49 normally reconnects within a minute. |
| port49d closing its TACACS+ listeners after its store health checks fail: `port49_store_health_failures >= <close_after>` | `port49_store_health_failures_close` | page | none | 5 is the default of `close_after`; if you set another, use yours. A lower number would page for a single failed check, which happens while etcd defragments. The page stays until the listeners open again. |
| etcd answering port49d's reads and taking no writes (full, corrupt, a role that may not write or may not read what every login reads, or hanging writes): `port49_store_writable == 0` | `port49_store_refuses_writes` | page | 30s | port49d asks every 10 seconds, so one question that got no answer in time reads 0 for 10 seconds, and 30s skips that with a scrape interval of 15 seconds or less. A full etcd closes the listeners at the first refused question, so do not wait longer. The page stays until the listeners open again. |
| port49d's etcd role refused a read that only some logins or commands need (ip/, is/, ic/, b/): `port49_store_grants_missing > 0` | `port49_store_grants_missing` | ticket | 5m | A ticket, not a page: logins still work and port49d keeps its listeners open. Five minutes lets someone finish editing the role. Fix it before port49d next restarts, because it will not start with a grant missing. If your automation logs in with certificate-based tokens, treat it as urgent: each such job fails every login after its first. |
| Store health checks failing often, short of closing the listeners: `increase(port49_store_health_checks_total{outcome="fail"}[10m])` above a threshold the operator picks | `port49_store_health_check_failing` | ticket | none | port49d checks once a second by default, so 60 is a tenth of the checks in ten minutes. In our lab, an etcd member that was defragmenting failed 4 to 7 checks of 18. Choose a number that suits your etcd. |
| Commands answered from login contexts the store did not confirm: any increase of `port49_context_cache_lookups_total{outcome="stale"}` | `port49_context_cache_stale` | ticket | none | Each one is a command that port49d decided from a copy it could not confirm with the store. |
| TLS listener handshakes failing, by outcome: `rate(port49_tls_handshakes_total{outcome!~"ok\|resumed"}[5m])` | `port49_tls_handshake_failures` | ticket | 5m | A port scanner causes a failure now and then. Five minutes of failures is more likely a device or a certificate. |
| A device certificate whose renewal is late: `port49_tls_device_certificate_lifetime_left_ratio < 0.33` | `port49_tls_device_certificate_renewal_late` | ticket | none | 0.33 is the default of `expiry_warning_fraction`: the last third of the certificate's life. A fixed number of days would always fire for short-lived certificates. |
| The TLS listener's certificate, its renewal late: `port49_tls_server_certificate_lifetime_left_ratio < 0.33` | `port49_tls_server_certificate_renewal_late` | ticket | none | The last third of the certificate's life, as for device certificates. |
| The TLS listener's certificate expired: `port49_tls_server_certificate_lifetime_left_ratio < 0` pages | `port49_tls_server_certificate_expired` | page | none | Below 0, the certificate has expired. |
| The TLS listener unable to establish a certificate's revocation status: `increase(port49_cert_status_unavailable_total{component="tls_listener"}[10m]) > 0` while TLS devices are admitted | `port49_tls_cert_status_unavailable` | ticket | none | Each one is a TLS connection port49d could not fully check. Without devices on TLS, the number never changes. |
| A CRL the TLS listener relies on within an hour of its next update, or past it: `time() - port49_crl_next_update_timestamp_seconds{component="tls_listener"} > -3600` | `port49_crl_next_update_passed` | ticket | none | An hour leaves time to fix a failed download before the list is out of date. |
| A sync that changed a device's transport: `increase(port49_inventory_changes_total{kind="transport_changed"}[1h]) > 0` | `port49_inventory_transport_changed` | ticket | none | Nothing else tells you when a device is moved from TLS back to plain TCP. |
| An OIDC provider outage that keeps its keys from being fetched: `time() - port49_oidc_keys_last_success_timestamp_seconds > jwks_max_age / 2 or absent(...)`, with a `for:` of a few minutes | `port49_oidc_keys_stale` | ticket | 5m | 12 hours is half the default of `jwks_max_age` (24h). At the full time, port49 refuses every token from that issuer. If you set another `jwks_max_age`, use half of yours. |
| OIDC back-channel logouts not fully applied: logouts `store_error\|partial` | `port49_oidc_logouts_failing` | ticket | none | Each one is a logout that port49 could not carry out completely. |
| A port49d that cannot tell whether its store was restored: `port49_redemption_restore_unjudged` at 1 | `port49_redemption_restore_unjudged` | page | 2m | A page, because port49d refuses every token login meanwhile. Within about a minute it closes its listeners, and until then IOS XE and Junos under `tacplus` alone don't try the local login. A short fault clears in seconds. After two minutes, the store or port49d's etcd role needs fixing. |
| A broker's clock runs ahead of a port49d's: `port49_token_minted_ahead_total` increasing | `port49_token_clock_skew` | ticket | none | The broker writes a token's times by its own clock, and port49d reads them by its own. Any difference makes every token last longer or shorter by that much. |
| A session store restored from a snapshot: `port49_store_restore_detected_timestamp_seconds` above 0 | `port49_store_restore_detected` | ticket | none | It fires for a day after port49d finds that its store was restored. Revocations made after the snapshot are lost until you follow the steps in [backup and restore](https://blanketfish.github.io/port49/latest/install/backups/#what-to-back-up). |
| Bearer tokens refused because their issuer's keys are unavailable: tokens `unavailable` | `port49_oidc_tokens_unavailable` | ticket | none | Each one is someone who could not sign in because the broker has no usable keys from the identity provider. |
| Certificate requests refused because the security key's proof does not trace to the broker's roots: `sum(increase(port49_issue_touch_total{outcome="refused",why=~"touch_slot_chain\|sign_in_slot_chain"}[1h])) >= 3` | `port49_issue_touch_attestation_refused` | ticket | none | Only where `require_hardware_key_touch` is on. Most likely something other than `port49 login` is sending requests, or someone is trying a key that is not a YubiKey: `port49 login` itself stops a person whose key is newer than the roots, before it sends anything. Anyone who can reach the broker can cause it, because a password sign-in's key is checked before the name and password. |
| Workload certificates presented with their renewal late: `increase(port49_workload_certificates_renewal_late_total[1h]) > 0`, summed over replicas | `port49_workload_certificates_renewal_late` | ticket | none | Each broker counts a certificate once in 24 hours, so any increase is a certificate that is late for renewal. |
| No scheduled directory refresh completed for three intervals: `time() - port49_directory_refresh_last_complete_timestamp_seconds > 3 × refresh_interval` | `port49_directory_refresh_stale` | ticket | 15m | 300 seconds is the default of `broker.refresh_interval` (5m). If you set another, use yours. Three missed refreshes are more than bad luck. The 15 minutes leave time for another broker to take over and finish its first refresh. [Notes](#notes) explains the rest of the expression. |
| No directory refresh completed for half of `session.stale_after`: `time() - port49_directory_refresh_last_complete_timestamp_seconds > session.stale_after / 2` | `port49_directory_refresh_stale_soon` | page | 15m | 7200 seconds is half the default of `session.stale_after` (4h). If you set another, use half of yours. A page, because at the full time port49 denies every session it could not re-check. If you cannot fix it in time, read [Directory and password sign-in](https://blanketfish.github.io/port49/latest/reference/alerts/#directory-and-password-sign-in) before you stop or restart port49d. |
| Directory lookups that match more than one principal: `port49_directory_lookups_total{outcome="ambiguous"}` increasing | `port49_directory_lookups_ambiguous` | ticket | none | Each one is someone who was refused because two directory entries match them. |
| A directory server that failed or refused port49's login: `port49_directory_server_up == 0` for a while | `port49_directory_server_down` | ticket | 10m | A ticket, because the broker uses your other directory servers meanwhile. A refused login also counts, also while an open connection still answers. |
| Group names that two directory groups share: `port49_directory_group_names_ambiguous > 0` | `port49_directory_group_names_ambiguous` | ticket | 5m | Grants that name one of these groups give nobody access, and a deny that names one may not apply, so one is enough. The metric covers the last hour. |
| Nested-group lookups cut at a limit: `increase(port49_directory_walks_truncated_total[1h]) > 0` | `port49_directory_walks_truncated` | ticket | none | A healthy install never cuts a walk, and a low `max_depth` set on purpose keeps the alert on. Each one is someone whose deeper groups were not checked, so a deny or limit given through them is missing. |
| The broker's password enrollment store lost or never reached: `port49_directory_enrollment_store_ok == 0 or absent()` | `port49_directory_enrollment_store_lost` | page | 2m | A page, because nobody can sign in with a password meanwhile. The second half of the expression covers a broker that has never reached the store. A broker without password sign-in never raises it. |
| An accounting spool dropping records | `port49_accounting_spool_drops` | page | none | The records show what people did on your devices, so one missing is too many. The `stage` label says what happened. `offer_refused`: the device was told, and may send the record again. `drain_unparseable` and `drain_set_aside`: the device was told the record was saved, but it is missing from the log. |
| Decision log writes that returned an error, or records dropped because the queue was full: the log must be complete, never sampled | `port49_decision_log_write_failures` | page | none | The log must be complete, so one failed write is too many. A record that only waits for a slow reader is not counted here; `port49_decision_log_stalled` covers that. |
| A decision log whose reader is stuck or slow: `port49_decision_log_oldest_unwritten_seconds > 60` | `port49_decision_log_stalled` | page | 2m | Devices and people are still answered and the records wait in a queue that is bounded, in order. A crash or a power cut loses what is queued, and a full queue drops records. A pause of a few seconds never reaches 60. |
| An inventory sync that failed: the service retains the previous bundle and alarms | `port49_inventory_sync_failing` | ticket | 10m | The service tries again every five minutes, so a short fault clears within ten minutes. |
| An inventory sync that was refused: the service keeps the last good snapshot and alarms | `port49_inventory_sync_refused` | ticket | 10m | The service reads the sources again every five minutes, so a refusal from an edit that was still under way clears within ten minutes. One cause is a change that leaves many devices that nobody can log in to: the log line says `nobody could log in to`, and the fix is the devices' platform or attributes in the source. |
| Devices that wait for approval: removed ones over the limit, or ones with another key, transport or address: `port49_inventory_devices_held > 0` | `port49_inventory_changes_held` | ticket | 10m | The devices go on working, so it can wait for working hours. An edit undone at once clears within ten minutes. |
| Old addresses of held devices that the source of truth gives to another device now: `port49_inventory_held_addresses_claimed > 0` | `port49_inventory_held_address_claimed` | page | none | A page, because port49 takes the other device for the held one until someone approves or undoes the change. A swap of two devices doesn't raise it, unless a change is held already. |
| An inventory document port49d refused: the fleet keeps the last good snapshot and alarms | `port49_inventory_bundle_refused` | ticket | 5m | A ticket, because port49 keeps using the inventory it has. A rollout takes less than five minutes. The refusal can also be for many devices that nobody can log in to, and it names them. |
| An `inventory_file` port49d refused, or one that keeps changing | `port49_inventory_file_refused` | ticket | 5m | A ticket, because port49 keeps using the inventory it has. An edit still under way is done within five minutes. |
| Devices that got another key, transport or address without anyone's leave, at a start or because a change was undone: `port49_connection_changes_unconfirmed > 0` | `port49_connection_changes_unconfirmed` | ticket | 5m | port49d checks no limit at a start or for an undo, so this is how you hear of it. Change it to a page if a failed login there is urgent for you. |
| A start that had to take a file port49d had refused: `port49_start_took_refused_file == 1` | `port49_start_took_refused_file` | ticket | 5m | It is rare: the saved copy must be missing or unusable too. Read the log soon, because the refused change is in force. |
| A start that took an inventory from the service and compared it with nothing: `port49_start_took_unchecked_inventory == 1` | `port49_start_took_unchecked_inventory` | ticket | none | The next start ends the alert and not the problem, so it fires at once. It is rare: the saved inventory of the last run must be missing or unusable. A first installation never raises it. |
| The inventory service's own certificate expires within 30 days: `port49_inventory_server_cert_expiry_timestamp_seconds - time() < 30 * 86400` | `port49_inventory_server_cert_expiring` | ticket | 1h | Thirty days leaves time to renew it. cert-manager renews a 90-day certificate at that moment, and the hour keeps that from opening a ticket. Nothing needs a restart. |
| The inventory mirror behind the published bundle | `port49_inventory_mirror_behind` | ticket | 10m | Writing the copy takes seconds, so after ten minutes the write is failing. |
| The inventory document in force not written to the state directory | `port49_inventory_persist_failed` | ticket | 5m | After five minutes, the directory is probably full or can't be written. |
| A stale inventory snapshot: `port49_inventory_snapshot_age_seconds` raises an alarm and never refuses a login | `port49_inventory_snapshot_stale` | ticket | 5m | 86400 seconds is a day. Set it to a few times your sync interval. The second half of the expression catches a process that has no inventory yet, whose value is NaN. |
| Accounting for sessions port49 never saw begin: the `foreign` series, not rate-limited, because a burst of `foreign` is itself the signal | `port49_accounting_foreign` | page | none | A page, because someone may be on a device without having logged in through port49. One record is enough. |
| Admitted devices served with the generic platform settings: `port49_devices_generic_platform`, naming no device | `port49_devices_generic_platform` | ticket | 5m | It stays until someone fixes the inventory or the policy, so it is a ticket. port49d's log lists the platforms at start. |
| An inventory bundle built against a policy other than port49d's: the hash mismatch is logged and alarmed | `port49_inventory_policy_mismatch` | ticket | 5m | A new policy normally reaches both within five minutes. |
| A login context a policy refresh could not carry onto the policy in force: counted `failed` in `port49_context_refreshes_total` | `port49_context_refreshes_failed` | ticket | none | Each one is a session that was ended or still has an older policy. |
| Source-of-truth edits that move privilege: `increase(port49_inventory_changes_total{kind}[1h]) > 0 or (port49_inventory_changes_total{kind} > 0 and on(instance, job) (time() - process_start_time_seconds) < 3600)`, over the same kinds | `port49_inventory_privilege_changes` | ticket | none | One change is enough to review. A new device doesn't raise it, because adding devices is normal work, unless another device had its address in the last 30 days. A device that was removed and comes back within 30 days is compared with its old record. A change of transport has its own alert. A change made while port49 was restarting is also seen, by every process that had saved its earlier inventory ([File or NetBox?](https://blanketfish.github.io/port49/latest/install/devices/#who-may-write-the-inventory)); a first start is not. |
| An address moved from one device to another in one swap or one restart: `increase(port49_inventory_changes_total{kind="address_moved"}[15m]) > 0 or (port49_inventory_changes_total{kind="address_moved"} > 0 and on(instance, job) (time() - process_start_time_seconds) < 900)` | `port49_inventory_address_moved` | page | none | A page, because the hardware at that address now gets another device's access, if the two share a key. Adding a new device at a new address does not raise it. The same change usually raises `port49_inventory_privilege_changes` too. A move made in two steps, where the address is removed in one change and added to a new device in a later one, raises the ticket `port49_inventory_privilege_changes` instead. A change made while port49 was restarting is seen by every process that had saved its earlier inventory ([File or NetBox?](https://blanketfish.github.io/port49/latest/install/devices/#who-may-write-the-inventory)); a first start is not. |
| Devices left out, because the source's token can't see a field of theirs or port49 couldn't check: `port49_inventory_devices_hidden > 0` | `port49_inventory_devices_hidden` | ticket | 10m | Only logins on these devices fail, and usually they are new. A permission that someone is still setting, or a check that failed once, clears within ten minutes. |
| A device port49 served that lost its address or was left out: `increase(port49_inventory_served_devices_lost_total[1h]) > 0`, or any count in a service started within the hour | `port49_inventory_served_device_lost` | ticket | none | One is enough, because logins through port49 worked on that device and now fail. A new device without an address never raises it, so a rack of PDUs stays quiet. When too many devices are lost at once, the sync is refused instead (`port49_inventory_sync_refused`). |
| A run of per-login MFA proofs that did not verify: `per_login_mfa_refused`, alerted on its own, because a run of them is someone trying another token or another person's sign-in | `port49_per_login_mfa_refused` | page | none | One or two failures are usually a mistake. More than two in ten minutes may be someone trying another person's key or sign-in. |
| Password sign-ins being throttled: a rise of `throttled` | `port49_sign_ins_throttled` | ticket | none | port49 blocks sign-ins only after several failures (`rate_limits`). Either someone is guessing passwords, or a script uses an old one. |
| Password sign-ins refused because the enrollment store is lost: any `enrollment_store_lost` | `port49_sign_ins_enrollment_store_lost` | page | none | Each one is someone who could not sign in. `port49_directory_enrollment_store_lost` covers the same fault when nobody is signing in. |
| The newest run of a backup CronJob failed and no later run succeeded: `kube_job_status_failed > 0` on a Job whose start is later than `kube_cronjob_status_last_successful_time`, for CronJobs named `*etcd-snapshot` or `*enrollments-export`. Needs kube-state-metrics | `port49_backup_job_failed` | ticket | none | A failed Job stays in the cluster until the next failure replaces it, so the rule compares it with the CronJob's last success and clears itself at the next good run. It does not see a CronJob that is suspended or that never creates a Job. Match your own CronJob names in the expression, if you named them otherwise. |
| A backup unit in the failed state: `node_systemd_unit_state{name=~"port49-(etcd-snapshot|enrollments-export)\.service", state="failed"} == 1`. Needs node_exporter with `--collector.systemd` | `port49_backup_unit_failed` | ticket | none | A unit stays failed until a later run succeeds, so the alert follows the next good backup by itself. It does not see a timer that is disabled or a host that is off. An `OnFailure=` unit would also miss both, and needs a mail or webhook path that port49 can't provide for you. Match the unit names in the expression, if you renamed them. |
| A CRL the broker uses expires within an hour, or has expired: `time() - port49_crl_next_update_timestamp_seconds{component="broker"} > -3600`. The same check as `port49_crl_next_update_passed`, for the broker's own lists | `port49_broker_crl_next_update_passed` | ticket | none | An hour is time to fetch a new list. A list that cannot be fetched also ends here once its next update passes, so this covers an unreachable CRL server as well as an expired list. A broker with no CRL configured exports no series, and the rule stays quiet. |
| The broker could not establish a certificate's status: `increase(port49_cert_status_unavailable_total{component="broker"}[10m]) > 0`. The same check as `port49_tls_cert_status_unavailable`, for the broker | `port49_broker_cert_status_unavailable` | ticket | none | One is enough: with the default `refuse` it is someone who was turned away, and with `allow` it is a certificate let in unchecked. It also counts each question to the CA's OCSP responder about a certificate with an open session that the responder did not answer (down, slow, wrong or stale), so it can fire at night. That session is not ended. A responder that answers "unknown" is an answer, and is not counted. |
| Some certificate with an open session was not asked about at the CA's OCSP responder for an hour, or for three times the interval if that is longer: `time() - port49_cert_status_recheck_oldest_asked_timestamp_seconds > max(3600, 3 * port49_cert_status_recheck_interval_seconds)`, as long as some broker has a series | `port49_broker_cert_status_recheck_stale` | ticket | 15m | The runner's pass asks every `broker.certificate_status.refresh_interval` (10 minutes by default) and the gauge is the oldest time any certificate in use was asked about, whether or not the responder answered. A responder that is down keeps the gauge fresh, because it is still asked once in a while; `port49_broker_cert_status_unavailable` is its alert, and this one means the re-check itself has stopped. A pass ends at the interval, and the next continues with the certificates that have waited longest; port49 asks at most 10 a second, so with 20,000 certificates in use each is asked about every 35 minutes or so, and no setting has to change. The counter above cannot show a pass that never runs: it stays at 0 and looks healthy. `port49_cert_status_recheck_interval_seconds` carries `refresh_interval`, so a longer interval (up to 24 hours) does not make the alert fire between passes. The gauge starts at the loop's start, so it ages when no pass runs. The rule reads the newest value of any broker, and not a process that started under that long ago, as `port49_directory_refresh_stale` does. With several regions in one Prometheus the newest value of any region counts, so a healthy region hides one that has stopped; the series have no region label. Keep one Prometheus, or a rule with your own label, per region that you want told apart. Absent where no OCSP responder is configured. While it fires, a revocation at the CA ends a session only when its owner next asks for a token or runs `port49 refresh`, or at its end: run `port49 revoke --cert` for one that matters. |
| An etcd member's certificate, as this process saw it, expires within 30 days: `port49_store_member_cert_expiry_timestamp_seconds - time() < 30 * 86400` | `port49_store_member_cert_expiring` | ticket | none | The same 30 days as `port49_store_client_cert_expiring`. The value is read again every hour, so it clears within an hour of the renewal. A member that is down keeps its last date. Only members that answered have a series. |
| The first CA above etcd's member certificates expires within 90 days: `port49_store_ca_cert_expiry_timestamp_seconds - time() < 90 * 86400` | `port49_store_ca_cert_expiring` | ticket | none | Ninety days, as for `port49_issuing_ca_expiring`: replacing a CA touches every etcd member and every port49 process, so it needs time. The value is read when the process connects to etcd, so it clears after a restart. |
| The broker's HTTPS certificate expires within 30 days: `port49_broker_server_cert_expiry_timestamp_seconds - time() < 30 * 86400` | `port49_broker_tls_certificate_expiring` | ticket | none | A month is time to renew. The broker reads the files again each minute, so the alert clears within two minutes of the renewal. |
| A password or certificate file was changed and port49 doesn't use the new one: `port49_changed_file_not_in_use == 1` | `port49_changed_file_not_in_use` | ticket | 10m | port49 goes on with the old file, so logins work meanwhile. The `file` label says which: `broker_https`, `store_client`, `directory_store_client` or `directory_login`. Don't restart before the right file is in place: a restart reads this file. The one exception is a log line that says port49 doesn't trust the CA of etcd's own certificate: put that CA in `ca_file` and restart, since `ca_file` is read only at the start. |
| A CA that port49 trusts ends within 90 days: `port49_trusted_ca_expiry_timestamp_seconds - time() < 90 * 86400` | `port49_trusted_ca_expiring` | ticket | 1h | The `trusted_for` label says whose certificates: `people`, `scripts` or `tls_devices`. The CAs for people and scripts are read only at the start: put the new CA in the file and restart. The CAs for TLS devices are read again at SIGHUP. |
| The certificate that port49 signs in to the directory with expires within 30 days: `port49_directory_client_cert_expiry_timestamp_seconds - time() < 30 * 86400` | `port49_directory_client_cert_expiring` | ticket | 1h | Only for the `external` bind. The same 30 days as `port49_store_client_cert_expiring`. |
| An etcd member with no leader: `etcd_server_has_leader == 0` | `etcd_no_leader` | page | 1m | etcd normally elects a new leader within seconds. |
| An etcd database nearly at its quota: `etcd_mvcc_db_total_size_in_bytes / etcd_server_quota_backend_bytes > 0.8` | `etcd_db_nearly_full` | ticket | 10m | At 80% there is still time to compact and defragment. At 100%, etcd refuses writes. |
| etcd changing leader too often: `increase(etcd_server_leader_changes_seen_total[1h]) > 3` | `etcd_leader_changes` | ticket | none | The leader changes now and then, for example when you restart members. Four times in an hour is a fault. |
| An etcd disk too slow, by port49's own threshold: p99 of `etcd_disk_wal_fsync_duration_seconds` over 10 ms, or of `etcd_disk_backend_commit_duration_seconds` over 25 ms | `etcd_disk_slow` | ticket | 10m | etcd's own advice is a WAL fsync p99 under 10 ms. A drive that stalls makes calls to etcd take longer than port49 waits (500 ms by default). In our load tests, etcd logged 7974 to 9244 slow operations on one consumer SSD, and at most 74 on a cloud SSD ([consumer SSD](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-beehive.md), [cloud SSD](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-p49-gce-n2s16.us-central1-a.c.port49.internal.md)). A compaction is over within ten minutes. |
| An accounting spool disk too slow, by port49's own threshold: p99 of `port49_accounting_spool_sync_seconds` over 10 ms for 10m | `port49_accounting_spool_disk_slow` | ticket | 10m | port49d answers a device's accounting record only after it is on disk, so a slow disk slows every answer. In our load tests at 170 records a second, the slowest 1% of answers took 152 ms or more on one consumer SSD, and 3.67 ms or more on a cloud SSD ([consumer SSD](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-beehive.md), [cloud SSD](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-p49-gce-n2s16.us-central1-a.c.port49.internal.md)). |

## Notes

**The `component` label.** `port49_cert_status_checks_total`, `port49_crl_loads_total`,
`port49_crl_next_update_timestamp_seconds` and `port49_cert_status_unavailable_total` carry
`component` (`broker`, `tls_listener`), and the store metrics carry `component` and `pool`. If you write
a rule that divides or compares two of these metrics, add them up first with `sum by (...)`, or match them
with `ignoring(component)`. Otherwise the two sides don't match.

**When an etcd member stops answering, port49 can wait up to 12 seconds for it.** port49 notices a dead
connection after 10 seconds, plus a 2 second timeout. Until then, new revocations and some writes can
stall. The store rules that have a `for:` wait longer than that, so that one lost member does not raise them.

**No alert can warn you before port49d closes its listeners.** At the defaults it closes them 5 seconds
after the first failed store check, and Prometheus scrapes less often than that.
`port49_store_health_failures_close` pages once they are closed, and stays until they open again.

**Some metrics exist only when you use the feature.** With the memory store, which is the default, these don't
exist, and their alerts never fire: `port49_store_directory_reachable`,
`port49_store_directory_confirmed_timestamp_seconds`, `port49_store_upkeep_held` and
`port49_directory_refresh_last_complete_timestamp_seconds`. For the issuing CA and for password sign-in,
`port49_issuing_ca_configured` and `port49_directory_password_configured` say whether to expect the others.

**Why some expressions are longer than you may expect.**

- `port49_oidc_keys_stale` has no `absent()`. The metric starts at 0 for every issuer in your config, so an
  issuer whose keys were never fetched already fires. Without OIDC, `absent()` would always fire.
- `port49_directory_enrollment_store_lost` has a second half, because the metric is missing until the store
  first answers. A broker that never reached the store must fire too.
- `port49_issuing_ca_expiring` skips a value of 0, which means no CA is loaded. `port49_issuing_ca_missing`
  covers that.
- `port49_store_directory_stale` skips a value of 0, which means the process has not confirmed its copy yet.
  `port49_store_directory_unreachable` and `port49_store_feed_down` cover that.
- `port49_directory_refresh_stale` and `port49_directory_refresh_stale_soon` use the newest refresh of any
  broker, because only one broker does it at a time and the others show an old value. They stay quiet just
  after a restart, but not when a broker restarts in the middle of a directory outage. They fire for a day
  after every broker is gone.
- `port49_inventory_snapshot_stale` also fires on NaN, which is the value of a process that has no inventory
  yet. A process that does not watch its inventory shows 0.
- `port49_store_upkeep_stopped` has a second half for the case where every broker is gone and there is no
  metric left to read. It fires for a day after that. With the memory store, it never fires.

**A key retirement alert that stops after a restart proves nothing.** A restart clears
`port49_key_version_devices`, which counts only devices that have connected since the start. To see whether
the devices have moved to the new key, run `port49 keys status`. It keeps its record in etcd, so a restart doesn't clear it.

**No rule covers new authenticators.** Someone with a stolen password could enroll their own. If you are not
enrolling people, add an alert on `port49_sign_ins_total{outcome="enrolled"}`.

### What to do, by family

Each family below is a group of rules in the file, in the same order.

#### Scrape and process

**Do this:** check the process (`systemctl status`, `docker compose ps`, `kubectl get pods`). Then run
`curl 127.0.0.1:9049/readyz` on a port49d server, or `curl 127.0.0.1:9050/readyz` on a broker server
([with Helm](https://blanketfish.github.io/port49/latest/operate/check-health/)). If it answers, check that the
Prometheus job names are `port49d` and `port49-broker`.

**Don't:** read `port49_target_absent` as "port49d is down" before you check the scrape config: a wrong job
name fires it too ([monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/#1-let-prometheus-scrape-port49)).

#### Connections

**Do this:** for the two alerts about the connection limit, see [Shedding](https://blanketfish.github.io/port49/latest/reference/log-lines/#shedding). For `port49_unadmitted_source`, find the `unvalidated` records with
`unvalidated.diagnosis: unadmitted_source` in the [decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/): each
carries the address in `unvalidated.source`. Either that address belongs to a device the inventory does not
list, or a listed device now connects from another address: it has no `source-interface` and an uplink failed
over, its loopback has a new address, or it uses the wrong VRF. Set the device's source interface (see the
[device reference configuration](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md))
or put the new address in the source of truth.

**Don't:** restart port49d to clear it: a restart closes every open connection and does not change the limit
([monitoring](https://blanketfish.github.io/port49/latest/reference/log-lines/#what-happens-at-the-connection-limit)).

#### Keys and the issuing CA

**Do this:** for a retirement, read the decision log for the devices still on the key and move them to the
current one before `retire_after`. For a missing CA, read the `issuance:` lines in the broker's log, then:

- **Files missing** (unless that CA leaked: then make a new one): copy `issuing-ca.pem` and `issuing-ca.key` from another broker, or from your backup if
  you run only one, into `broker.state_dir`, and restart the broker. With Helm, put the Secret `port49-issuing-ca` back from your
  secrets manager or a backup; a pod that waits for it starts by itself.
- **CA expired:** run `port49-broker rotate-issuing-ca` twice, restarting every broker after each run. With Helm, run
  `port49d key issuing-ca stage`, `switch` and `finish`, restarting the brokers after each
  ([key rotation](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#rotate-issuing-ca)).
- **CA not valid yet:** check the broker's clock, then restart the broker.
- **The store records another CA than the brokers hold** (a restore from an old snapshot, or no copy of the old CA left): once every broker holds the CA you want, run `forget-issuing-ca`
  ([key rotation](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#the-issuing-ca)).

**Don't:** run `init-issuing-ca` on a second broker (it makes a different CA), and don't run `forget-issuing-ca`
before every broker holds the CA you want (every certificate the recorded CA issued stops working), and never put back a CA that leaked. Don't take a `port49_key_version_devices` gauge that
fell after a restart as proof the devices moved: a restart blanks it. Don't restart to "apply" a changed key
file until it holds the key you intend.

#### Policy, mint and admin calls

**Do this:** for `port49_admin_touch_refused` (an admin command failed its security-key check) and
`port49_per_login_mfa_refused` (several MFA checks failed), read the `admin_touch` or
`per_login_mfa` records for the principal and ask the person; revoke if it was not them. For a policy ticket,
`port49 policy test` names the users whose sessions are limited this way. With a refused policy file, a process that was
already running keeps the previous policy, and a broker that has just started issues no tokens: fix the file or its
directory's mode.

**Don't:** restart a broker while `port49_policy_file_refused` is firing. Some checks run only on a reload, such as the one
that stops a file refusing too many of your devices at once. A restarted port49d goes on with the previous policy if the file is
still the one it refused. But if the file changed since, port49d loads it without those checks, and it doesn't start on a file it
can't read. A restarted broker repeats the check on devices and issues no tokens, but it can load a file rejected for its `per_login_mfa` settings. Don't write off a touch refusal as a flaky key. Don't read `port49_policy_file_refused` as "the change
took effect".

#### Stores

**Do this:** run `port49d store-status`, then follow [what to do when a region can't reach the directory](https://blanketfish.github.io/port49/latest/troubleshoot/etcd/#a-region-loses-the-directory).
While a region cannot read the directory, revocations made elsewhere do not reach it: to remove someone's access
there now, remove their grants from the policy file that region loads, or stop its port49d. For
`port49_store_health_failures_close` the listeners reopen by themselves once the store answers. For
`port49_crypt_store_key_unknown` and `port49_crypt_context_open_failures`, compare `encryption.current` on every
port49 process before you change a key (a wrong `PORT49_ENC_V1` is one cause).

**Don't:** restart port49d to clear a store alert: a process that restarts while it cannot reach the directory serves from a saved copy
only up to `session.stale_after`. Don't alert on or probe `/readyz` for store health. Don't point a new
key at an old store: give a new key a new id.

#### TLS (RFC 9887)

**Do this:** read the handshake alert's `outcome` and find its row in
[TLS problems](https://blanketfish.github.io/port49/latest/troubleshoot/tls/). Replace the listener's certificate only for the two
server-certificate alerts.

**Don't:** switch devices to plain TCP as a workaround: a device speaks one transport, and the other
listener declines it.

#### Broker certificates

**Do this:** for the CRL alerts, make sure the CA has published a new list and that the broker can fetch it
(`broker.certificate_status` names where); its log says which fetch failed. For the HTTPS certificate, replace the
files in `broker.tls_cert_file` and `broker.tls_key_file`. The broker uses them within two minutes, with no restart.

**Don't:** set `on_unavailable: allow` to silence a CRL alert: the broker then issues tokens to certificates it could not check.

#### Identity providers and restores

**Do this:** for `port49_redemption_restore_unjudged`, fix the store or the right of port49d's role to read
`meta/witness`; the log line carries the store's own error. port49d closes its listeners by itself: about 5 seconds after
the store stops answering, or within about a minute if its role may not read the record. Devices then use their local login. For a detected restore, follow [restore from a backup](https://blanketfish.github.io/port49/latest/operate/servers/restore/).

**Don't:** expect a restart to clear the unjudged page: it clears when a read of `meta/witness` answers.
Don't skip re-issuing the revocations a restore lost.

#### Directory and password sign-in

**Do this:** for the refresh page, restore the directory servers before `session.stale_after` is reached: then every
session port49 could not check is denied `context_stale`. If you cannot restore them in time, there are two ways to
keep people working, and each has a cost:

- **Stop port49d,** so devices use their local accounts. First check that you have a working local login for them. No
  port49 login works until you start it again.
- **Set `session.stale_after: 0s` and restart port49d, one replica at a time.** Someone removed from the directory
  can then keep access, so undo it afterwards. With the memory store, a restart ends every session.

Do not use `0s` while `port49_store_directory_unreachable` is firing. If the directory store is a separate etcd, a
port49d that restarts then serves from a saved copy, and it closes its listeners once that copy is 4 hours old, even
with `0s`. One that was not restarted keeps its listeners open. With a single etcd, port49d closes its listeners while
etcd is down, and restarting it does not help. Do not restart port49d while `port49_policy_file_refused` or
`port49_inventory_persist_failed` is firing either, unless the log says that it goes on with its policy after a restart: it may not
start, or may start with the wrong policy or an older device list.

For a lost enrollment store, restore the file or run
`port49 directory import-enrollments` from the export ([restore the enrollment store](https://blanketfish.github.io/port49/latest/operate/servers/restore/#restore-the-enrollment-store)). When the
broker's line names a check instead (an owner, a mode, a link, a size), fix what it names: after a restore
left `/var/lib/port49/enrollments.json` owned by uid 1000, it reads
`the file /var/lib/port49/enrollments.json: owner uid 1000, wants uid 999 or root - chown it`. The file is
`enrollments.json` in `broker.state_dir`, or beside `broker.revocations_file` when that is unset.

If tokens are suddenly slow to get while `port49_directory_server_up` is still 1, a directory server has stopped
answering ([Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/#a-server-that-stops-answering)).

**Don't:** run `init-enrollments` to fix a lost store on an install that had enrolled people: it makes an
empty store, and everyone enrolls again. Restore the export instead. Don't use either of the two ways above as a
routine fix. Don't expect `port49 directory unlock` to clear a blocked address: it clears one person's count,
and the block on an address ends by itself.

#### Accounting and the decision log

**Do this:** for write failures, fix the place the log is written to, for example a full disk or a wrong file
mode. Decisions are not recorded until you do. The `stage` label of the spool alert says what happened to the
records. For `foreign`, look for
break-glass and console logins: a local login during an outage is expected.

**Don't:** ignore the write-failure page: a decision that is not recorded cannot be reconstructed. Don't
treat `foreign` as a port49 bug before you check the device's local accounts
([monitoring](https://blanketfish.github.io/port49/latest/reference/decision-log/#accounting-at-least-once)).

#### Inventory

**Do this:** read the inventory service's log. port49 keeps using the inventory it has, so
logins still work. The exception is a process that has no inventory yet
(`port49_inventory_snapshot_age_seconds` is NaN): port49d does not serve devices, and a broker issues no tokens, until it
gets one. port49-broker raises these alerts too, so check the `job` label before you pick a log. When an inventory is refused
for its signing key, find out who replaced the key. If nobody did, someone else may have signed that device list: do
not add the key to `inventory.service.verify_key_files`. For `port49_inventory_privilege_changes`, the `inventory_change` record names the
device: review it.

Replacing a switch under a new name at its old address opens one ticket, with `change.kind: address_reused`. It may as well be the old
switch under a new name: if it shares its key with others, the people with a grant on the new name's scope can now log in to it. `change.from` is
the device that had the address. After 30 days without a device, an address counts as new.

Nothing tells you about any other new device that someone added without permission. The people with a grant on its scope can log in to it. Its `inventory_change` record has `change.kind: device_added`. For a
ticket on each new device, add a rule of your own:

```yaml title="your-own.rules.yml"
- alert: inventory_device_added
  expr: >-
    increase(port49_inventory_changes_total{kind="device_added"}[1h]) > 0
    or (port49_inventory_changes_total{kind="device_added"} > 0
    and on(instance, job) (time() - process_start_time_seconds) < 3600)
  labels: {severity: ticket}
```

For the page `port49_inventory_held_address_claimed`, look at the `job` label. For port49-inventory, run
`port49-inventory sync --dry-run` on its host. It lists each address with both devices. For port49d, the line about the
refused inventory names the first address, and with `inventory_file`, `port49 inventory diff` shows them all. If someone planned the change, approve it and change the
devices. If not, undo it. Do this before you approve other changes ([When port49 needs your approval](https://blanketfish.github.io/port49/latest/operate/devices/held-changes/#held-changes)).

For the page `port49_inventory_address_moved`, an address moved from one device to another in a single
change or restart. Find the `inventory_change` record with `change.kind: address_moved`: `change.address` is the address,
`change.from` the device that held it and `change.to` the device that holds it now. Two separate edits, one that
removes the address and a later one that adds it elsewhere, open the ticket `port49_inventory_privilege_changes` instead. If both
devices use the same key (from a key group, with `transport: tcp`), the hardware at that address now gets the
new name's access. Ask who edited the source of truth. Replacing a device or giving it a new address raises
the alert too. For your most important devices, use `transport: tls` or give each one its own key by name: the
other device then can't log in as them.

For `port49_inventory_devices_hidden`, the line in the inventory service's log names the devices and the permission that the token's
user needs. If it says that port49 couldn't check, find out why NetBox or Nautobot doesn't answer
([The token's permissions](https://blanketfish.github.io/port49/latest/install/devices/what-the-sync-reads/#token-permissions)).

For `port49_inventory_served_device_lost`, look in the inventory service's log for `no longer serves it`. The line names
the device, its source and the reason. If the device was retired, there is nothing to fix. If not, give it back its
address or its platform in the source of truth. The next sync brings it back. The alert doesn't see a device that was
deleted, or that a filter dropped: with `filter.has_primary_ip: true`, that includes one that lost its primary IP.

**Don't:** restart port49d to refresh the inventory. It loads a new one by itself when a good one arrives.

#### Backups

**Do this:** read the failed run's log (`kubectl -n <namespace> logs job/<job>`, or `journalctl -u <unit>` on that host) and fix the
cause, then run the backup once by hand. The Kubernetes rule needs kube-state-metrics and the systemd rule needs node_exporter with
`--collector.systemd`: without them they never fire. Neither sees a timer that is off or a host that is down.

**Don't:** delete a dated backup file to make room for a new one before the new one is there.

#### etcd

**Do this:** bring back a quorum. A member that stops answering costs up to 12 seconds; a lost quorum stops the store, and
port49d answers `store_unavailable` and then closes its listeners. For a full database, compact and
defragment (steps: https://blanketfish.github.io/port49/latest/troubleshoot/etcd/#etcd-make-room) before it reaches its quota. For a slow disk, see
[monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/#2-load-the-alert-rules).

**Don't:** restart every member at once. Don't leave etcd on a disk that cannot hold a WAL fsync p99 under
10 ms.
