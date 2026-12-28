# L110 — cisco_iosxe

- **Date measured:** 2026-12-28
- **Run:** commit `08eb69fe2fadb3e1e85b765b2c60e8e7b7cab097`, `PORT49_LAB_PLATFORMS=iosxe`, `-run ^TestL110Restore$`
- **Platform:** cisco_iosxe
- **Image version:** Catalyst 8000V 17.13.01a (`vrnetlab/cisco_c8000v:17.13.01a`), Oxidized 0.37.0-101-g65125713 (image `oxidized/oxidized:latest@sha256:b58a2db261be348990a2345ad3cec8dba03b373ac817865ef1080bd7db7d2ccc`)
- **Capture:** `tests/lab/evidence/L110-restore-cisco_iosxe.json`
- **Credentials:** none here or in the evidence: tokens, keys and the provisioner password are never written; certificates are public.

## Claim

A device put back from an Oxidized backup, by the page's own steps (`examples/oxidized/README.md`, "Put a device back from a backup"). With the shipped Oxidized example (`remove_secret: true`) and the example's role: a backup is taken; each step of the page is followed, the values made at run time; the running device is then changed (hostname, one interface description, the TACACS+ server removed) and the restored file is loaded with the platform's replace command, over the break-glass account. PASS iff the platform takes the file as it is (PASS WITH THE EDIT when it takes it only after one edit that the note gives as a command to type: the page then says so), the running configuration afterwards equals the one before (every line, secrets by kind only), the break-glass account logs in, and a login through port49 works. The note says which lines a platform refused, whether the page's table named every secret the backup lacked, and the command that worked where the page says "the way you always restore this platform".

## Observation

- **Device capture:** `tests/lab/evidence/L110-restore-cisco_iosxe.pcap` — 3396 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L110-restore-cisco_iosxe.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`). The capture holds only the logins through port49 (TCP port 49). The transfer of the restored file is not recorded: it is plain HTTP and carries the file's values.
- **Stack:** the compose stack with Oxidized, `examples/oxidized/config` as it ships (`vars: {remove_secret: true}`), the example's role; one backup, run ended with status `success`.
- **Page step 1** (`git --git-dir ~/.config/oxidized/configs.git show HEAD:NODE > file`, umask 077): worked as written: yes. The copy is 8968 bytes, mode 0600.
- **Page steps 2 and 3** (find each mark, put a value in each place): marks found: tacacs_radius_key 1, local_password 2, enable_or_root_password 1; values put back: tacacs_radius_key 1, local_password 2, enable_or_root_password 1; still marked: none; lines added: none.
- **Page's table for this platform** (tacacs_radius_key, local_password, enable_or_root_password): kinds the device holds with a value and the backup does not: `tacacs_radius_key`, `local_password`, `enable_or_root_password`. Kinds the page does not name: none. Kinds the page names that nothing was lost of: none.
- **Shape of the file that is put back** (no value in it): 39 lines above `version`, 323 lines, 0 carriage returns, 0 characters outside ASCII, ends in a newline: yes, last three lines: other, end, blank. **Shape of the device's own running configuration:** 6 lines above `version`, 289 lines, 0 carriage returns, 0 characters outside ASCII, ends in a newline: yes, last three lines: other, other, end.
- **The device changed before the restore:** hostname line changed: yes; the TACACS+ server's shared secret gone from the configuration: yes; description line there: yes.
- **The replace said it gave up after 5 passes.** The commands it listed for the last pass: 9; secret commands by kind (a `key` counted inside its `tacacs server` block, a `no ...` like the statement): tacacs_radius_key 2, local_password 2, enable_or_root_password 2; headers of blocks that hold them: 2; commands that are not secrets: nothing.
- **The same replace run a second time:** it gave up again: yes; it said: `end`; `********`; `Rollback aborted after 5 passes`; `xe1#`.
- **Transfer** (the page leaves it to the reader): the device fetched the file with `copy http://HOST:PORT/l110.restore flash:l110.restore` (tried: copy http://HOST:PORT/l110.restore flash:l110.restore).
- **Replace** ("the way you always restore this platform"): the command that worked: `configure replace flash:l110.restore force (after the edit)`; commands tried, in order: `configure replace flash:l110.restore force`.
- **The platform took the file as it is:** no. Lines of its reply that say a line was refused: 1. The first 1, values hidden: `%The input file is not a valid config file.`.
- **The platform took the file after one edit:** without the comment block above the line `version`. The edit, as one command to type on the machine that holds the copy of the backup (FILE is the copy): `sed -i '1,/^version /{/^version /!d}' FILE`. The test ran exactly this command.
- **Running configuration after the restore against before:** 0 lines differ; secret statements the device had and no longer has, by kind: none; secret statements it has now and had not: none. Lines that differ, values hidden: none.
- **After the restore the configuration holds** port49d as a server: yes; shared secrets with a value: 1; the aaa group (`port49`): yes.
- **The device after it was put back** differs from before in 0 lines (it must be 0).
- **Break-glass login after the restore:** yes. **Login through port49 after the restore:** yes.
- **How the run ended:** passed with the edit named above; the platform does not take the file as it is.

