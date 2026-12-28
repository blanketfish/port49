# L110 — cisco_nxos

- **Date measured:** 2026-12-28
- **Run:** commit `08eb69fe2fadb3e1e85b765b2c60e8e7b7cab097`, `PORT49_LAB_PLATFORMS=nxos`, `-run ^TestL110Restore$`
- **Platform:** cisco_nxos
- **Image version:** Nexus 9300v 10.4(2)F (`vrnetlab/cisco_n9kv:9300v64-10.4.2.F`), Oxidized 0.37.0-101-g65125713 (image `oxidized/oxidized:latest@sha256:b58a2db261be348990a2345ad3cec8dba03b373ac817865ef1080bd7db7d2ccc`)
- **Capture:** `tests/lab/evidence/L110-restore-cisco_nxos.json`
- **Credentials:** none here or in the evidence: tokens, keys and the provisioner password are never written; certificates are public.

## Claim

A device put back from an Oxidized backup, by the page's own steps (`examples/oxidized/README.md`, "Put a device back from a backup"). With the shipped Oxidized example (`remove_secret: true`) and the example's role: a backup is taken; each step of the page is followed, the values made at run time; the running device is then changed (hostname, one interface description, the TACACS+ server removed) and the restored file is loaded with the platform's replace command, over the break-glass account. PASS iff the platform takes the file as it is (PASS WITH THE EDIT when it takes it only after one edit that the note gives as a command to type: the page then says so), the running configuration afterwards equals the one before (every line, secrets by kind only), the break-glass account logs in, and a login through port49 works. The note says which lines a platform refused, whether the page's table named every secret the backup lacked, and the command that worked where the page says "the way you always restore this platform".

## Observation

- **Device capture:** `tests/lab/evidence/L110-restore-cisco_nxos.pcap` — 1288 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L110-restore-cisco_nxos.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`). The capture holds only the logins through port49 (TCP port 49). The transfer of the restored file is not recorded: it is plain HTTP and carries the file's values.
- **Stack:** the compose stack with Oxidized, `examples/oxidized/config` as it ships (`vars: {remove_secret: true}`), the example's role; one backup, run ended with status `success`.
- **Page step 1** (`git --git-dir ~/.config/oxidized/configs.git show HEAD:NODE > file`, umask 077): worked as written: yes. The copy is 4880 bytes, mode 0600.
- **Page steps 2 and 3** (find each mark, put a value in each place): marks found: tacacs_radius_key 1, local_password 2, snmp_secret 2; values put back: tacacs_radius_key 1, local_password 2, snmp_secret 2; still marked: none; lines added: none.
- **Page's table for this platform** (tacacs_radius_key, local_password, snmp_secret): kinds the device holds with a value and the backup does not: `tacacs_radius_key`, `local_password`, `snmp_secret`. Kinds the page does not name: none. Kinds the page names that nothing was lost of: none.
- **Shape of the file that is put back** (no value in it): 38 lines above `version`, 225 lines, 0 carriage returns, 0 characters outside ASCII, ends in a newline: yes, last three lines: blank, blank, blank. **Shape of the device's own running configuration:** 5 lines above `version`, 189 lines, 0 carriage returns, 0 characters outside ASCII, ends in a newline: yes, last three lines: blank, other, other.
- **The device changed before the restore:** hostname line changed: yes; the TACACS+ server's shared secret gone from the configuration: yes; description line there: yes.
- **Transfer** (the page leaves it to the reader): the device fetched the file with `copy http://HOST:PORT/l110.restore bootflash:l110.restore vrf management` (tried: copy http://HOST:PORT/l110.restore bootflash:l110.restore vrf management).
- **Replace** ("the way you always restore this platform"): the command that worked: `configure replace bootflash:l110.restore verbose`; commands tried, in order: `configure replace bootflash:l110.restore verbose`.
- **The platform took the file as it is:** yes, with the first command.
- **Running configuration after the restore against before:** 0 lines differ; secret statements the device had and no longer has, by kind: none; secret statements it has now and had not: none. Lines that differ, values hidden: none.
- **After the restore the configuration holds** port49d as a server: yes; shared secrets with a value: 1; the aaa group (`port49`): yes.
- **The device after it was put back** differs from before in 0 lines (it must be 0).
- **Break-glass login after the restore:** yes. **Login through port49 after the restore:** yes.

