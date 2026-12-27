# L108 — yubikey-5c-nfc

**One run by hand on one real key, not by the lab harness. Every cell has a result. Cell b FAILED by its own rule (port49 does not show the imported key as usable) and its cause was found. The second run's undo ran, but its output was not kept: the person reported that the key is clean and they are done. The first run's undo is the evidence for cell e.**
A person ran two hand-written tests on a YubiKey 5C NFC and reported what they saw: first the first five steps of a test and its undo, then a second
test whose nine steps all passed.

- **Date measured:** 2026-12-27
- **Platform:** client in WSL2 Ubuntu 24.04 on Windows, the key attached with usbipd-win
- **Image version:** YubiKey 5C NFC, firmware 5.8.0, libykcs11 2.2.0, ykman 5.8.0 and 5.2.1, OpenSC 0.25.0
- **Token:** YubiKey 5C NFC, firmware 5.8.0. One key plugged in. It holds port49 session and touch keys in 9a and 9c. The serial is not recorded
- **Module:** Ubuntu's `ykcs11` 2.2.0 (`libykcs11.so.2`)
- **Builds:** port49 from branch `feature/hwkey-spare-slot`, version stamps `feature/hwkey-spare-slot-d20ce7e9e` (first test) and `-1c3420151` (second)
- **Slot:** 95 (RETIRED20), the touch key's slot for the test; CKA_ID `0x18` in the port49 URI
- **Capture:** none. The evidence is the output the person read at the terminal and reported, copied below. No key's point, certificate serial or listing is
  kept in the repository

## What was run, and what was seen

| Cell | Run | Observed |
|---|---|---|
| empty slot | `port49 hwkey status` and `setup --touch-slot 95`, slot 95 empty | Passed. With the first build port49 said it found slot 95 empty (the text this note led to changing); the second build says it sees no key and that ykman checks |
| imported key, port49 | an ECCP256 key imported into slot 95 with `ykman piv keys import`, no certificate; `port49 hwkey status --touch-slot 95` | `touch_slot: false`, reason `pkcs11: the token shows no public key or certificate for ...id=%18` (first build); with the second build `the token lists a public key ... but port49 could not read it (pkcs11: the EC point is not on the key's curve)` |
| imported key, ykman | `ykman piv keys info 95` | ykman 5.8.0 and 5.2.1 both showed the key: `Key slot: 95 (RETIRED20)`, ECCP256, `Origin: IMPORTED`, PIN once, touch always |
| imported key, listings | `pkcs11-tool -O`, and port49's own module listing (`p49list`) | The public key object with id 18 is listed and its EC_PARAMS is the whole curve written out: `ec_params=250 bytes`, `ec_point=67 bytes`, key type `0x3`. The keys in 9a and 9c show the curve's name (`ec_params=10 bytes`, OID 1.2.840.10045.3.1.7). Private key objects: 0 (no login) |
| empty slot, ykman | `ykman piv keys info 95` | ykman 5.2.1: `ERROR: No key stored in slot 95 (RETIRED20).` (5.8.0 prints `Error: ...`, from ykman's source; the script matches that text, and nobody saw it on the key) |
| throwaway key deleted | `ykman piv keys delete 95` | Slot 95 empty again, `ykman piv info` as at the start |
| key by port49's printed line | the printed line, expected character for character, run for the recorded key only, certificate held back | Made an ECCP256 key in slot 95 |
| chain | `port49 hwkey status --touch-slot 95` against the session key in 9a | **PASS:** `touch_attested`, `touch_policy` and `same_token` true, checked by port49 itself. The shipped roots accept the attestation chain that Yubico uses from firmware 5.7.4, for a key made on a 5.8.0 |
| certificate | `ykman piv certificates generate` with the PIN and one touch | Made |
| setup, status | `port49 hwkey setup --touch-slot 95` into a private empty config, then `status` | Wrote `issued_key` and `touch_key`; both ended with `Ready.`, every line checked |
| nothing else | `ykman piv info` before and after | The only difference is slot 95 |
| undo, first run | the imported key deleted | `ykman piv info` as at the start (cell e) |
| undo, second run | the script's undo | Ran; its output was not kept. The person reported the key is clean |

## What this shows

- **Cause, confirmed on a real key:** libykcs11 2.2.0 gives a key it knows only from the slot's metadata its curve written out in full (250 bytes
  for P-256) and not by name (10 bytes). It builds the curve with `EC_GROUP_set_asn1_flag(group, curve_name)` (ykcs11/openssl_utils.c,
  `do_create_ec_key`), the curve's number where the named-curve flag belongs, and OpenSSL 3 then writes it out. The same line is in 2.2.1 and 2.3.0;
  2.3.1 has it right. Ubuntu 22.04 and 24.04 ship 2.2.0. Every call returns CKR_OK, so only a reader that checks the curve notices. The fault is in
  libykcs11, not in port49's reading.
- port49 does not read a curve written out: the keys it would help are imported ones with no attestation, which cannot be a touch or sign-in key.
  Its error says the curve is given in a form port49 does not read (libykcs11 before 2.3.1 does this for an imported key), that port49 cannot use an imported key, and that the slot is in use.
- A key made on the YubiKey gets its public key from the attestation certificate, which names the curve: it reads, and the whole chain of firmware
  5.8.0 passes against the shipped roots.
- The only check that protects a key is `ykman piv keys info SLOT`, and it was right with both ykman versions. port49 therefore never says a slot is
  empty: it says what it sees and that ykman checks.
- CKA_ID `0x18` is slot 95, and 9a and 9c are `0x01` and `0x02`, as Yubico's key mapping says.
- Firmware 5.8.0 only, libykcs11 2.2.0 only for the imported-key cells. Nothing is known of other firmware or library versions, and no Mac.
