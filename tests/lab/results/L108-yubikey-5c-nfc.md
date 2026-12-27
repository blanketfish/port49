# L108 — yubikey-5c-nfc

**Partial, run by hand on a real key, not by the lab harness.** A person ran the first five steps of a hand-written test on a YubiKey 5C NFC and
its undo, and reported what they saw. Open: why port49 did not show an imported key, the key that port49's own printed line makes, the attestation
chain from firmware 5.7.4, the certificate and `setup`.

- **Date measured:** 2026-12-27
- **Platform:** client in WSL2 Ubuntu on Windows, the key attached with usbipd-win
- **Image version:** YubiKey 5C NFC, firmware 5.8.0, libykcs11 2.2.0, ykman 5.8.0 and 5.2.1
- **Token:** YubiKey 5C NFC, firmware 5.8.0. One key plugged in. The serial is not recorded
- **Module:** Ubuntu's `ykcs11` 2.2.0-1.1build2 (`libykcs11`)
- **ykman:** 5.8.0, and Ubuntu's 5.2.1
- **Build:** port49 from branch `feature/hwkey-spare-slot`, version stamp `feature/hwkey-spare-slot-d20ce7e9e`
- **Slot:** 95 (RETIRED20), the touch key's slot for the test; CKA_ID `0x18` in the port49 URI
- **Capture:** none. The evidence is the output the person read at the terminal and reported, copied below

## What was run, and what was seen

| Step | Run | Observed |
|---|---|---|
| 1 to 3 | checks; `port49 hwkey status --touch-slot 95`; `port49 hwkey setup --touch-slot 95`, with slot 95 empty | Passed. port49 said it found slot 95 empty (the text before the change that this note leads to) |
| 4 | an ECCP256 key imported into slot 95 with `ykman piv keys import`, no certificate | Imported |
| 5 | `port49 hwkey status --touch-slot 95` | `touch_slot: false`: an object was listed for the id but not readable; reason `pkcs11: the token shows no public key or certificate for ...id=%18` |
| ykman | `ykman piv keys info 95`, with the key in the slot | Both ykman 5.8.0 and 5.2.1 showed the key: `Key slot: 95 (RETIRED20)`, `Origin: IMPORTED` |
| ykman | `ykman piv keys info 95` on the empty slot | ykman 5.2.1: `ERROR: No key stored in slot 95 (RETIRED20).` (5.8.0 prints `Error: ...`, from its source) |
| undo | key deleted | `ykman piv info` as at the start |

Steps 6 to 9 were not run: a key made on the YubiKey, the attestation chain from firmware 5.7.4, the certificate and `setup`.

## What this does and does not show

- port49 saw an object listed under the key's id (CKA_ID `0x18`) and could not read a public key or certificate from it, so it did not show the imported key as a usable key. ykman showed the key. That is what was seen: port49 did not see nothing.
- **The cause, reproduced from Yubico's source and not yet confirmed on this key (the second script's step 3 confirms it):** libykcs11 2.2.0, 2.2.1
  and 2.3.0 build the curve of a key they know only from the slot's metadata with `EC_GROUP_set_asn1_flag(group, curve_name)`
  (ykcs11/openssl_utils.c, `do_create_ec_key`), the curve's number where the named-curve flag belongs. OpenSSL 3 then returns CKA_EC_PARAMS as the
  whole curve written out (250 bytes for P-256) and not its name (10 bytes), with every call returning CKR_OK. 2.3.1 has it right. Ubuntu 22.04 and
  24.04 ship 2.2.0. port49 listed the key's object and failed to read its curve, so it could not build the public key. Step 3's `p49list` shows
  `ec_params=250 bytes ec_point=67 bytes` for id 18 if this is it, and `ec_params=10 bytes` would mean port49 is at fault after all.
- port49 does not read a curve written out: the keys it would help are imported ones with no attestation, which cannot be a touch or sign-in key.
  Its error now says libykcs11 gave the curve in a form it does not read, that 2.3.1 or newer fixes it, and that the slot is in use.
- A key made on the YubiKey gets its public key from the attestation certificate, which gives the named curve (10 bytes): it reads. That is what
  the second script's step 5 and 6 measure.
- The only check that protects a key is `ykman piv keys info SLOT`, and it was right with both ykman versions. port49 therefore never says a slot
  is empty: it says what it sees and that ykman checks.
- Firmware 5.8.0 and libykcs11 2.2.0 only. Nothing is known of other firmware or library versions.
