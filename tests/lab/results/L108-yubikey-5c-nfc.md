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
- **The cause is not known.** The reason text means port49 found something listed for the id (an error saying nothing was listed would have been
  printed otherwise) but could not read a public key or certificate from it. Yubico's release notes for 2.0.0 and the 2.2.0 source say libykcs11 lists
  such a key from the slot's metadata on firmware 5.3 and later, so either libykcs11 2.2.0 fails on this firmware, or port49 lost the key on reading it.
  port49 now says which attribute read failed. A second hand-run script saves, with an imported key in slot 95 and before anything else, what
  `pkcs11-tool --module <libykcs11> -O` lists, what port49's own module code finds (each object's class, id, key type and return code) and what
  `ykman piv keys info 95` says, side by side. No library debug output is taken: it can hold what is sent to the key.
- The only check that protects a key is `ykman piv keys info SLOT`, and it was right with both ykman versions. port49 therefore never says a slot
  is empty: it says what it sees and that ykman checks.
- Firmware 5.8.0 and libykcs11 2.2.0 only. Nothing is known of other firmware or library versions.
