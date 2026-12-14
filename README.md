# share-checkin

> **Proof of concept.** This is an experiment, not a product. It has not been audited, its file formats may change without notice, and it must not be used to protect real secrets.

share-checkin splits a random key between people you trust (any *k* of *n* shares rebuild it). It then lets you check, every so often, that each person **still has a working share**:

- the share never leaves them,
- the key is never put back together,
- no server is involved.

A check-in takes a minute. You give the holder a 10-digit number, their share turns it into a 6-digit code, and they read the code back.

It also locks files with the split key. **Locking needs no shares,** only the public lock key in your ledger. **Unlocking needs any *k* shares,** and heirs can do it from any holder's page in a browser, with no program to install. The encryption is post-quantum: a hybrid of ML-KEM-768 and X25519.

## Why

Splitting a key with Shamir's secret sharing is a well-known way to back up something important without trusting any single person or place. Tools like [ReMemory](https://github.com/eljojo/rememory) already do this well.

The weak spot is time. Over the years, people lose USB sticks, delete emails and forget where the paper went, and you only find out when someone tries to recover. Existing tools either don't check on holders at all, or check through a company's servers (see [docs/PRIOR-ART.md](docs/PRIOR-ART.md)).

This project is a proof of concept for the missing piece: **serverless check-ins**.

## How a check-in works

1. `share-checkin challenge` gives you a one-time number for a holder, such as `999-736-1416`, and a ready-to-send message.
2. The holder types the number into their **check-in page**, which shows a 6-digit code computed from their share. The page is one offline HTML file with their share built in, and it opens in any browser. (`share-checkin answer` does the same from the command line.)
3. They read the code back by phone, text or email. It reveals nothing about the share.
4. `share-checkin verify` checks the code. Your ledger keeps a *check key* for each share, derived one-way from it, which can confirm answers but can't be turned back into the share.
5. `share-checkin status` shows who passed recently and whether enough holders are current to still rebuild the key.

**A check-in proves** the holder can still produce the right answer from their share today. **It doesn't prove** that they haven't copied it, that they will help in a recovery, or that nobody else has it.

The details and the security analysis are in [docs/DESIGN.md](docs/DESIGN.md).

## Try it

Requires Go 1.27. There are no third-party dependencies.

```
go generate ./page            # builds the check-in engine for the holder pages
go build ./cmd/share-checkin

share-checkin split -k 2 -n 3 -out demo
share-checkin challenge -ledger demo/ledger.json -holder 2
share-checkin answer    -share demo/shares/share-2.txt -challenge 999-736-1416
share-checkin verify    -ledger demo/ledger.json -holder 2 -code 674623
share-checkin status    -ledger demo/ledger.json
share-checkin combine   -ledger demo/ledger.json demo/shares/share-1.txt demo/shares/share-3.txt
share-checkin calendar  -ledger demo/ledger.json -out checkins.ics

share-checkin lock      -ledger demo/ledger.json -out family.sckit some-folder some-file.pdf
share-checkin unlock    -kit family.sckit -out restored demo/shares/share-1.txt demo/shares/share-3.html
```

(Use the number and code your own run prints.) `split` writes, for each holder, `share-N.html` (their check-in page) and `share-N.txt` (a printable backup). Open `demo/shares/share-2.html` in a browser to see what a holder sees.

`status` after one check-in:

```
Set 4981-3D06, epoch 1: any 2 of 3 shares rebuild the key. Check-in every 365 days.

#  HOLDER    STATE          LAST PASSED  NEXT DUE
1  Holder 1  never checked  -            now
2  Holder 2  ok             2026-12-14   2027-12-14
3  Holder 3  never checked  -            now

1 of 3 holders passed a check-in within the last 365 days (2 needed): AT RISK.
Run check-ins now. If too few holders can pass, reshare before more shares are lost.
```

In real use, each share would be handed to its holder in person and then deleted from your computer. The demo keeps them together so you can play every role.

`lock` only reads the files you name and writes a new kit file; it never changes or deletes your originals. `unlock` checks the whole kit before extracting anything, and always extracts into a new folder. Shares can be the text files or the holders' HTML pages.

**Unlocking in a browser:** open any holder's page and expand **Recover the locked files**. Then:

1. Choose the kit.
2. Add the other holders' pages or share files, or type a code from a printed copy.
3. Press **Unlock**, and download the files as a zip.

Nothing leaves the computer.

## Status

**Done: the Go core**

- Shamir secret sharing over GF(2^8), written from scratch, with constant-time field arithmetic
- Share format with a checksum and a typeable text form
- Check keys, challenges with a typo-catching check digit, and 6-digit answers
- Owner's ledger:
  - single-use challenges, 3 attempts and expiry
  - holder status and an overall health verdict
  - calendar reminders (`.ics`)
- Command-line tool
- **Holder check-in page:** one offline HTML file per holder.
  - The check-in runs the same Go code, compiled to WebAssembly, so the cryptography exists only once.
  - The page's JavaScript only handles input and output.
  - A strict Content-Security-Policy blocks all network access.
- **Locking files:**
  - kits locked to a post-quantum hybrid public key (HPKE with ML-KEM-768 + X25519), so no shares are needed to lock;
  - a fresh key per kit and chunked AES-256-GCM that detects any change, reordering or truncation;
  - unlocking with any *k* shares;
  - extraction that refuses hostile archives.
- **Recovery from the holder page:**
  - choose the kit and add other holders' pages, share files or typed codes;
  - unlock and download the files as a zip;
  - everything in the browser, offline, using the same Go recovery code as the command line.
- **One set of file-name rules** that keeps kits restorable on Windows, macOS and Linux.

**Next**

- [ ] Revoking and resharing (a new key epoch)
- [ ] Encrypting the ledger
- [ ] Optional email automation: send challenges and read the replies
- [ ] Offering the check-in design to ReMemory

## Tests

```
go test ./...          # everything, including a statistical test
go test -short ./...   # skips the statistical test
go test ./shamir -run '^$' -fuzz '^FuzzSplitCombine$' -fuzztime 30s
```

The tests check the code against outside references, not just against itself:

- **Field arithmetic:** FIPS-197 known answers, plus an exhaustive comparison of all 65,536 products with a separately written reference.
- **Shamir:**
  - a hand-worked vector
  - every subset of shares for every *k*-of-*n* up to 6, plus 255-of-255
  - a chi-square test that fewer than *k* shares look random whatever the secret
- **Share format:** every single-bit flip and every one-character typo is rejected.
- **Check-ins:** the codes match the RFC 4226 test values. A hand-written HKDF, itself checked against RFC 5869, recomputes the whole answer from the spec in the design doc.
- **Ledger and command line:**
  - attempt limits that persist across runs
  - single-use challenges and expiry
  - status rules and calendar output
  - the full flow end to end
- **The holder page in a real browser:** a test opens a generated page in headless Chrome (or Edge), types challenges into it and presses the button. The page must show exactly the codes the Go code computes, and must reject mistyped numbers. If no browser is found, the test is skipped.
- **Recovery in a real browser:** a test plays an heir.
  - It loads a damaged kit, tries a share from another set and a mistyped code, then adds the missing share as a file.
  - It checks that the damaged kit is refused, then unlocks the good one.
  - The zip the page offers must match the locked archive byte for byte (by SHA-256).
- **Page lockdown:** every inline script and style must be allowed by hash, and nothing may load from outside.
- **Kits:**
  - round trips at awkward sizes;
  - every header byte changed in turn;
  - chunks changed, swapped, truncated or extended;
  - wrong keys;
  - hostile archives (path escapes, links, oversized contents);
  - checks that locking leaves the original files untouched.

  All test files are generated from scratch.
- **Fuzzing** of splitting, combining and share parsing.

## Security notes

- **Post-quantum design.**
  - Check-ins use only SHA-256, HMAC and HKDF, plus Shamir sharing, which is secure without assumptions about computing power.
  - Kits use a hybrid KEM (ML-KEM-768 + X25519) that stays secure as long as either half does.
- **Anyone with the lock key can make a kit,** so unlock treats kit contents as untrusted. Signing kits is a possible later step.
- **The key is always 256 random bits,** never a password. The check keys are safe to store only because of this.
- **A stolen ledger** reveals who the holders are and lets the thief fake passing check-ins, but not recover any share. Keep it private. Encrypting it is planned.
- **The biggest real-world risk is phishing:** a scammer posing as you and sending holders a fake page. The rules built into the messages and share files (only ever read back a code; no links or files; pages handed over in person) are explained in [the design](docs/DESIGN.md#75-phishing-the-main-risk).
- **Memory:** Go can't reliably wipe secrets from memory, so clearing is best effort.

## Licence

No licence has been chosen yet.
