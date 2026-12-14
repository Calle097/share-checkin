# share-checkin

> **Proof of concept.** This is an experiment to explore one idea (serverless share check-ins), not a finished or supported product. It has not been audited, its file formats may change without notice, and it must not be used to protect real secrets. See [Status](#status-a-proof-of-concept) for what that means in practice.

share-checkin splits a random key between people you trust (any *k* of *n* shares rebuild it). It then lets you check, every so often, that each person **still has a working share**:

- the share never leaves them,
- the key is never put back together,
- no server is involved.

A check-in takes a minute. You give the holder a 10-digit number, their share turns it into a 6-digit code, and they read the code back.

It also locks files with the split key. **Locking needs no shares,** only the public lock key in your ledger. **Unlocking needs any *k* shares,** and heirs can do it from any holder's page in a browser, with no program to install. The encryption is post-quantum: a hybrid of ML-KEM-768 and X25519.

## What it's for

Keeping your most important files safe for years, so that:

1. **Nobody can open them alone:** not a thief, not any single person you trusted, and there's no password to guess.
2. **They can still be opened when it matters:** by you if your computer dies, or by your family if something happens to you.
3. **You find out early if that's at risk** (check-ins), **and can fix it** (resharing).

Most tools do 1 and 2 on the day you set them up, then quietly decay. Point 3 is what this project adds.

**The pieces:**

| Piece | What it is | Who has it |
|---|---|---|
| The key | Random, never stored whole. Split into *n* shares; any *k* rebuild it. | Nobody |
| A holder's page | One offline HTML file (plus a printable backup) for check-ins and for recovery. Handed over in a folder together with copies of the kits. | Each holder |
| A kit | Your files, locked. Useless without *k* shares, so safe to store anywhere: cloud, USB, or a copy with each holder | Anywhere |
| The ledger | Who holds what, check-in history and the public lock key. Needed for check-ins, locking and resharing, **not** for recovery. Stored **encrypted**. | You |
| The ledger key | A small key file that opens the ledger. Keep it apart from the ledger. If either is lost, *k* shares rebuild the ledger. | You, elsewhere (USB stick, password manager) |

**A split's life:**

1. **Set up once:** split, lock your files, then hand each holder a folder in person (their page, copies of the kits, and a plain-language note) and check in at the handover.
2. **Over time:** lock new kits whenever you like (no shares needed), give holders updated folders, and check in yearly.
3. **When something changes:** a lost page, a falling-out, a new person. Reshare with *k* holders: new pages, kits re-wrapped, old pages dead.
4. **Recovery:** any holder's page plus *k − 1* other holders' pages and the kit gives back the files, in a browser, offline.

## Why

Splitting a key with Shamir's secret sharing is a well-known way to back up something important without trusting any single person or place, and several tools already do it.

The weak spot is time. Over the years, people lose USB sticks, delete emails and forget where the paper went, and you only find out when someone tries to recover. Existing tools either don't check on holders at all, or check through a company's servers (see [docs/PRIOR-ART.md](docs/PRIOR-ART.md)).

This project is a proof of concept for the missing piece: **serverless check-ins**. Everything else (splitting, locking, recovery, resharing) is built around it, so that the idea can be tried end to end.

### Relation to other projects

While researching, we looked at many existing tools, including [ReMemory](https://github.com/eljojo/rememory), which covers a similar "emergency kit" idea. **This project is independent:**
- it isn't based on ReMemory or any other tool;
- it isn't derived from their code or design;
- it isn't affiliated with any of them.

All the code here was written from scratch on Go's standard library. The research is summarised in [docs/PRIOR-ART.md](docs/PRIOR-ART.md).

## Status: a proof of concept

What "proof of concept" means here:
- **Purpose:** to show that the idea works end to end and to explore its design and security trade-offs, not to be used.
- **Not audited.** No cryptographer or security professional has reviewed the cryptography or the code. An independent review by separate AI reviewers was done once the features were complete, and everything it found was fixed and, where possible, covered by a test ([details](docs/DESIGN.md#8-testing)). That review is not an audit.
- **Formats will change.** Shares, kits and ledgers from one version may not open in the next.
- **Rough edges are expected:** a command-line tool with minimal polish, files only kept in memory up to 256 MB, and no installer or releases.
- **Tested** on Windows 11 with Go 1.27 and Chrome. Other systems should work but haven't been tried.
- **Don't use it for anything real.** For real backups, use a mature, reviewed tool.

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
export SHARE_CHECKIN_KEY=demo/ledger-key.txt     # PowerShell: $env:SHARE_CHECKIN_KEY = "demo\ledger-key.txt"
share-checkin challenge -ledger demo/ledger.json -holder 2
share-checkin answer    -share demo/shares/share-2.txt -challenge 999-736-1416
share-checkin verify    -ledger demo/ledger.json -holder 2 -code 674623
share-checkin status    -ledger demo/ledger.json
share-checkin combine   -ledger demo/ledger.json demo/shares/share-1.txt demo/shares/share-3.txt
share-checkin calendar  -ledger demo/ledger.json -out checkins.ics

share-checkin lock      -ledger demo/ledger.json -out family.sckit some-folder some-file.pdf
share-checkin handover  -ledger demo/ledger.json -shares demo/shares -out bundles
share-checkin unlock    -kit family.sckit -out restored demo/shares/share-1.txt demo/shares/share-3.html

share-checkin reshare   -ledger demo/ledger.json -out demo2 -remove 2 -add "Holder 4" \
                        demo/shares/share-1.txt demo/shares/share-3.txt

share-checkin rebuild-ledger -out demo-rebuilt -kit family.sckit demo2/shares/share-1.txt demo2/shares/share-2.txt
```

The ledger is encrypted with the key file `split` creates (`ledger-key.txt`). Commands take it with `-key` or from `SHARE_CHECKIN_KEY`. In real use, move the key file away from the ledger: a USB stick, a password manager or a printout. When a key is given, an unencrypted ledger is refused, since it may have been swapped in. An old copy of the ledger from before a reshare is refused too, so a restored backup can't bring the revoked shares back.

**Check-ins by email (optional):**

```
share-checkin email-setup  -ledger demo/ledger.json -from "You <you@example.com>" -smtp smtp.example.com:587 -imap imap.example.com:993
share-checkin holder-email -ledger demo/ledger.json -holder 2 -email holder2@example.org
export SHARE_CHECKIN_MAIL_PASSWORD=...     # an app password; never stored
share-checkin email-send   -ledger demo/ledger.json     # challenges to everyone due
share-checkin email-check  -ledger demo/ledger.json     # reads replies, verifies the codes
```

The emails are plain text with no links or attachments. The inbox is opened read-only. A reply only counts if it is a reply to that check-in email (a matching subject alone is not enough), comes from the holder's address and contains exactly one code standing on its own; anything unclear is left for you, without using up an attempt. A new challenge replaces an open one only once its email is sent. `email-setup -smtp-tls starttls|tls` sets how the outgoing server starts TLS, if the port doesn't say. The email channel doesn't have to be trusted: a code can only be computed from the holder's share. This has been tested against fake mail servers only, not real providers, and providers that require OAuth sign-in (such as Outlook.com) aren't supported.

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

`lock` only reads the files you name and writes a new kit file; it never changes or deletes your originals, and it never overwrites. If a folder holds something it can't include (such as a link), it stops and says so; `-allow-skipped` locks the rest anyway. `unlock` checks the whole kit before extracting anything, and always extracts into a new folder. Shares can be the text files or the holders' HTML pages.

**Handing over:** `handover` prepares one folder per holder, ready for a USB stick, containing:
- their page and printable share;
- a verified copy of every current kit;
- `READ-ME-FIRST.txt`, a plain-language note for the holder and for whoever might one day need to recover.

So whoever needs to recover always has the kits next to the pages. Before writing anything, it checks that every share file it copies, page and text file alike, is that holder's *current* one. The ledger remembers which kits each holder has, and `status` shows who is missing a newer kit.

**Unlocking in a browser:** open any holder's page and expand **Recover the locked files**. Then:

1. Choose the kit.
2. Add the other holders' pages or share files, or type a code from a printed copy. **Remove the added shares** starts over if a wrong one was added.
3. Press **Unlock**, and download the files as a zip.

Nothing leaves the computer.

**Resharing:** `reshare` takes *k* current shares and makes a brand-new key with the new holder list. It re-wraps every kit the ledger knows about (plus any you name with `-kit`), so the old shares stop opening them. It verifies everything first, and if anything is wrong, even halfway through replacing the kits, it puts everything back and changes nothing. Copies of a kit made *before* the reshare still open with the old shares, so holders should destroy old pages and old kit copies. The tool says so, and shows each page's version number.

## What's built

**So far** (all at proof-of-concept level)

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
  - **signed** with ML-DSA-65, using a key derived from the split key, so forged kits are refused (on the command line and in the browser) without any extra key to hand out;
  - a fresh key per kit and chunked AES-256-GCM that detects any change, reordering or truncation;
  - unlocking with any *k* shares;
  - extraction that refuses hostile archives.
- **Recovery from the holder page:**
  - choose the kit and add other holders' pages, share files or typed codes;
  - unlock and download the files as a zip;
  - everything in the browser, offline, using the same Go recovery code as the command line.
- **One set of file-name rules** that keeps kits restorable on Windows, macOS and Linux.
- **Revoking and resharing:**
  - a new key and new shares for a new holder list or threshold;
  - recorded kits re-wrapped so old shares stop opening them;
  - version numbers on pages;
  - all-or-nothing on failure.

- **Encrypted ledger:**
  - AES-256-GCM with a key file rather than a password;
  - clear errors for a missing, wrong or damaged key;
  - `encrypt-ledger` converts older plain ledgers.
- **Rebuilding a lost ledger** from *k* shares: every holder's check key, the lock key and the fingerprint are recomputed, so holders' existing pages keep working.
- **Handover bundles:**
  - a folder per holder with their page, verified kit copies and a plain-language note;
  - stale shares are refused;
  - the ledger tracks which holders lack newer kits.
- **Check-ins by email** (optional):
  - SMTP sending with TLS required;
  - a small read-only IMAP client written for this project;
  - replies are matched to their check-in, checked against the holder's address and DMARC, and read carefully for exactly one code;
  - the password is never stored.

**Possible next steps** (for exploring the idea further, not a commitment)

- [ ] OAuth sign-in for mail providers that require it, and safely scheduled email check-ins
- [ ] Sharing the check-in idea with existing split-key tools, if it is useful to them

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
- **Email check-ins,** against fake SMTP and IMAP servers that run inside the tests:
  - TLS is required, and the inbox is never written to;
  - a correct reply with the original quoted passes;
  - an ambiguous reply, a reply too large to read and a new email with the right subject use no attempt;
  - a DMARC-failing forgery and a stranger's reply are ignored;
  - a failed send leaves the open check-in alone, and no reply is read twice;
  - set labels, dates, times and styles in replies are never taken for the code, and the check-in email itself contains no code-like number.
- **Handover:**
  - bundles hold byte-identical copies of the shares, pages and kits;
  - what is in two bundles is enough to recover;
  - a new kit shows as missing until holders get new bundles;
  - stale or foreign shares are refused, and a missing kit is reported.
- **Encrypted ledger:**
  - nothing private appears in the file;
  - a missing, wrong or damaged key and a tampered envelope are each caught.
- **Rebuilding a lost ledger:** from two shares of a 2-of-4 set, the *other* two holders pass check-ins with their untouched pages, and kits still lock and unlock.
- **Resharing:**
  - after a reshare, new shares open the kits and old ones don't, old pages fail check-ins and new ones pass;
  - a failed reshare (damaged kit, wrong shares, bad options, or a rename failing halfway through) leaves every file byte-for-byte unchanged;
  - an old copy of the ledger is refused.
- **Recovery in a real browser:** a test plays an heir.
  - It loads a damaged kit, tries a share from another set and a mistyped code, then adds the missing share as a file.
  - It checks that the damaged kit and a forged kit are both refused, starts over, types the missing share in over several lines, then unlocks the good one.
  - The zip the page offers must match the locked archive byte for byte (by SHA-256).
- **Page lockdown:** every inline script and style must be allowed by hash, and nothing may load from outside.
- **Kits:**
  - round trips at awkward sizes;
  - every header byte changed in turn;
  - chunks changed, swapped, truncated or extended;
  - wrong keys;
  - forged kits (made with the real public lock key but another signer) and changed signatures, refused by every command and by the page;
  - hostile archives (path escapes, links, oversized contents);
  - checks that locking leaves the original files untouched.

  All test files are generated from scratch.
- **Fuzzing** of splitting, combining and share parsing.

## Security notes

- **Post-quantum design.**
  - Check-ins use only SHA-256, HMAC and HKDF, plus Shamir sharing, which is secure without assumptions about computing power.
  - Kits use a hybrid KEM (ML-KEM-768 + X25519) that stays secure as long as either half does, and ML-DSA-65 signatures.
- **Kits are signed.** The lock key is public, so anyone with it could encrypt a fake kit for your set. Kits are therefore signed with ML-DSA-65, and a kit that isn't signed with your set's key is refused.
  - The signing key comes from the split key: its seed is kept in your encrypted ledger, and whoever unlocks derives the verification key from the shares. Nothing extra needs handing out.
  - Extraction still treats contents as untrusted, as a second line of defence.
- **Resharing needs *k* shares,** like unlocking, so it gives nobody new power. Someone with *k* shares *and* write access to your files could reshare to lock you out; an offline backup of your kits covers that. See [the design](docs/DESIGN.md#76-who-can-reshare-and-the-lockout-risk).
- **The key is always 256 random bits,** never a password. The check keys are safe to store only because of this.
- **The ledger is encrypted** with a key file kept elsewhere.
  - With both the ledger and its key, a thief learns who the holders are and could fake passing check-ins, but still can't recover any share.
  - Losing either one isn't fatal: *k* shares rebuild the ledger.
- **The biggest real-world risk is phishing:** a scammer posing as you and sending holders a fake page. The rules built into the messages and share files (only ever read back a code; no links or files; pages handed over in person) are explained in [the design](docs/DESIGN.md#75-phishing-the-main-risk).
- **Memory:** Go can't reliably wipe secrets from memory, so clearing is best effort.

## Licence

MIT; see [LICENSE](LICENSE). The licence allows any use, but this is still a proof of concept: don't use it to protect real secrets.
