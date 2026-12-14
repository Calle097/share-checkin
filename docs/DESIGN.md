# share-checkin design

> **Proof of concept.** This document describes an experiment to explore one idea (serverless share check-ins), not a finished product. It has not been reviewed by a cryptographer (an independent review by separate AI reviewers was done and its findings fixed, section 8, but that is not an audit), the formats may change incompatibly without notice, and nothing here should protect real secrets. The project is independent: it was designed from scratch, not based on any of the tools in [PRIOR-ART.md](PRIOR-ART.md).

## 1. The problem

Splitting a key with Shamir's secret sharing is a well-known way to back up something important without trusting any single person or place: the key is split into *n* shares, and any *k* of them rebuild it, while *k − 1* shares reveal nothing.

The weak spot is time. A split meant to last for years quietly decays: people lose USB sticks, delete emails, replace phones and forget where the paper went. Today you find out when someone tries to recover, which is when it's too late. Existing tools either don't check on holders at all, tell you to redo the whole split every few years, or check through a company's servers (see [PRIOR-ART.md](PRIOR-ART.md)).

**Goal:** let the owner confirm, every so often, that each holder still has a working share:

- without a server or account,
- without the holder ever sending their share,
- without rebuilding the key,
- in a way a non-technical holder can do in a minute.

To make the split useful, it also **locks files**: anyone with the owner's ledger can lock files into an encrypted *kit* without gathering any shares, and any *k* shares can unlock it (section 6.8).

Kits can be unlocked with the command-line tool, or by heirs **from any holder's page in a browser** (section 6.9).

When something changes (a holder loses their page, falls out of the picture, or a new holder is added), a **reshare** replaces the key and all shares, and old shares stop working for everything current (section 6.10). Remaining next steps are listed in section 9.

## 2. Roles

- **Owner:** creates the split and keeps the *ledger*, a record with one *check key* per holder. The ledger is encrypted, and its key file is kept somewhere else (section 6.11).
- **Holders:** each keep one share, as an offline HTML check-in page (section 6.7) plus a text file that serves as a printable backup.

## 3. The secret

The secret is always **256 random bits from `crypto/rand`**, never chosen by a person. The key pair that locks and unlocks kits is derived from it (section 6.8).

This matters for security: the check keys and the fingerprint (below) are one-way hashes. They are safe to store only because nobody can guess a random 256-bit value (see section 7.2).

## 4. Shamir secret sharing

- **Field:** GF(2^8) with the AES reduction polynomial x⁸ + x⁴ + x³ + x + 1 (0x11B), the field most implementations use.
- **Splitting:** each byte of the secret gets its own polynomial of degree *k − 1*. Its constant term is that byte, and its other *k − 1* coefficients are uniformly random (including the highest; forcing it to be non-zero would bias the shares).
- **Shares:** share *i* is the value of every polynomial at x = *i*, for *i* = 1 to *n*. x = 0 is never used, because f(0) is the secret.
- **Combining:** Lagrange interpolation at x = 0.
- **Constant time:** field multiplication and inversion have no branches or table lookups that depend on secret values. Inversion is a fixed chain computing a²⁵⁴.
- **No integrity:** combining wrong or too few shares silently gives a wrong secret. The rebuilt secret is therefore always checked against the ledger's fingerprint.

Limits: 2 ≤ *k* ≤ *n* ≤ 255.

## 5. Share format

### 5.1 Binary encoding (62 bytes)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 2 | magic | ASCII `SC` |
| 2 | 1 | version | `0x01` |
| 3 | 16 | set ID | random; shared by all shares of one split |
| 19 | 4 | epoch | big-endian; starts at 1 (a future reshare increases it) |
| 23 | 1 | threshold *k* | |
| 24 | 1 | total *n* | |
| 25 | 1 | index *x* | 1 to *n* |
| 26 | 32 | value | the share itself |
| 58 | 4 | checksum | first 4 bytes of SHA-256 over bytes 0 to 57 |

The checksum catches damage and typos (every single-bit flip and every one-character typo is rejected; this is tested). It is **not** a signature: someone who wants to forge a share can recompute it. Forged shares are caught only when the rebuilt secret fails to match the fingerprint.

### 5.2 Text form

`SC1-` followed by the base32 encoding (RFC 4648 alphabet `A–Z 2–7`, no padding) of the 62 bytes, in groups of five characters: 100 characters in 20 groups. Parsing ignores case, dashes and whitespace.

The **set label** shown to people, such as `4981-3D06`, is the first 4 bytes of the set ID in hex. Owner and holder compare it at handover.

## 6. How it works

### 6.1 Check key

For each share, the owner's ledger stores:

```
check key = HKDF-SHA256(
    IKM  = the share's 62-byte encoding,
    salt = set ID (16 bytes),
    info = "share-checkin v1 check-key" || 0x00 || epoch (4 bytes, big-endian) || index (1 byte),
    L    = 32 bytes)
```

The holder's side derives the same key from the share each time it answers. The key is never stored on the holder's side.

### 6.2 Challenge

A challenge is **9 uniformly random decimal digits** (from `crypto/rand`) followed by a **Luhn check digit**: 10 digits in all, shown like a phone number, `999-736-1416`. The check digit lets the holder's side reject a mistyped challenge before answering. Luhn catches every single-digit error and most swaps of neighbouring digits.

Input is normalized by removing spaces, dashes and tabs, and must then be exactly 10 ASCII digits with a valid check digit.

### 6.3 Answer

```
mac  = HMAC-SHA256(check key,
         "share-checkin v1 response" || 0x00 || set ID (16) || epoch (4, big-endian) ||
         index (1) || challenge (10 ASCII digits))
code = RFC 4226 dynamic truncation of mac, modulo 10^6, as 6 zero-padded digits
```

Dynamic truncation (RFC 4226 §5.3): take the low 4 bits of the last byte as an offset, read 4 bytes from there, drop the top bit, and reduce modulo 10⁶. The code is shown in two groups, `674 623`.

This is the same construction as the codes from an authenticator app (HOTP, RFC 4226), applied as a challenge-response, as in OCRA (RFC 6287). The only new part is that the key is derived from a Shamir share.

### 6.4 Owner-side rules (the ledger)

| Rule | Value | Why |
|---|---|---|
| Attempts per challenge | 3 | Wrong guesses are limited: 3 in a million chance per challenge. After 3 wrong codes the challenge is burned and the holder is marked **failed**. Something that isn't six digits at all is taken as a typo and uses no attempt. |
| Challenge lifetime | 14 days | Old challenges don't linger. |
| Reuse | never, per holder | An answer recorded once is useless later. |
| New challenge | replaces any open one | Only one challenge per holder is valid at a time. An expired challenge is shown as expired, not as still open. |
| Check-in interval | 365 days by default | Configurable per split. |
| "Due soon" window | 30 days before due | |

**Holder states:** `ok` (passed within the interval), `due soon`, `overdue`, `never checked`, `failed` (the latest check-in failed and hasn't been followed by a pass).

**Health:** the split is *healthy* when at least *k* holders are `ok` or `due soon`, that is, when the shares known to work still add up to enough to rebuild the key. Otherwise the status says **AT RISK** and suggests check-ins, then a reshare.

### 6.5 Secret fingerprint

```
fingerprint = HKDF-SHA256(IKM = secret, salt = set ID,
                          info = "share-checkin v1 secret-fingerprint", L = 8 bytes)
```

Stored in the ledger so that `combine` can confirm a rebuilt key is the right one without storing the key.

### 6.6 Calendar reminders

`share-checkin calendar` writes an iCalendar file (RFC 5545) with one all-day event per holder on their next due date, so any calendar app can remind the owner. No background service is needed.

### 6.7 The holder page

Each holder gets one self-contained HTML file, about 6 MB, that works offline in any modern browser. It contains:

- the holder's share, as text in a hidden element;
- **the engine:** the same Go `share`, `checkin`, `recovery` and `kit` packages the command-line tool uses, compiled to WebAssembly (`cmd/checkin-wasm`) and embedded as base64;
- Go's matching loader script (`wasm_exec.js`, copied from the Go installation that built the engine);
- a small UI script (`page/ui.js`). It only reads the number, shows messages and displays the code; it does no cryptography.

**Why WebAssembly instead of JavaScript.** Writing the check-in a second time in JavaScript would mean two implementations to keep in step. Compiling the Go code means the cryptography exists once, and a later recovery page can reuse the Shamir and decryption code as-is. The costs:

- the page is about 6 MB instead of a few kilobytes, which is acceptable for a file handed over on a USB stick;
- the engine inside the page is not readable source, but it can be rebuilt from this repository with the same Go version and compared;
- there is no independent second implementation to cross-check against. The Go tests compensate by checking against RFC test values and a separately written reference (section 8).

**Lockdown.** The page carries a Content-Security-Policy that allows no network access at all:

```
default-src 'none'; script-src 'wasm-unsafe-eval' 'sha256-…' 'sha256-…';
style-src 'sha256-…'; base-uri 'none'; form-action 'none'
```

Only the exact inline scripts and style whose hashes are listed can run, `wasm-unsafe-eval` permits compiling the embedded engine, and nothing can be fetched, loaded or sent anywhere. The page asks for one thing only: a 10-digit number, filtered to digits as it is typed.

**What the holder sees:**

- the set label and share number;
- the fixed warning (section 7.5);
- one input and one button;
- the 6-digit code, with "read this code back… never send this file".

Mistyped numbers are caught by the check digit and get a plain-language message.

**Building.** `go generate ./page` builds the engine and copies the loader into `page/assets/`, where they are embedded into the command-line tool. These generated files are not committed. Without them, `split` writes only the text files and says how to add the pages.

### 6.8 Locking files into a kit

**Keys.** The split secret also determines a key pair for HPKE (RFC 9180):

```
unlock key = KEM.DeriveKeyPair( HKDF-SHA256(IKM = secret, salt = set ID,
                                            info = "share-checkin v1 kem-ikm", L = 32) )
lock key   = the public half, stored in the ledger
```

The suite is the hybrid **ML-KEM-768 + X25519** KEM (`MLKEM768X25519` in Go's `crypto/hpke`, the construction also known as X-Wing), HKDF-SHA256 and AES-256-GCM. A hybrid KEM stays secure as long as *either* ML-KEM or X25519 does: a quantum computer that breaks X25519 still faces ML-KEM, and an unexpected weakness in the newer ML-KEM is still covered by X25519.

**Locking needs no shares.** `lock` only uses the public lock key from the ledger. **Unlocking needs the secret,** rebuilt from *k* shares.

**Kit format** (integers big-endian):

| Field | Size | Notes |
|---|---|---|
| magic | 5 | ASCII `SCKIT` |
| version | 1 | `0x02` (version 1 kits were unsigned and are refused) |
| set ID | 16 | which split can open it |
| epoch | 4 | |
| KEM, KDF, AEAD IDs | 2 + 2 + 2 | the HPKE suite; anything else is refused |
| chunk size | 4 | 65,536 |
| salt | 16 | random, for the payload key |
| enc length, enc | 2 + 1,120 | HPKE encapsulated key |
| wrapped key length, wrapped key | 2 + 48 | the data key, sealed with HPKE |
| signature algorithm, length, signature | 2 + 2 + 3,309 | ML-DSA-65; see section 6.13 |
| chunks | … | the encrypted archive |

- **Data key:** each kit gets a fresh random 256-bit data key. It is sealed with HPKE (`info = "share-checkin v1 kit"`), with every header byte up to and including `enc` as additional data. Changing any of those bytes stops the kit from opening, and this is tested for every byte. Because the files are encrypted under a data key rather than directly under the lock key, a future reshare can re-wrap the 48-byte key without re-encrypting the files.
- **Payload:** the payload key is `HKDF-SHA256(data key, salt, "share-checkin v1 payload")`. The archive is split into 64 KiB chunks, each sealed with AES-256-GCM using the nonce `11-byte chunk counter || final flag`. This is the STREAM construction, as used by age and Tink. Reordering, removing, duplicating or truncating chunks is detected, including truncation exactly at a chunk boundary.
- **Archive:** the files are a zip archive (Deflate), with names relative to each locked file or folder and modification times kept. Empty folders are not stored.

**Safety rules in the tool:**

- `lock` only reads its inputs and writes a new kit file through a temporary file that is renamed at the end. It never overwrites, and it never changes or deletes the originals. It claims the output name first, so nothing else can take it meanwhile, and a kit written into a folder that is being locked leaves itself out.
- `lock` refuses to leave anything out silently. If an input folder holds something that can't go into a kit (a link, a device), it stops and lists it; `-allow-skipped` locks the rest anyway and still lists what was skipped.
- `lock` refuses an unencrypted ledger and an out-of-date one (section 6.11), because the lock key comes from the ledger.
- `unlock` decrypts and verifies the **whole** kit before extracting anything. It then extracts into a **new** folder, through a temporary folder that is renamed only on success.
- Shares for unlocking can be the text files or the holders' HTML pages.

**Hostile kits.** The lock key is public, so anyone who has it can *encrypt* a kit for the set. Kits are therefore **signed** (section 6.13), and a kit without the owner's signature is refused. As a second line of defence, extraction still treats archives as untrusted:

- names that could escape the folder are refused: `..`, absolute paths, drive letters, and Windows device names (including `CONIN$`, `CONOUT$`, `COM0` and `LPT0`) and alternate data streams;
- symbolic links are refused;
- files are created only if they don't already exist;
- total size and entry count are capped, measured on the actual bytes written rather than the archive's own claims.

**Portable names.** File names are checked once, by the same rules everywhere: when locking (so a kit is never made that can't be restored), before extracting on the command line, and in the browser before offering a download. A name must be relative, without `.` or `..` parts, without characters Windows forbids (`\ : < > " | ? *` and control characters), without Windows device names (`CON`, `NUL`, `COM1` and so on, also with an extension), and without parts ending in a dot or space. The command line also applies its own operating system's rules on top.

**Size limit.** Unlocking keeps the archive in memory, so this proof of concept caps a kit at 256 MB of files.

### 6.9 Recovering from the page

Any holder's page can open a kit, so heirs need no program, only a browser. The page has a **"Recover the locked files"** section, collapsed by default and clearly separate from the check-in, which says that a check-in never asks for this.

1. Choose the locked kit file (`.sckit`).
2. Add the other holders' pages or share files with a file picker, or type a share code from a printed copy (over several lines, with or without dashes, is fine). The page's own share is already counted. Each share is checked as it's added: a share from another set, a duplicate, or a code with a typo gets a plain-language message, and when several files are chosen at once, every problem is shown. **Remove the added shares** starts over with the page's own share.
3. Once enough shares are added, **Unlock** rebuilds the secret and decrypts the kit. As in the command-line tool, nothing is shown until the whole kit has verified.
4. The page lists the files inside and offers the archive as a zip download, `set-<label>-files.zip`. The operating system opens it like any other zip.

All of this runs in the engine, using the same `recovery` and `kit` code as the command line; `ui.js` only moves bytes and text between the page and the engine. Files are read locally with the browser's file APIs, and the Content-Security-Policy still forbids any network access. Before offering the download, the page checks the archive with the same portable rules as section 6.8. The download is then the verified archive, byte for byte as it was locked.

**Limits:** a kit of up to about 330 MB. Large kits take a few seconds, because the engine runs without the processor's AES instructions.

### 6.10 Revoking and resharing

**Purpose:** replace a lost or untrusted share, remove or add holders, or change *k*, so that **old shares stop opening anything current**.

```
share-checkin reshare -ledger ledger.json -out new-folder [-remove 2] [-add "Holder 4"] [-k 3]
                      [-kit extra.sckit] [-reason "lost USB stick"]  <k current share files>
```

**Steps:**

1. Rebuild the current secret from *k* shares of the current epoch, and check it against the ledger's fingerprint.
2. Make a **brand-new random secret** for epoch *e* + 1 and split it for the new holder list and threshold. The set ID stays the same; the epoch number goes up. Holders keep their labels; numbering follows the new list.
3. **Kits.** `lock` records every kit it makes in the ledger, with its path and an ID derived from the kit's salt. Records are kept **by path**: a copy of a kit named with `-kit` gets a record of its own and never takes over the original's. The reshare takes every recorded kit of the current epoch, plus any named with `-kit`. A recorded kit that is missing is listed; one that is there but can't be read stops the reshare before anything changes. Each kit is **fully verified** and a **re-wrapped** copy is prepared next to it, in a single pass over the file:
   - the encrypted chunks are copied byte for byte, as they are read and verified;
   - only the 48-byte sealed data key is re-sealed to the new lock key, and the header's epoch is updated;
   - the new signature is written last (section 6.13).

   No file contents are decrypted to disk or re-encrypted.
4. **Commit, only once all of the above succeeded, and all or nothing:**
   - write the new shares and pages;
   - for each kit, move the original aside to a backup name, then rename its re-wrapped copy into place;
   - move the ledger to the new epoch (new check keys, lock key and fingerprint, with the old epoch kept in its history along with the reason) and save it;
   - only then delete the backups. If a backup can't be deleted, the tool says so, because the old shares open it.

   If any step of the commit fails, everything done so far is put back: the original kits return to their names, the new shares are deleted, and the ledger stays as it was.

**Why a new secret, not a re-split of the old one.** Re-splitting the same secret (proactive refresh) makes old and new shares incompatible with each other, but *k* old shares would still rebuild the secret and open everything. With a new secret, even *k* old shares open nothing current.

**Failure changes nothing.** If a share is wrong, a kit is damaged or an option is invalid, the reshare stops before the commit step. If a rename fails during the commit, the commit is undone. The tests check both, including a simulated failure halfway through the renames: the ledger and every kit stay byte-for-byte identical, and no folder, temporary file or backup is left behind. One window remains: a crash or power cut *during* the commit can't be undone by the program itself. Nothing is lost then, since every original is either in place or under its `.pre-reshare-…` backup name, but putting things back is manual in this proof of concept.

**An old ledger can't undo a reshare.** A restored backup of the ledger from before a reshare would still hold the old lock key: kits locked with it would open with the revoked shares. So `lock`, `reshare` and `handover` first look at the kits the ledger lists, and refuse if any of them is of a newer version than the ledger. `status` warns about it.

**The limits of revocation without a server:**
- Copies of a kit made before the reshare (backups, copies given to holders) are untouched and **still open with the old shares**. The tool says so, lists recorded kits it couldn't find, and tells holders to destroy old pages and printed copies.
- Only the copies the owner controls can be revoked. This is inherent to any offline design.

**Holder-facing versioning.** Pages, share files and check-in messages show the epoch as a **version number**, and say "if you are given a newer version, destroy this one". After a reshare, old pages fail check-ins, because the check keys are new.

**A reshare needs *k* current holders,** the same quorum as unlocking (section 7.6). That is why check-ins matter: they tell you while you still have *k*.

### 6.11 The encrypted ledger

The ledger holds the holder list, the check keys, open challenges, check-in history and kit paths. None of it opens a kit or rebuilds a share (section 7.2), but it is private, and it would let someone fake passing check-ins. So it is stored encrypted.

**A key file, not a password.** `split` creates a **ledger key**: 256 random bits in a small text file, `ledger-key.txt`, written as `SLK1-…` with a checksum against typos. There is nothing to guess. The protection comes from keeping the key file *apart from* the ledger: on a USB stick, in a password manager, or printed. Commands take it with `-key`, or from the `SHARE_CHECKIN_KEY` environment variable. A password option with a slow key-derivation function could be added later, but this project's starting point is that passwords are the weak point, so it uses a key file.

**Format.** The encrypted ledger is a JSON envelope: format, version, set label, key ID, nonce and ciphertext.
- The ciphertext is the plain ledger JSON sealed with AES-256-GCM under `HKDF-SHA256(key, info = "share-checkin v1 ledger-encryption")`, with a fresh random nonce on every save.
- The envelope's other fields are the additional data, so changing the visible set label, for example, makes the ledger fail to open.
- The key ID (4 bytes of a hash of the key) lets the tool say "this key file belongs to a different ledger" instead of "damaged".

**Older ledgers.** Plain ledgers from earlier versions still load. `status` warns about them, and `encrypt-ledger` converts one. But when a key is given (with `-key` or the environment variable), a plain ledger is **refused**: someone may have put it in place of the encrypted one, with a lock key of their own. For the same reason `lock` never uses a plain ledger.

**Losing the ledger or its key.** *k* shares determine the whole sharing polynomial, so they determine every share of the set (`shamir.Interpolate`). `rebuild-ledger` uses this to recompute every holder's share and from it their check key, plus the lock key and the fingerprint, then writes a new ledger with a new key file. Holders keep their pages and pass check-ins against the rebuilt ledger.

What can't be recovered:
- the check-in history;
- the holders' labels, which can be given again with `-labels`;
- the list of kits. Kits named with `-kit` are verified and recorded.

Checking the shares:
- With exactly *k* shares, a wrong share can't be detected from the shares alone; naming a kit proves them.
- With more than *k*, the extra shares are cross-checked against the polynomial.

Like a reshare, a rebuild brings *k* shares together on one computer.

### 6.12 Handing over pages with kit copies

Recovery needs the kits as well as *k* shares, and someone has to know where the kits are. A kit is useless without *k* shares, so the simplest answer is to give **every holder a copy of every kit, together with their page**.

```
share-checkin handover -ledger ledger.json -shares <folder with share-N.txt/html> -out bundles [-holders 2,3]
```

**What's in each folder.** `handover` writes one folder per holder, such as `holder-2-Holder-B` (the label is added when it makes a safe name). It contains:
- `share-N.html` and `share-N.txt`: the page and the printable share;
- `kits/`: a copy of every kit of the current epoch that the ledger knows about (one copy of each, even if the ledger knows it at several paths). Each copy is verified by SHA-256 against the original, and same-named kits from different folders are kept apart;
- `READ-ME-FIRST.txt`: a plain-language note for the holder and for whoever may one day recover. It covers what each file is, how to keep it safe, what a check-in is (and that it never asks for anything else), and the recovery steps, with this holder's set label, version, holder number and threshold filled in.

**Checks first, all or nothing.**
- Every share file copied into a bundle, the text file *and* the page, must produce that holder's check key in the ledger, so a page from before a reshare, or from another set, can't end up in a bundle, even next to a current text file.
- An out-of-date ledger is refused (section 6.10), and a holder named twice in `-holders` gets one bundle.
- If anything fails, no bundle folder is left behind.
- Recorded kits that can't be found are reported, not silently dropped. A kit that is there but can't be read stops the handover.

**Keeping bundles current.** The ledger records which kits each holder's latest bundle contains. When you lock a new kit, `status` lists the holders whose bundles lack it, and `-holders` prepares new bundles for just those holders. A reshare starts the record afresh, because new pages have to be handed over anyway.

**Why folders, not kits inside the pages.** A page could carry the kits embedded in itself, but kits change, can be large, and there can be several. A folder keeps the page small and the kits as ordinary files, and needs no change to the page. Embedding small kits remains a possible refinement.

The owner still decides how the bundle reaches the holder. The tool's rule is "in person", and the folder, which holds every holder's share, should be deleted from the owner's computer afterwards.

### 6.13 Signed kits

**The problem.** The lock key is public by design, so locking needs no shares. But then anyone who gets hold of the ledger's lock key can build a kit that decrypts correctly for the set. Someone could plant such a kit next to holders' pages, with misleading documents or a harmful file inside, and recovery would open it as if it were genuine.

**The answer: kits are signed by the owner** with **ML-DSA-65** (FIPS 204), the post-quantum signature standard, from Go's standard library.

```
signing seed = HKDF-SHA256(IKM = secret, salt = set ID, info = "share-checkin v1 signing-seed", L = 32)
signing key  = ML-DSA-65 key from that seed
signature    = ML-DSA-65(context "share-checkin v1 kit",
                         SHA-512("share-checkin v1 kit-digest" || every header byte before the signature || every chunk as stored))
```

**Where the keys live:**
- **Signing.** The seed is stored in the ledger, which is encrypted (section 6.11), so `lock` signs without gathering any shares. Like the lock key, it is derived from the secret.
- **Verifying.** Whoever unlocks a kit has rebuilt the secret from *k* shares, so they **derive the verification key themselves**. No key has to be embedded in pages, handed out, or trusted separately. A holder's page checks signatures the same way.
- **After a rebuild.** `rebuild-ledger` recreates the same seed from *k* shares, so kits made before a lost ledger still verify.
- **After a reshare.** The new secret gives a new signing key, and every re-wrapped kit is **re-signed**: the re-wrap first verifies the old signature, then signs the new header and the unchanged chunks.

**Placement.** The signature sits in the header, so the reader's "final chunk at end of file" rule still holds. It covers the header and every chunk, but it can only be computed after the last chunk. `lock` therefore writes a placeholder and fills it in once the kit is complete, writing to the temporary file before it is renamed into place. The reader hashes the chunks as it decrypts and checks the signature at the end. As always, nothing is trusted or extracted before the whole kit has verified.

**What a valid signature proves:** the kit was made by someone holding this set's signing seed, which means the owner (through the ledger and its key file) or a group of *k* holders together. Either could already read everything, so they can't use a signature to gain anything.

**What it doesn't prove:** that the owner meant every file inside to be trusted. A stolen ledger *and* key file would also allow signing (section 7.2).

### 6.14 Check-ins by email (optional)

Phoning every holder doesn't scale and is easy to forget, so check-ins can also run by email:

```
share-checkin email-setup  -ledger L -from "You <you@example.com>" -smtp smtp.example.com:587 -imap imap.example.com:993
share-checkin holder-email -ledger L -holder 2 -email holder2@example.org
share-checkin email-send   -ledger L        # challenges to everyone due (or -holders 2,3)
share-checkin email-check  -ledger L        # read the replies, verify the codes
```

**The pieces:**
- **Sending:** SMTP with Go's `net/smtp`. TLS is required: either from the start or via STARTTLS, and the tool refuses to send to a server that offers neither. `email-setup -smtp-tls` chooses: `auto` (TLS from the start on port 465, otherwise STARTTLS), `starttls` or `tls`. Every connection has a time limit, so a server that stops answering can't hang the tool.
- **Reading:** a small IMAP client written for this project (Go has none). It signs in, opens the inbox with `EXAMINE`, which is **read-only**, searches by subject, and fetches with `BODY.PEEK[]`. It never marks, moves or deletes anything. Responses are size-limited: a message over 25 MB is read only as far as its header and reported to the owner, so one huge message can't stop the others being read. Replies are dated and ordered by when the server received them (IMAP `INTERNALDATE`), not by the sender's own Date header.
- **Password:** never stored. It is read at run time from `SHARE_CHECKIN_MAIL_PASSWORD`. Providers' "app passwords" work. Providers that only allow OAuth sign-in (such as Outlook.com) are not supported by this proof of concept.
- **Stored in the encrypted ledger:** the mail settings and the holders' addresses. A reshare carries them over.

**The email** is plain text, with no links and no attachments, keeping to the phishing rules of section 7.5. It says which page to open and which number to type, and asks for a reply with only the code. Its subject carries a tag such as `Share check-in [4981-3D06 v1 #2]`, and the tool remembers its Message-ID. **It deliberately contains no six-digit number,** so a quoted copy in a reply can't be mistaken for the code.

**Sending, without disturbing a check-in in progress.** A new challenge replaces the holder's open one only once its email has been sent, so a failed send leaves everything as it was. Without `-holders`, `email-send` also leaves out holders in the middle of a check-in, emailed or in person, and says so; naming a holder sends to them anyway. A holder named twice gets one email.

**Reading a reply:**
1. **Match it to the check-in.** A reply counts only if its In-Reply-To or References header points at the check-in email. The subject alone is never enough, because anyone can copy it. A message from the holder's own address that has the subject but isn't a reply (a new email, say) is shown to the owner with the `verify` command to run, but no code is read from it.
2. **Check the sender.** The reply must come from the holder's address. A reply that the receiving server marks as failing **DMARC**, so probably forged, is ignored.
3. **Find the code.** Quoted text is set aside: lines starting with `>`, everything after "On … wrote:" or the same line in several other languages ("schrieb", "skrev", …), and everything after a forwarded or original-message separator or a quoted `From:` header block. Styles and scripts in HTML replies are dropped. In what's left, a code must be written exactly as `123456`, `123 456` or `123-456`, standing on its own: a run like `999-736-1416` counts as one ten-digit number, and a number with a letter, digit or symbol such as `#`, `/`, `:` or `%` attached (part of a set label, a date, a time, a colour or an amount) doesn't count. Numbers that appear in the check-in email itself never count either.
4. **Never guess.** Only if exactly one code is found is it checked. That uses one of the three attempts, as in a check-in by phone. Anything unclear is reported for the owner to read, and **no attempt is used**. Every reply is remembered, so none is read twice.

**Why the email channel doesn't need to be trusted.** The code can only be computed from the holder's share, so:
- someone who reads or forges emails, or even controls the owner's mailbox, can't make a check-in pass;
- the worst they can do is hide replies, or send wrong codes that use up attempts. That shows up as a failed check-in, and the owner then talks to the holder;
- the challenge and the code reveal nothing about the share (section 7.3).

What email does add is a new habit for holders, so the phishing rules matter more (section 7.5): a check-in email never contains a link or a file, and only ever asks for a code.

**Running it regularly.** `email-send` and `email-check` can be scheduled, for example with Windows Task Scheduler, with the ledger key and mail password given through environment variables. Doing that safely on a shared computer is left open.

**Tested** against fake SMTP and IMAP servers that run inside the tests (`mailer/mailtest`): TLS with a throwaway certificate, STARTTLS and TLS from the start, sign-in, read-only access enforced by the fake, and realistic replies. Real providers have **not** been tried, which would need a real account and real email.

## 7. Security analysis

### 7.1 What a check-in proves

It proves the holder can still compute the right answer from their share today.

It does **not** prove that the share hasn't been copied, that the holder will cooperate in a recovery, or that nobody else has it too. (Strictly, it proves possession of the check key, which only the share produces. Someone who kept only the check key would also pass, but that is no easier than keeping the share.)

### 7.2 If the ledger is stolen

The ledger is encrypted (section 6.11), so the ledger file alone gives a thief nothing beyond the set label. With the ledger *and* its key file, they get the holder list, their labels, the kit paths and the check keys:

- **They can fake passing check-ins** for those holders. The owner would then believe a share is fine when it may not be. This is why the key file should be kept apart from the ledger.
- **They can sign kits** that will verify as the owner's (section 6.13), and lock new ones. They still can't open any kit.
- **They cannot recover any share.** With *k − 2* or fewer other shares, the target share is uniformly random, and a one-way hash of it reveals nothing.
- **With *k − 1* shares,** the remaining share is fixed by the secret, so the check key (and the fingerprint) become a way to test guesses at the secret. That is infeasible because the secret is 256 random bits: 2²⁵⁶ guesses, or about 2¹²⁸ for a quantum computer using Grover's algorithm. **This is why the secret must never be a password or other guessable value.**

### 7.3 Guessing and replay

- **Guessing the code:** 1 in a million per try, 3 tries per challenge. RFC 4226 sets 6 digits as the minimum, and NIST SP 800-63B-4 accepts 6-digit codes when attempts are limited.
- **Replay:** challenges are random (10⁹ possibilities), single-use and short-lived. An attacker who tricks a holder into answering their own challenges can't predict the one the owner will use.
- **Eavesdropping:** a recorded challenge and answer reveals at most about 20 bits about a 256-bit check key, and nothing about the share.

### 7.4 Post-quantum

Check-ins use only SHA-256, HMAC-SHA256 and HKDF-SHA256, plus Shamir sharing, which is information-theoretically secure.

Kits use the hybrid ML-KEM-768 + X25519 KEM (section 6.8). Its X25519 half is the kind of public-key maths a quantum computer could break, but the ML-KEM half is designed to resist it, and the hybrid holds as long as either half does. Kits are signed with ML-DSA-65 (section 6.13), a post-quantum signature scheme.

The public lock key is a one-way function of the secret, like the check keys and the fingerprint (section 7.2). Breaking its X25519 half would reveal only an X25519 private key derived from the secret through a hash, not the secret.

### 7.5 Phishing: the main risk

Real scams already send fake "verify your recovery phrase" letters and emails. A check-in teaches holders to open their share page and type something in on request, which a scammer posing as the owner could exploit by sending a fake page that steals the share. Studies of code-forwarding scams found that clear wording reduces their success a lot.

The design's defences:

1. **Holders only ever read back a 6-digit code.** Neither the page nor the owner ever asks for the share itself.
2. **A fixed warning** on every share and page: *"Nobody, including the person who gave it to you, will ever ask you to send this share, type it into a website, or photograph it. During a check-in you only read back a 6-digit code."*
3. **Digits only.** Check-in messages contain a number and nothing else: no links and no files. The tool's message template says to ignore any check-in that includes either.
4. **Pages are handed over in person,** never sent by email or link. Owner and holder compare the set label at handover. (Not enforceable by software; it's a rule the tool states.)
5. **A check-in never approves a recovery.** Recovery must always involve a separate confirmation of who is asking, in person or by calling back.

**Residual risk:** a holder who is persuaded to open a fake page sent by a scammer. Only the habits above protect against that.

### 7.6 Who can reshare, and the lockout risk

- **No new power.** Resharing needs *k* current shares, exactly like unlocking, so it gives nobody power they didn't already have. Someone able to force a reshare could just as well force an unlock.
- **One new risk: lockout.** Without resharing, an attacker with *k* shares can *read* the kits, but the holders' own shares keep working. With resharing, an attacker who also has *write access* to the owner's kit files and ledger could reshare and lock the owner out. Anyone with that write access could already delete or ransom the files, so the added harm is small, and an **offline backup of the kits** (still openable with the current shares) cancels it.
- **Exposure during a reshare.** During a reshare, *k* shares and both secrets are on one computer, and new pages have to be handed out. Reshares should be rare: for a lost share or a changed holder list, not routine.

### 7.7 Implementation limits

- **Memory:** Go can't reliably wipe secrets from memory, and on Windows the page file and hibernation file add risk. Buffers are cleared where practical (`clear`), as a best effort only.
- **Files:** share files and holder pages are plain files by design. They have to work for their holders without any other key.

## 8. Testing

The code is checked against outside references, not only against itself:

- GF(2^8) multiplication against FIPS-197 known answers, plus an exhaustive comparison of all 65,536 products with a separately written reference implementation. Inversion is checked for every non-zero element.
- Shamir: a vector worked out by hand; every subset of shares for every *k*-of-*n* up to 6; 255-of-255; a chi-square test that fewer than *k* shares are uniformly distributed whatever the secret.
- Share format: every single-bit flip and every one-character typo is rejected.
- Truncation against the RFC 4226 test values; a hand-written HKDF against RFC 5869 test case 1, which then recomputes the check key and answer from this document.
- Ledger rules, the command-line flow end to end, and fuzzing of splitting, combining and share parsing.
- **Kits:**
  - round trips at awkward sizes (empty, 1 byte, one byte under and over a chunk, exact multiples), with large and tiny writes;
  - every header byte changed one at a time, the signature included;
  - chunks changed, swapped, cut at and inside chunk boundaries, or extended;
  - wrong keys;
  - **forgeries**, made with the set's real lock key but another signer, and changed signatures. These are refused by the kit reader, by recovery, by `unlock`, `reshare -kit` and `rebuild-ledger -kit`, and by the holder page in the browser, which also must not offer the forged contents. Re-wrapped kits verify only with the new key;
  - archives with hostile names, links, and contents over the limits, with checks that nothing is written outside the output folder and no partial output is left;
  - inputs confirmed unchanged after locking;
  - the full `split`, `lock`, `unlock` flow using a text share plus a holder page.

  All test files are generated from scratch.
- **The holder page in a real browser.** The test opens a generated page in headless Chrome (or Edge), types challenges into it, and presses the button. The codes it shows must equal the Go codes, and mistyped or short numbers must produce the right messages. Separate tests check that every inline script and style is allowed by hash and that the page loads nothing from outside.
- **Recovery in a real browser.** A second browser test plays an heir. It:
  - loads a damaged kit;
  - tries a share from another set and a mistyped code;
  - adds the missing share as a file, together with a file that holds none (which must still be reported);
  - checks that the damaged kit is refused;
  - removes the added shares, types the missing share in again over several lines;
  - switches to the good kit and unlocks.

  The SHA-256 of the zip the page offers must equal that of the archive that was locked.
- **Resharing:**
  - re-wrapped kits open with the new shares (with the original contents) and not with the old ones;
  - an untouched pre-reshare copy still opens with old shares (the documented limit);
  - old pages fail check-ins and new ones pass;
  - new kits use the new lock key, and old shares can't reshare again;
  - missing and `-kit` kits are handled, and a second reshare re-wraps both a kit and its `-kit` copy again;
  - a damaged kit, another set's shares, too few shares or bad options leave every file byte-for-byte unchanged;
  - so does a rename failing halfway through the commit (simulated), and a read-only kit reshares with no backup left behind;
  - an old copy of the ledger is refused by `lock`, `reshare` and `handover`, and `status` warns about it.
- **Encrypted ledger:**
  - no label, check key or lock key appears in the file;
  - round trips, and saving again stays encrypted;
  - a missing, wrong or damaged key, and a tampered set label or ciphertext, each give their own error;
  - a key-file typo check, and plain ledgers still loading and converting, but refused when a key is given and by `lock`.
- **Email check-ins:**
  - sending refuses servers without TLS, untrusted certificates and header injection;
  - reading works with plain, multipart (quoted-printable) and base64 HTML replies;
  - a table of reply texts checks the code extraction, including quoted challenges in several languages, two codes, phone numbers, set labels, dates, times, colours and HTML styles;
  - the check-in email itself contains no code-like number, checked for 5,000 random set labels, versions, holders and challenges;
  - an end-to-end run covers a correct reply with the original quoted, an ambiguous reply (no attempt used), a DMARC-failing forgery and a reply from a stranger (both ignored), no reply read twice, and nothing re-sent to holders who are waiting;
  - a second run covers an in-person check-in left alone, a failed send that changes nothing, a new email with the right subject (shown to the owner, never read), the same from a stranger (ignored), and a reply too large to read (reported, no attempt used);
  - a server that stops answering times out, a lost connection after the message was accepted still counts as sent, and addresses can't inject headers;
  - the fake IMAP server refuses any write, and the tests confirm the client never tries one.
- **Handover bundles:**
  - shares, pages and kits are copied byte for byte (kit files with the same name are kept apart);
  - recovery works from what two bundles contain;
  - a new kit is reported as missing until those holders get new bundles;
  - stale shares from before a reshare (also an old page next to a current text file), another set's shares, unknown holders and an existing output folder are refused, with nothing left behind;
  - a missing kit is reported, and a holder named twice gets one bundle.
- **Files:** `lock` into a folder that is being locked leaves the kit out of itself; `split` leaves nothing behind when it can't write the key file where asked; `page` and `calendar` never overwrite a file; a mistyped code uses no attempt.
- **Rebuilding a lost ledger:** from shares 1 and 3 of a 2-of-4 set, holders 2 and 4 then pass check-ins with their untouched pages. `combine` confirms the fingerprint, and a kit locked with the rebuilt ledger opens with the original shares. Another set's shares and an inconsistent extra share are refused.
- **Recovery logic and names:** every combination of shares; mixed sets, epochs and duplicates; another set's kit. A table of portable and non-portable file names, and archive checks that reject such names on every system, not just the one running the tests.

**Independent review.** Once the features were complete, the code was reviewed by three separate AI reviewers, one each for the cryptography, the files and command line, and the page and email. Each read the code fresh, without the author's reasoning. Every finding was checked against the code before being fixed. They included:
- a kit copy named with `-kit` taking over the original's ledger record, so a second reshare would have skipped the original (high);
- an old ledger backup, or a plain ledger swapped in for the encrypted one, being used to lock new kits;
- a failed rename halfway through a reshare leaving kits and ledger on different versions;
- set labels, dates and HTML styles in a reply being read as the code, and the subject alone being accepted as a match;
- one oversized email stopping all replies being read, a mail server able to hang the tool, and a failed send replacing an open challenge;
- an old page slipping into a handover bundle next to a current text file;
- a test that failed intermittently (colliding Message-IDs) and a test check that could never fail.

All are fixed, with tests for the ones that can be tested. This review is **not** a professional security audit, and the project is still a proof of concept.

## 9. Possible next steps

These would extend the experiment. They are not a commitment.

1. **OAuth sign-in** for mail providers that no longer accept app passwords, and safe scheduling of the email commands.
2. **Sharing the check-in idea** with existing split-key tools, if it is useful to them. This project is a standalone exploration and doesn't depend on any of them.

## 10. Open questions

- What check-in interval works for families: yearly, or every six months?
- Should a check-in also confirm that the holder knows *where* their page is (a recovery rehearsal), and how would that be recorded?
- How should the tool handle a holder who has died or can't be reached? That is a reshare, but the user experience needs thought.
