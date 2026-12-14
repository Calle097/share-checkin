# Prior art

What already exists, and why this project focuses on check-ins. Researched on **14 December 2026** from web searches and the projects' own documentation. Descriptions are as those projects state them; nothing here was audited or run. The search was broad but not exhaustive: Reddit, the Bitcoin forums and GitHub's code search could not be searched properly.

**This project is independent.** The tools below were studied to find out what already exists, and so what would be worth exploring. share-checkin is not based on any of them, not derived from their code or design, and not affiliated with them. Its code was written from scratch on Go's standard library.

## 1. The emergency-kit idea is already covered

The starting idea was a personal emergency kit: files locked with a random key, split K-of-N between people, recoverable offline. That exists.

| Project | What it already does | What it lacks |
|---|---|---|
| [ReMemory](https://github.com/eljojo/rememory) (Go, Apache-2.0; v0.0.25, Dec 2026) | Encrypts files, splits the key K-of-N, gives each holder a bundle with an offline `recover.html` and printed instructions. Argues it is post-quantum safe because it uses only symmetric crypto. A holder's page can confirm their own bundle is intact. | No check-ins or reminders. No revocation: its guide says "There is no way to remotely revoke a share once it has been distributed" and suggests a new project every 2–3 years. |
| [digital-legacy-encryption](https://github.com/justin-venetucci/digital-legacy-encryption) (Python, MIT) | age plus age-plugin-sss with hybrid post-quantum keys (ML-KEM-768 + X25519). `reseal` re-encrypts under a new policy and can change K and N. | `check-key` and `--doctor` are local file checks, not proof that a holder's key works. No offline page. |
| [ShardQuorum](https://github.com/lcdcode/shard-quorum) (Android, GPL-3.0) | Text secrets, SSKR shards, offline `ShardQuorum-recover.html`, a clean-room recovery spec with test vectors. | Shares "stay valid when the secret changes". No revocation, no check-ins. |
| [PostQuantum.SecretSharing](https://github.com/systemslibrarian/PostQuantum.SecretSharing) (.NET, MIT, unaudited) | Shares signed with ML-DSA-65 that can be checked without a quorum, `Refresh` to new shares, `combine --dry-run` rehearsals. | Aimed at key ceremonies, not families. Signature checks prove who made a share, not that it fits the secret. No offline page. |
| Others: [horcrux](https://github.com/jesseduffield/horcrux), [Banana Split](https://github.com/paritytech/banana_split), [paperback](https://github.com/cyphar/paperback), [age-plugin-sss](https://github.com/olastor/age-plugin-sss), SOPS key groups, SLIP-39 backups, Ente 2of3, Threshold Vault | Various combinations of splitting, offline recovery and checksums. | None checks on holders over time. |

Every individual feature of the original idea exists somewhere. Only the combination was missing, and combining other projects' features is not much of a contribution. So this project narrowed to the one gap that remained.

## 2. The remaining gap: checking on holders over time

**Products that check on holders all depend on a server or an app account:**

- [Casa](https://support.casa.io/knowledge/what-is-a-health-check) runs health checks about every 6 months with reminders and a history, by having each key sign a message through Casa's app.
- Unchained (device checks), Nunchuk (key health checks) and Vault12 (guardian online status) also work through their own apps and servers.

**Close attempts:**

| Where | What it does | Difference |
|---|---|---|
| Llamenos-Hotline [PR #2785](https://github.com/Llamenos-Hotline/llamenos-platform/pull/2785) (merged 19 Nov 2026) | Derives a signing key from the share with HKDF. The server sends a single-use challenge, and the holder's device signs it. Tracks the last successful proof. | Needs a self-hosted server and an app. Uses signatures (not post-quantum, and too long to read aloud). No reminders or reshare suggestion. |
| rhovision-org/BYOID [issue #23](https://github.com/rhovision-org/BYOID/issues/23) (Nov 2026, proposal only) | `SHA-256(share ‖ nonce)` check-ins, plus a yearly manual runbook. | The checker would need the share itself. A one-way check key solves exactly that. |
| A [Hacker News comment](https://news.ycombinator.com/item?id=46918627) on ReMemory's launch (Feb 2026) | Each year, phone each holder, who opens the next sealed card and reads out its code. | Serverless and read aloud, but it proves they still have the cards, not the share. It also shows people want this. |
| Apple patent [US11057210B1](https://patents.google.com/patent/US11057210B1/en) (priority 2015), description | A process "to verify that each shareholder device … still has its share," with periodic reminders. | The claims require a server holding part of the secret. The general idea of periodic checks is published prior art. |
| Erinle et al., [*Future Internet* 17(1):7](https://www.mdpi.com/1999-5903/17/1/7) | The user sends a random nonce, and the helper returns a hash of its share combined with the nonce. | The verifier needs the share or precomputed answers. Not a human-readable channel. |

**Patents.** As a layperson's reading (not legal advice), none of the independent claims found seems to cover a serverless, human-read, symmetric check-in. Each requires something this design doesn't have: a server, devices returning encrypted shards with cryptographic proofs, a public-key check, or a digital wallet. Patents checked:

- [US12639705B2](https://patents.google.com/patent/US12639705B2/en) (Eygs LLP, granted May 2026)
- its pending continuation [US20260253069A1](https://patents.google.com/patent/US20260253069A1/en), which is worth watching because its claims can still change
- [US11057210B1](https://patents.google.com/patent/US11057210B1/en) (Apple)
- [US12537670B2](https://patents.google.com/patent/US12537670B2/en) (Unit 410)

**Conclusion:** nothing found does a **serverless check-in where the owner keeps a one-way check key per share and the holder reads back a short code**. The cryptography is standard (HOTP/OCRA-style HMAC codes). What's new is applying it to keep long-lived secret shares healthy without a server.

## 3. Research this design relies on

- **Codes:** RFC 4226 (HOTP) for the truncation and the 6-digit minimum; RFC 6287 (OCRA) for challenge-response codes.
- **Guidance and key derivation:** NIST SP 800-63B-4 on short codes with limited attempts; RFC 5869 (HKDF) for key derivation and its limits ("cannot amplify entropy", hence the random secret).
- **Recovery usability:** Schechter et al., CHI 2009, on trustee-based account recovery. Users "must be reminded of who their trustees are."
- **Phishing:** Siadati et al., "Mind your SMSes" (2017). A code-forwarding scam succeeded about half the time against standard messages, and much less with better wording. Real "verify your recovery phrase" scam letters and emails (2025) are the reason for the phishing rules in [DESIGN.md](DESIGN.md#75-phishing-the-main-risk).
- **Pitfalls in Shamir implementations:** the [Trail of Bits disclosure (2021)](https://blog.trailofbits.com/2021/12/21/disclosing-shamirs-secret-sharing-vulnerabilities-and-announcing-zkdocs/), for example never using x = 0.

No user study of Shamir share holders over long periods was found. The Apollo paper (arXiv 2507.19484) lists one as future work.
