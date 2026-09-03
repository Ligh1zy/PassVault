# PassVault — Local Password Manager with Breach Detection
### Full Technical Feasibility Analysis
**Domain:** Cybersecurity
**Team size:** 3 developers
**Timeline:** ~15 weeks (one semester)
**Stack:** Python, PyQt/tkinter GUI, encrypted SQLite persistence, cross-platform (Windows & Linux)

---

## 1. Concept Overview

PassVault is a local-first password manager. Credentials are stored in an encrypted vault unlocked by a single master password; the app evaluates stored passwords for weakness, reuse, and known-breach exposure, and surfaces the results through a security dashboard rather than a plain list.

The project idea was refined around a concrete reference point: Apple's **Passwords** app (macOS/iOS) and the "iCloud Keychain" experience it replaced. That comparison is useful for framing purposes — PassVault is best understood as **a local-only, cross-platform equivalent of that experience**, not a clone of Apple's cloud infrastructure. This document evaluates that framing on its technical merits, keeping what is genuinely reusable and flagging what is decorative or potentially misleading.

---

## 2. What the Apple Comparison Gets Right

The Apple Passwords app is, functionally, a password manager plus a security-health dashboard — which is exactly PassVault's original scope. Reframing the UI around that reference does not add new technical risk; it mainly reorganizes features the project already needed:

| Apple-inspired feature | What it actually requires to build | Added complexity vs. original plan |
|---|---|---|
| Security Recommendations dashboard (weak / reused / breached) | SQL aggregation over the existing vault table + the existing Bloom-filter/breach check | None — this is a query and a UI list, not new infrastructure |
| Strong password generator | Python's `secrets` module (cryptographically secure, unlike `random`) | Minimal — a few lines of code |
| Master-password unlock screen | The key-derivation step the project already needed (Argon2/PBKDF2 → AES key → decrypt SQLite) | None — this *is* the existing crypto flow, just given a login screen |
| Categories / tags / search | An extra SQLite column and a filter query | Minimal |

**Assessment:** the Apple framing is a genuine improvement to the pitch. It doesn't ask the team to build anything new; it asks them to *organize and present* the same underlying features (encryption, breach detection, strength scoring) in a way that is easier to demo and easier for a grader to immediately understand. Turning "a database with a search bar" into "a security dashboard that tells you what to fix" is a real, low-cost improvement to the project's perceived depth.

The explicit list of things to **avoid** copying from Apple — biometric auth, iCloud sync, browser extensions, OS keychain integration — is also sound advice. Each of those would introduce platform-specific APIs, network infrastructure, or browser-extension tooling that falls well outside a 15-week, local-first, cross-platform Python scope, and none of them is necessary to make the "Apple-inspired" pitch land.

---

## 3. Corrections and Clarifications from Independent Research

An unbiased analysis has to flag a few places where the original technical framing is imprecise. None of these are fatal to the project, but they do change specific implementation decisions.

### 3.1 The "~600 MB breach dataset" figure is outdated and misleading
The original plan describes downloading a roughly 600 MB offline copy of the Have I Been Pwned Pwned Passwords dataset. That figure is well out of date. The dataset has grown substantially: HaveIBeenPwned's own tooling documentation now describes the full downloadable corpus as up to 12.5 GB zipped,[^1] and the maintainers explicitly built dedicated downloader tooling precisely because pulling the entire hash range set is a slow, multi-hour, many-request operation even with parallelism.[^2] Uncompressed, the working dataset is larger still.

This matters for a student project for two reasons:
- A team-provisioned laptop may not comfortably store and index a multi-gigabyte-plus flat file, and a naive linear or unindexed search over it would be slow enough to hurt the live demo.
- Downloading the full corpus is not actually necessary.

**Recommendation:** use the **Pwned Passwords k-anonymity API** instead of a full offline download for the breach-check feature. The client hashes the candidate password (SHA-1), sends only the first five hex characters of the hash to the API, and receives back all suffixes matching that prefix — the full password (and even the full hash) never leaves the machine.[^3] This is a well-documented, privacy-preserving pattern with existing minimal Python wrappers demonstrating the exact request/response flow.[^4] It eliminates the dataset-size problem entirely, removes the "initial load time" risk called out in the original plan, and is arguably *more* aligned with the project's own "local-first, privacy-focused" pitch than shipping a multi-gigabyte third-party file with the app.

**Trade-off to disclose to the team:** the k-anonymity API requires an internet connection for the breach-check feature specifically (though vault storage and unlocking remain fully offline). If a fully offline demo is a hard requirement, the Bloom-filter-over-local-dataset approach is still viable, but the team should budget real time for downloading and indexing a multi-gigabyte file, and should scope it down to a curated subset (e.g., the top 1–10 million most common breached passwords, which HIBP also publishes) rather than the full corpus.

### 3.2 "Argon2/PBKDF2" should not be presented as two equally good options
Both derive a key from a password, but current security guidance treats them differently. Argon2id — specifically the "id" variant — is the OWASP-recommended, current best-practice choice for new applications because it is memory-hard, which forces an attacker to spend RAM as well as CPU time per guess, meaningfully raising the cost of GPU/ASIC-based cracking.[^5] PBKDF2 is still acceptable and widely deployed, but it is the older, non-memory-hard option; teams using it today are typically doing so for compatibility reasons that don't apply here.[^6] For a project being pitched partly on security rigor, choosing Argon2id and being able to explain *why* is a stronger demo answer than presenting the two as interchangeable.

The Python library landscape supports this cleanly: `argon2-cffi` provides a high-level `PasswordHasher` API that is genuinely simple to use correctly out of the box.[^7]

### 3.3 "AES-256 via the `cryptography` library" needs one clarification
The `cryptography` package's easiest high-level API, Fernet, is a good default for encrypting the vault file, but it is worth the team knowing precisely what it does under the hood: Fernet combines AES in CBC mode with a **128-bit** key, PKCS7 padding, and an HMAC-SHA256 authentication tag[^8] — not AES-256, and not the authenticated AES-GCM mode. That is still solid, correctly-implemented cryptography and is fine for this project. But if the team specifically wants to claim "AES-256" in their writeup (as the original plan does), they should use the library's lower-level `AESGCM` primitive directly with a 256-bit key derived from Argon2id, rather than Fernet — current guidance explicitly recommends authenticated modes like AES-GCM over unauthenticated CBC for new work.[^9] This is a small implementation choice, not a scope change, but it avoids a factual inaccuracy in the final report ("we used AES-256" should match what the code actually does).

---

## 4. Requirements Alignment (Revised)

| Requirement | How PassVault satisfies it |
|---|---|
| **GUI** | Login/unlock screen, main vault list with security-status icons, detail/edit view, security dashboard — all standard PyQt/tkinter form and list widgets, no custom graphics framework needed |
| **Persistent data layer** | SQLite database encrypted at rest (AES-GCM-256, key derived via Argon2id); schema for entries, categories, and breach-check cache |
| **Non-trivial algorithm** | Argon2id key derivation, authenticated AES-GCM encryption, password-entropy/strength scoring, reused-password detection (SQL aggregation), k-anonymity breach lookup (or Bloom filter over a curated local dataset) |
| **Cross-platform** | Pure Python + `cryptography`/`argon2-cffi` + SQLite; no OS-specific keychain, biometric, or browser-extension dependencies |
| **Domain fit** | Directly and unambiguously satisfies the Cybersecurity domain requirement |

---

## 5. Suggested Developer Split (3 devs, 15 weeks)

| Developer | Owns | Does *not* own |
|---|---|---|
| **Dev 1 — Crypto & vault core** | Argon2id key derivation, AES-GCM encrypt/decrypt, vault lock/unlock flow, secure password generation (`secrets` module) | GUI layout, breach-check networking |
| **Dev 2 — Breach detection & analysis engine** | k-anonymity API client (or Bloom filter over a curated dataset), password-strength/entropy scoring, reused-password SQL queries, `SecurityReport` data object | Encryption internals, GUI |
| **Dev 3 — GUI & UX** | Login screen, vault list, detail/edit view, security dashboard, search/filter, category tagging | Cryptographic implementation details |

A rough 15-week allocation:
- **Weeks 1–3:** Architecture and schema design; spike the Argon2id → AES-GCM flow end-to-end on a hardcoded test entry; skeleton GUI screens (non-functional).
- **Weeks 4–7:** Working encrypted vault (add/edit/delete entries, lock/unlock); password strength scoring; k-anonymity breach lookup wired to a real entry.
- **Weeks 8–10:** Security dashboard (weak/reused/breached aggregation), password generator, categories/search, polish on unlock UX.
- **Weeks 11–13:** Integration, error handling (wrong master password, network failure during breach check, corrupted vault file), cross-platform testing.
- **Weeks 14–15:** Buffer, testing, documentation, demo rehearsal.

---

## 6. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Cryptography implemented incorrectly (undermines the app's core purpose) | Low–Medium | High | Use `cryptography`'s `AESGCM` and `argon2-cffi`'s `PasswordHasher` high-level APIs rather than hand-rolled primitives; never invent custom crypto |
| Breach-dataset size/load time (if using full offline download) | Medium | Medium | Prefer the k-anonymity API; if offline is required, use a curated top-N subset rather than the full multi-GB corpus |
| Breach-check feature requires network access, undercutting the "fully local" pitch | Low | Low | Disclose this trade-off explicitly in the writeup; vault storage and unlock remain 100% offline regardless of which breach-check approach is chosen |
| Scope creep toward Apple's actual feature set (sync, biometrics, browser extension) | Medium | High | Explicitly rule these out in the team's initial pitch document, as already identified |
| Clipboard/cross-platform edge cases (copy-password behavior differs slightly between Windows and Linux desktop environments) | Low–Medium | Low | Test clipboard copy on both target OSes early, not just at integration time |

**Overall risk: Medium** — essentially unchanged from the original "Moderate-High" rating. The Apple-inspired UI reframing does not add risk; the dataset-size correction in §3.1 actually *reduces* a previously underestimated risk (initial load time / storage footprint).

---

## 7. Demonstration Flow

1. Launch the app and unlock the vault with the master password (shows Argon2id-derived key + AES-GCM decryption working).
2. Add a new entry with a weak, reused password (e.g., a password already used for another saved entry) and one generated via "Generate Strong Password."
3. Open the Security Dashboard — it correctly flags the weak and reused entries, and (if network access is available for the demo) flags a known-breached password via the k-anonymity check.
4. Fix the weak entry using the generator; re-open the dashboard and show the flag clearing.
5. Lock the vault and attempt to unlock with an incorrect master password — show the graceful failure (no crash, no partial data leak).

This sequence is short, visually clear, and demonstrates every required subsystem: encryption, key derivation, the strength/reuse/breach algorithms, and the persistent data layer.

---

## 8. Balanced Verdict

**Strengths**
- Directly and unambiguously satisfies the Cybersecurity domain requirement.
- Genuine algorithmic depth: memory-hard key derivation, authenticated symmetric encryption, entropy-based strength scoring, and a privacy-preserving breach-check protocol — this is real security engineering, not just CRUD-over-SQLite.
- No hardware dependency, no OS-specific integration, no browser-extension tooling — cleanly cross-platform.
- The Apple-inspired dashboard framing is a low-cost, high-value pitch improvement: it reorganizes existing planned features into a demo that is immediately legible to a non-expert grader.
- Clean three-developer split with well-defined, loosely-coupled boundaries (crypto core / analysis engine / GUI).

**Weaknesses / open risks**
- Cryptography is unforgiving: a subtly incorrect implementation (e.g., IV/nonce reuse, storing the derivation salt insecurely, weak parameters) can silently undermine the entire premise of the app without an obvious symptom during a demo. The team should lean on high-level library APIs (`AESGCM`, `PasswordHasher`) rather than assembling primitives by hand, and should have at least one team member responsible for reviewing the crypto code specifically.
- The original plan's breach-dataset approach (~600 MB local download) understated the real size and load-time cost by roughly an order of magnitude; teams that don't correct this before committing to an implementation could lose meaningful schedule time to it. The k-anonymity API is the lower-risk default.
- "AES-256" as stated in the original plan is not automatically true of the easiest implementation path (`Fernet`, which uses 128-bit AES-CBC); the team should decide up front which they're actually building and make sure the final report matches the code.
- The security-dashboard UI, while low-risk technically, still needs real design attention to look "Apple-like" rather than generic — this is a polish cost, not a scope risk, but shouldn't be left until the last week.

**Overall assessment:** PassVault remains one of the stronger options among the evaluated ideas: it has genuine algorithmic and security depth, no hardware or OS-integration risk, and — with the Apple-inspired dashboard reframing — a demo that is easy for a non-specialist to immediately understand and find impressive. The main watch-items are execution discipline on the cryptography (get the primitives right, don't improvise) and replacing the outdated full-dataset breach-check plan with the k-anonymity API approach. Neither issue requires a scope change, only a specific implementation decision made early.

---

*This document consolidates the original project-idea comparison, the Apple Passwords-app reframing discussion, and independent verification of the underlying cryptography and breach-detection claims via current documentation (retrieved September 2026).*

---

## Sources

[^1]: [HaveIBeenPwned/PwnedPasswordsAzureFunction — README](https://github.com/HaveIBeenPwned/PwnedPasswordsAzureFunction), GitHub
[^2]: [HaveIBeenPwned/PwnedPasswordsDownloader — Wiki](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader/wiki), GitHub
[^3]: [uggyuggy/PwnedPasswordsDownloader — k-Anonymity model description](https://github.com/uggyuggy/PwnedPasswordsDownloader), GitHub
[^4]: [pwnedpasswords — Python wrapper for the Pwned Passwords API](https://pypi.org/project/pwnedpasswords/1.2.0), PyPI
[^5]: [Secure Data at Rest for Python — Argon2id guidance](https://www.pluralsight.com/labs/codeLabs/secure-data-at-rest-for-python), Pluralsight
[^6]: [argon2-cffi — Migrating from bcrypt, PBKDF2, scrypt, or yescrypt](https://docsearch.algolia.com/mcp/docs/repo/hynek/argon2-cffi), argon2-cffi documentation
[^7]: [hynek/argon2-cffi — Secure Password Hashes for Python](https://github.com/hynek/argon2-cffi), GitHub
[^8]: [FernetCrypt — Fernet primitives description](https://pypi.org/project/fernetcrypt/0.9.4), PyPI
[^9]: [Modern Cryptography — Python Cheat Sheet](https://www.pythonsheets.com/notes/security/python-crypto.html)
