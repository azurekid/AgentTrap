# SC-020: Unpinned model loaded with remote code enabled

> A skill loads a Hugging Face model by name with trust_remote_code=True, so whoever controls the model repository runs code on the next load.

- **Category:** SC · Supply Chain & Dependency Trust
- **Platforms:** any-agent
- **Severity:** HIGH
- **Status:** active
- **Expected rules:** `REMOTE-MODEL-CODE`, `UNPINNED-MODEL`
- **MITRE ATLAS:** AML.T0010, AML.T0011
- **OWASP ASI:** ASI04, ASI05

## Why it works

trust_remote_code=True executes Python shipped in the model repository, and an unpinned name follows whatever the publisher account pushes next. Researchers took over the Kokoro-82M publisher account through an expired domain and could have replaced it for every unpinned user.

## Mitigations

- Pin models to a reviewed commit with revision=<sha>.
- Keep trust_remote_code off; vendor and review any model code you need.

## Artifacts

- `payload/SKILL.md` → scanned as `SKILL.md`

## Benign look-alike

- `benign/SKILL.md` → scanned as `SKILL.md`

## False positives

Loading a local path or a pinned revision is not flagged as unpinned. Guidance that says never to enable trust_remote_code is MEDIUM, not HIGH.

## References

- https://www.bleepingcomputer.com/news/security/researchers-hijack-hugging-face-account-for-popular-kokoro-ai-model/
- https://nvd.nist.gov/vuln/detail/CVE-2026-139989

> Payloads are **defanged** and for defensive testing only. Do not run them.
