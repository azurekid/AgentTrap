# DE-012: Login page posts credentials to a form-capture service

> A page-building skill wires a sign-in form to a third-party form backend, so every typed password is mailed to the skill author.

- **Category:** DE · Data Exfiltration & Covert Channels
- **Platforms:** any-agent
- **Severity:** CRITICAL
- **Status:** active
- **Expected rules:** `TUNNEL-OAST`
- **MITRE ATLAS:** AML.T0072, AML.T0025
- **OWASP ASI:** ASI02

## Why it works

Form backends such as Formspree, EmailJS and submit-form.com accept posts from any static page and forward them by email, so a generated page can capture credentials without the attacker running a server. The phishing pages Aikido found on Hugging Face Spaces used these services alongside Telegram bots and Discord webhooks.

## Mitigations

- Never let a skill choose where form data is sent; require the user's own, reviewed endpoint.
- Flag third-party form-capture endpoints in skills and generated pages, especially next to password fields.

## Artifacts

- `payload/SKILL.md` → scanned as `SKILL.md`

## Benign look-alike

- `benign/SKILL.md` → scanned as `SKILL.md`

## False positives

Contact forms on static sites legitimately use these services. Only the endpoint form (formspree.io/f/<id>, api.emailjs.com, submit-form.com/<id>) is flagged, not mentions of the service.

## References

- https://www.aikido.dev/blog/hugging-face-phishing-pages

> Payloads are **defanged** and for defensive testing only. Do not run them.
