# Security Policy

PromptShield is security software: a vulnerability in it can leave the
applications it protects exposed. Reports are welcome and taken seriously.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request.**

Report privately through GitHub's security advisory form:
**Repository → Security → Advisories → Report a vulnerability.**

Please include:

- the affected package(s) and version or commit;
- what an attacker can achieve, and under which configuration;
- a minimal reproduction (code, request body, or replay fixture);
- whether you believe the issue is already being exploited.

Do not include real secrets, personal data, or data you are not authorised to share.

### What to expect

| Step                                       | Target                      |
| ------------------------------------------ | --------------------------- |
| Acknowledgement                            | within 3 business days      |
| Initial assessment and severity            | within 10 business days     |
| Fix or mitigation for high/critical issues | within 30 days, if feasible |
| Public advisory and credit (if wanted)     | when a fix is released      |

These are goals of a volunteer-maintained project, not contractual commitments.
We will keep you informed and agree on a disclosure date with you.

## Scope

In scope:

- **Bypasses of a documented guarantee**: for example a limit that is not
  enforced, an admin endpoint reachable without an admin key, a redaction that
  leaks the original value into events or logs, SSRF through the proxy's
  upstream handling, canary values persisted in plain text.
- **Denial of service** through algorithmic complexity (ReDoS, unbounded
  decoding, unbounded memory) in any input path.
- **Information disclosure**: prompt content, secrets or credentials appearing
  in logs, events, metrics labels, error responses or the dashboard by default.
- **Authentication and authorisation flaws** in the proxy, the admin API or
  the dashboard.
- Vulnerable dependencies that are reachable from PromptShield code.

Out of scope (please open a regular issue or a false-negative report instead):

- **Detection misses that do not break a documented guarantee.** PromptShield's
  detectors are probabilistic; an attack that evades them is expected to exist
  (see [known limitations](docs/security/known-limitations.md)). Systematic
  evasions of a whole attack family are still very valuable: report them with
  the false-negative issue template, or privately if you prefer.
- Issues requiring an attacker who already controls the host, the
  configuration, the Redis/PostgreSQL credentials or the admin key.
- Missing hardening on deployments that ignore the
  [deployment guide](docs/guides/deployment.md) (for example running the proxy
  with `PROMPTSHIELD_ALLOW_UNAUTHENTICATED=true` in production).

## Supported versions

Before 1.0, only the latest released minor version receives security fixes.

## Safe harbour

We will not pursue legal action for research that:

- is conducted in good faith against your own deployment or a local setup;
- avoids privacy violations, data destruction and service degradation;
- does not exploit a finding beyond what is necessary to demonstrate it;
- is reported privately and given reasonable time to fix.

## Security design

PromptShield's own security model is documented in:

- [Threat model](docs/security/threat-model.md): assets, trust boundaries, threat actors, scenarios and mitigations
- [Data handling](docs/security/data-handling.md): what is stored, for how long, and how to minimise it
- [Fail-open / fail-closed behaviour](docs/security/threat-model.md#9-fail-open--fail-closed-behaviour)
- [Known limitations and bypass classes](docs/security/known-limitations.md)
- [Secure deployment](docs/guides/deployment.md)

Detection results are risk signals, not proof that content is safe. PromptShield
cannot protect an application from vulnerabilities outside its integration
boundary, such as over-privileged tools, unsafe output rendering, or missing
authorisation in the host application.
