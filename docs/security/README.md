# Security documentation

| Document                                                                                | Covers                                                                                               |
| --------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| [Threat model](threat-model.md)                                                         | System context, protected assets, threat actors, threat taxonomy, scenarios and mitigations (T1–T12) |
| [Security assumptions](threat-model.md#7-assumptions)                                   | What PromptShield relies on the host application and operator to provide                             |
| [Trust boundaries](threat-model.md#3-trust-boundaries)                                  | How provenance (`source`) maps to trust levels and enforcement channels                              |
| [Data handling policy](data-handling.md)                                                | What is processed and stored, retention, pseudonymisation, third parties                             |
| [Fail-open / fail-closed behaviour](threat-model.md#9-fail-open--fail-closed-behaviour) | What happens when a detector, Redis, PostgreSQL or the classifier fails                              |
| [Known limitations and bypass classes](known-limitations.md)                            | What is not detected or guaranteed, with reproducible examples                                       |
| [Responsible disclosure](../../SECURITY.md)                                             | How to report a vulnerability                                                                        |
| [Secure deployment](../guides/deployment.md)                                            | Hardened proxy, Redis, PostgreSQL and dashboard configuration                                        |
