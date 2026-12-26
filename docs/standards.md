# Which standards shaped this, and how far

This is a reading guide, not a compliance claim. I have not read the full paid texts. Anything beyond the public summaries must be checked against the standard itself.

| Source | What it is about | Where it shows here |
|---|---|---|
| CLC/TS 50701:2023, Railway applications: Cybersecurity | Zones, vulnerability and patch management, and a cybersecurity case that the safety case refers to | Zones page, vulnerability groups, signed evidence file for each release |
| IEC 63452 | The international railway cybersecurity standard. The sources I found expected it around the turn of 2026/27 | Check its status before planning real work |
| IEC 62443 series | Security for industrial control systems, which TS 50701 builds on | Zones and links, two-person control, patch handling |
| EN 50129:2026 | Safety-related electronic systems for signalling. New edition in 2026 | The idea that any change needs an impact analysis against the safety case |
| [TUF specification](https://theupdateframework.github.io/specification/latest/) | Signed updates that survive stolen keys | `repo.py`, `device.py`, using the python-tuf library |
| RFC 5280 | X.509 certificates and CRLs | `pki.py`, cross-checked with OpenSSL |
| RFC 7030 (EST) | Certificate enrolment and renewal over TLS | The renewal flow follows the same idea. The protocol itself is not implemented |
| CycloneDX 1.6 | Parts lists (SBOM) and VEX | `sbom.py` |

Public summaries used: [BSI on TS 50701](https://knowledge.bsigroup.com/products/railway-applications-cybersecurity/standard), [CENELEC news](https://www.cencenelec.eu/news-events/news/2021/eninthespotlight/2021-06-10-new-clc-ts-50701-railways-cybersecurity/), [EN 50129:2026](https://standards.iteh.ai/catalog/standards/clc/efa58018-5474-4b75-a9a9-a1379797dca3/en-50129-2026).

**The open question for a real project:** can a security-only update go out without a new safety approval? The approach here is to make the boundary small, fixed and measurable, so that the impact analysis is short and repeatable. The assessor decides whether that is enough.
