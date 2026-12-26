# Threats, checks and what is left

| Threat | Check | Left over |
|---|---|---|
| Altered update | Signed SHA-256 fingerprint | None known |
| Older update or list | Version numbers in the signed list, plus a floor on the device | None known |
| Attacker hides an update | The "newest" statement ends after 14 days | Up to 14 days of hiding |
| Update server taken over | Release keys are not on the server | The attacker can delay updates |
| One release key stolen | Two signatures needed | None until the second is stolen |
| Both release keys stolen | The train checks the safety boundary itself | **The security area can be replaced.** Replace a key at once |
| Device certificate copied | The device must sign a random challenge | None known |
| Device stolen with its key | Cancel the certificate | Other equipment on the train may trust it until it expires, so life is kept short |
| Clock set back | The device never goes below the newest signed date it has seen | Its clock can still be set forward, which only causes a lockout |
| Power lost during an update | Two slots and a trial start | A fault that appears after a healthy start |
| One person acts alone | Second person for releases, claims and key changes | Two people working together |
| Log edited | Each entry contains the previous fingerprint. The evidence file is signed | An attacker with the evidence key can rebuild the chain |

## Choices for the demo only
All keys are in one SQLite file. The one-time code is typed in on the train for you. Any role can move the calendar. A real system would have none of these.
