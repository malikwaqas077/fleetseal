# FleetSeal

**Certificates, signed updates and vulnerability handling for trains that are often offline. Security changes often, and the safety software never does.**

[Live demo](https://waqas-thinkcentre-m91p.tail92ae0.ts.net/fleetseal/) · [Two-minute video](https://github.com/malikwaqas077/fleetseal/releases/tag/v0.1.0) · [Threats](docs/threats.md) · [Standards](docs/standards.md)

![Fleet](docs/fleet.png)

I built this for the University of Huddersfield and Petards Joyce-Loebl KTP (Cyber Security Engineer, R8290). It is my own work and is not affiliated with either. The trains and people are made up. The certificates, signatures, attacks and vulnerability records are real. It has no safety approval and must not be used on a railway.

## What it does

| Need in the advert | In FleetSeal |
|---|---|
| Certificate lifecycle for fleets with patchy contact | Every device makes its own key. Renewal happens at contact, with a life set from each train's own record of silence. Cancelling, CRL, and one-time codes for locked-out devices |
| Keep security updates apart from SIL 2 functions | One small set of rules (`boundary.py`) runs in the office before signing and again on the train. The safety software is measured at every contact |
| SBOM vulnerability pipeline and patch management | CycloneDX in, 69,213 Debian 12 records matched offline, ordered by known attacks, likelihood and exposure. "Not affected" claims need a second person and go into a VEX file |
| Secure over-the-air updates | The Update Framework (python-tuf), two signatures, two slots, trial start, resumed downloads, and a rollout that stops itself |

## Try this
1. **Attack lab:** run all 13. Eleven are stopped and two get through, with the reason.
2. **Releases:** as Ines, prepare a release that "also replaces a file in the safety software". Then prepare a clean one, sign it as Ravi and as Kate, and press *Next week*.
3. **Certificates:** compare one life for all trains with a life for each.
4. **Vulnerabilities:** upload a CycloneDX file from Syft for any Debian 12 image.

![Attack lab](docs/attacks.png)

## Results

- **Matching:** the same findings as the live OSV service on five parts lists, including scans of the public nginx, Postgres and Python images that I did not use while building. Both use the same records, so this tests my matching, not the data. Version order agreed with `dpkg` on 4,007 of 4,007 pairs.
- **Certificate life:** on 400 made-up trains, a life for each train gave 2 lockouts in the test year with an average life of 66 days. One life of 180 days for all, renewed late, gave 3. The cost is about nine times as many renewals. The contact model is simple, so real records could change this.
- **Certificates:** OpenSSL accepts and refuses the same certificates on the same days, and they work in a real TLS 1.3 connection with both sides checked.
- **Power cuts:** the device started a complete, working version after a cut at every step.
- **Load:** 25 people at once, 600 requests, no errors. Running the fleet for a week takes about a second alone, and about 23 seconds if all 25 press it together.

A first test also found a real mistake of mine: scanner files do not say which packages face the network, and the code treated them all as if they did not. Unknown now counts as facing the network.

## How it fits together

```
fleetseal/
  pki.py       certificate authority, requests, checks, CRL
  repo.py      signed update list (TUF): root 2 of 3, release 2 of 2, online key
  boundary.py  the line between security and safety, used on both sides
  device.py    the software on the train. Never reads the office database
  fleet.py     one contact between a train and the office, and the calendar
  releases.py  prepare, assess, sign, roll out, stop, evidence
  sbom.py      read, match, order, decide, VEX
  renewal.py   how long a certificate should last
  attacks.py   13 attacks on a copy of a sample device
  zones.py     zones, links and two rules
```

## Run it

```bash
docker compose up --build        # http://localhost:8516/fleetseal/
```
or
```bash
cd frontend && npm ci && npm run build
cd ../backend && uv sync && uv run uvicorn fleetseal.api:app --port 8516
uv run pytest                    # 81 tests, about a minute
```

## Limits
- Trains, images and keys are software stand-ins. Real devices need secure boot, a hardware key store and proven partitioning.
- Only Debian 12 packages are covered, and the sample images leave out the Linux kernel. Firmware and bought-in software need other sources.
- The TUF client reads expiry dates against the train's protected clock. The library has no public setting for that, so one private attribute is set in `device.py`.
- The limits for "act now" (10% likelihood, severity 7.0) are starting points for a team to change.

Data: [OSV](https://osv.dev) (Debian security tracker), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/). Code: MIT licence.
