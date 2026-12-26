"""Security zones and the links between them. A new link is checked before anyone builds it."""

from __future__ import annotations

ZONES = {
    "wayside": ("Office and wayside", "The back office, the depot and the mobile network", 1),
    "passenger": ("Passenger Wi-Fi", "Anyone can join it", 0),
    "gateway": ("Onboard gateway", "The only way on or off the train", 3),
    "video_net": ("Video network", "Cameras and the video recorder", 2),
    "security": ("Door computer: security area", "Certificates, updates and logs. This is what we update", 3),
    "safety": ("Door computer: safety area", "SIL 2 door functions. Frozen after approval", 4),
}
LINKS = [
    {"from": "wayside", "to": "gateway", "what": "Mutual TLS: signed updates, certificates, reports", "two_way": True},
    {"from": "gateway", "to": "security", "what": "Signed files only, checked again on arrival", "two_way": True},
    {"from": "gateway", "to": "video_net", "what": "Signed updates, video requests", "two_way": True},
    {"from": "safety", "to": "security", "what": "Status messages, version 3", "two_way": False},
]
IDEAS = {
    "laptop": ("Let the depot laptop connect to the safety area", {"from": "wayside", "to": "safety", "what": "Maintenance", "two_way": True}),
    "speed": ("Let the security area send commands to the safety area", {"from": "security", "to": "safety", "what": "Commands", "two_way": False}),
    "wifi": ("Let passengers watch the saloon cameras over Wi-Fi", {"from": "passenger", "to": "video_net", "what": "Video", "two_way": True}),
    "sensor": ("Let the recorder read door status through the security area", {"from": "security", "to": "video_net", "what": "Door status", "two_way": False}),
}


def _paths(links: list[dict], start: str, end: str) -> list[list[str]]:
    nexts: dict[str, set[str]] = {}
    for x in links:
        nexts.setdefault(x["from"], set()).add(x["to"])
        if x["two_way"]:
            nexts.setdefault(x["to"], set()).add(x["from"])
    found, queue = [], [[start]]
    while queue:
        p = queue.pop(0)
        for n in sorted(nexts.get(p[-1], ())):
            if n == end:
                found.append([*p, n])
            elif n not in p:
                queue.append([*p, n])
    return found


def check(links: list[dict]) -> list[dict]:
    """Two rules. Nothing may send into the safety area, and public networks may only come in through the gateway."""
    out = []
    for z in ZONES:
        for p in _paths(links, z, "safety") if z != "safety" else []:
            out.append({"rule": "Nothing may send into the safety area", "path": p})
    for z in ("wayside", "passenger"):
        for target in ("video_net", "security"):
            out += [{"rule": "Public networks must come in through the gateway", "path": p} for p in _paths(links, z, target) if "gateway" not in p]
    seen, short = set(), []
    for v in sorted(out, key=lambda v: len(v["path"])):
        if (v["rule"], v["path"][0]) not in seen:
            seen.add((v["rule"], v["path"][0]))
            short.append(v)
    return short


def view(idea: str | None = None) -> dict:
    if idea and idea not in IDEAS:
        raise ValueError("Unknown idea.")
    links = [*LINKS, IDEAS[idea][1]] if idea else LINKS
    return {"zones": [{"id": k, "name": n, "note": t, "level": s} for k, (n, t, s) in ZONES.items()], "links": links, "problems": check(links), "ideas": {k: v[0] for k, v in IDEAS.items()}, "idea": idea}
