"""The line between security updates and safety software.

The same rules run twice: in the back office before anyone signs, and on the train before anything is written.
The train does not trust the back office's answer.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

# Fixed when the safety software was approved. A security update must fit inside these numbers.
RESERVED = {"cpu_percent": 50, "memory_mb": 1024}
INTERFACE = 3  # version of the one-way status messages that the safety software sends out
MAX_UNPACKED = 5_000_000
ALLOWED_FILES = {"manifest.json", "sbom.cdx.json"}


def build(manifest: dict, sbom: dict, files: dict[str, bytes]) -> bytes:
    """Pack an image. Fixed dates and order mean the same content always gives the same bytes."""
    out = io.BytesIO()
    content = {"manifest.json": _json(manifest), "sbom.cdx.json": _json(sbom), **files}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(content):
            z.writestr(zipfile.ZipInfo(name, (2027, 1, 1, 0, 0, 0)), content[name], zipfile.ZIP_DEFLATED)
    return out.getvalue()


def _json(x) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest_of(image: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(image)) as z:
        return json.loads(z.read("manifest.json"))


def problems(image: bytes) -> list[str]:
    """Every reason this image must not be installed as a security update. An empty list means it stays on its side of the line."""
    out = []
    try:
        with zipfile.ZipFile(io.BytesIO(image)) as z:
            infos = z.infolist()
            if sum(i.file_size for i in infos) > MAX_UNPACKED:
                return ["The unpacked image is larger than its storage area."]
            if len({i.filename for i in infos}) != len(infos):
                out.append("The same file appears twice.")
            for i in infos:
                parts = i.filename.split("/")
                inside = parts[0] == "security" and len(parts) > 1 and not {"", ".", ".."} & set(parts) and "\\" not in i.filename
                if i.filename not in ALLOWED_FILES and not inside:
                    out.append(f"It writes outside the security area: {i.filename}")
            m = json.loads(z.read("manifest.json"))
        if m["interface"] != INTERFACE:
            out.append(f"It expects version {m['interface']} of the safety messages, but the safety software sends version {INTERFACE}.")
        for k, limit in RESERVED.items():
            if not 0 < m["limits"][k] <= limit:
                out.append(f"It asks for {m['limits'][k]} {'% of the processor' if k == 'cpu_percent' else 'MB of memory'}. The reserved limit is {limit}.")
    except (zipfile.BadZipFile, KeyError, ValueError, TypeError, AttributeError):
        return ["The image cannot be read."]
    return out


def assess(image: bytes, current: dict) -> dict:
    """Decide the route for a release: blocked, needs a safety engineer, or security only."""
    bad = problems(image)
    if bad:
        return {"route": "blocked", "reasons": bad}
    new, reasons = manifest_of(image), []
    for k, label in (("cpu_percent", "processor share"), ("memory_mb", "memory")):
        if new["limits"][k] > current["limits"][k]:
            reasons.append(f"The {label} rises from {current['limits'][k]} to {new['limits'][k]}. It is still inside the reserved limit of {RESERVED[k]}.")
    if reasons:
        return {"route": "assessment", "reasons": reasons}
    return {"route": "security", "reasons": ["Only files in the security area change.", "The safety messages, processor share and memory stay the same."]}
