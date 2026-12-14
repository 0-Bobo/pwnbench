from __future__ import annotations

import os
import pathlib

from triage_web import pcap, tmpstore
from triage_web.pcap_files import KIND_EXTENSIONS

DEFAULT_MAX_HITS = 200
SCAN_WINDOW = 16 * 1024 * 1024


def scan_embedded(data: bytes, *, max_hits: int = DEFAULT_MAX_HITS) -> list[dict]:
    _rows, carved = pcap.carve_files(data, {})
    hits: list[dict] = []
    for obj in carved:
        hits.append(
            {
                "offset": obj["offset"],
                "end": obj["offset"] + len(obj["data"]),
                "kind": obj["kind"],
                "size": len(obj["data"]),
            }
        )
    hits.sort(key=lambda h: (h["offset"], h["kind"]))
    seen: set[tuple[int, str]] = set()
    deduped: list[dict] = []
    for h in hits:
        key = (h["offset"], h["kind"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(h)
    return deduped[: max(1, min(int(max_hits), 5000))]


def extract_embedded(path: str, offset: int, *, kind: str | None = None) -> dict:
    window = pathlib.Path(path).read_bytes()[:SCAN_WINDOW]
    match = next((h for h in scan_embedded(window) if h["offset"] == offset), None)
    if match is None:
        raise ValueError(f"no embedded-file signature at offset {offset:#x}")
    kind = kind or match["kind"]
    ext = KIND_EXTENSIONS.get(kind, ".bin")
    workdir = tmpstore.make_workdir("binwalk-")
    out = os.path.join(workdir, f"{os.path.splitext(os.path.basename(path))[0]}_{offset:x}{ext}")
    with open(out, "wb") as fh:
        fh.write(window[match["offset"] : match["end"]])
    return {"path": out, "kind": kind, "offset": match["offset"], "size": match["size"]}
