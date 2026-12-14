import itertools
import json
import re
import subprocess
import tempfile
import time
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from triage_web.autopwn import runner

SENTINEL = "TRIAGEARGV1 "
COMPARE_SYMS = ("memcmp", "strcmp", "strncmp", "bcmp")
ANCHOR_SYMS = ("puts", "printf", "fwrite", "write", "exit", "_exit")
PRINTABLE = list(range(0x20, 0x7F))
LEET = "_!0123456789"
_SHELL_RISKY = frozenset(" \\\"'$`*?[]{}()<>|&;~")
CAND_CAP = 64
VALIDATE_LENGTHS = (48, 40, 32, 24, 64)
PLAN_B_LENGTHS = (40, 32, 24, 48, 64, 20, 16, 12, 8)
_REGEX_META = re.compile(r"[\\^$.|?*+()\[\]{}]")
_DIS_RE = re.compile(r"^\s*(?:0x)?([0-9a-f]+)\s*(?:<[^>]*>)?:\s*((?:[0-9a-f]{2}[ \t])+)\s*(.*)$")
_CALL_RE = re.compile(r"^\s*call\s+(?:0x)?([0-9a-f]+)\b")

_DRIVER = r"""
import gdb, json, os

MASK = (1 << 64) - 1
SENT = "TRIAGEARGV1 "
MODE = os.environ.get("TRG_MODE", "locate")
SPECS = [s for s in os.environ.get("TRG_SPECS", "").split(",") if s]
BASEOFF = int(os.environ.get("TRG_BASEOFF", "0") or "0", 0)
PROBES = [bytes.fromhex(h).decode("utf-8", "replace") for h in os.environ.get("TRG_PROBES", "").split(",") if h]
BASENAME = os.environ.get("TRG_BASENAME", "")
DUMP_TEXT = os.environ.get("TRG_DUMPTEXT", "") == "1"
DUMPDIR = os.environ.get("TRG_DUMPDIR", "")
WATCH_ADDR = int(os.environ.get("TRG_WATCH_ADDR", "0") or "0", 0)
WATCH_LEN = int(os.environ.get("TRG_WATCH_LEN", "512") or "512")
NOSET = os.environ.get("TRG_NOSETARGS", "") == "1"
CMP_SYMS = ("memcmp", "strcmp", "strncmp", "bcmp")

out = {"base": 0, "maps": [], "ras": [], "hits": [], "runs": [], "text": "", "err": ""}


def _tgt(f):
    return bool(f) and (f.endswith("/" + BASENAME) or f == BASENAME)


def _maps():
    rows = []
    try:
        pid = gdb.selected_inferior().pid
        with open("/proc/%d/maps" % pid) as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2:
                    continue
                rng = parts[0].split("-")
                rows.append({"s": int(rng[0], 16), "e": int(rng[1], 16), "p": parts[1],
                             "f": parts[5] if len(parts) > 5 else ""})
    except Exception as e:
        out["err"] = "maps:%s" % e
    return rows


def _base(ms):
    c = [m["s"] for m in ms if _tgt(m["f"])]
    return min(c) if c else 0


def _rm(addr, n):
    inf = gdb.selected_inferior()
    while n >= 1:
        try:
            return bytes(inf.read_memory(addr, n))
        except Exception:
            n //= 2
    return b""


def _reg(name):
    try:
        return int(gdb.parse_and_eval("$" + name)) & MASK
    except Exception:
        return 0


def _dump_text(ms):
    xs = [m for m in ms if "x" in m["p"] and _tgt(m["f"])]
    if not xs:
        return ""
    n = min(xs[0]["e"] - xs[0]["s"], 4 << 20)
    try:
        return gdb.execute("disassemble /r %d,+%d" % (xs[0]["s"], n), to_string=True)
    except Exception as e:
        return "ERR:%s" % e


def _dump_mem(ms, tag):
    keep = []
    for m in ms:
        if "w" in m["p"]:
            if m["f"] and m["f"] != "[stack]" and not _tgt(m["f"]):
                continue
        elif not _tgt(m["f"]):
            continue
        keep.append(m)
    regions, chunks = [], []
    for m in keep:
        s, e = m["s"], m["e"]
        if m["f"] == "[stack]":
            s = max(m["s"], e - (2 << 20))
        data = _rm(s, min(e - s, 2 << 20))
        if not data:
            continue
        regions.append({"s": s, "n": len(data), "p": m["p"], "f": m["f"], "off": sum(len(c) for c in chunks)})
        chunks.append(data)
    try:
        with open(os.path.join(DUMPDIR, "mem_%s.bin" % tag), "wb") as f:
            f.write(b"".join(chunks))
        with open(os.path.join(DUMPDIR, "meta_%s.json" % tag), "w") as f:
            json.dump({"regions": regions}, f)
    except Exception as e:
        out["err"] = "dump:%s" % e


class Hit(gdb.Breakpoint):
    def __init__(self, spec, tag):
        super().__init__(spec, gdb.BP_BREAKPOINT)
        self.tag = tag

    def stop(self):
        if self.tag.startswith("cmp:"):
            if WATCH_ADDR:
                b1 = _rm(WATCH_ADDR, WATCH_LEN)
                b2 = b""
                a1, a2 = WATCH_ADDR, 0
            else:
                a1, a2 = _reg("rdi"), _reg("rsi")
                b1 = _rm(a1, 512)
                b2 = _rm(a2, 512)
            out["hits"].append({"tag": self.tag, "a1": a1, "a2": a2, "rdx": _reg("rdx"),
                                "b1": b1.hex(), "b2": b2.hex()})
        else:
            ra = int.from_bytes(_rm(_reg("rsp"), 8), "little")
            out["ras"].append({"tag": self.tag, "ra": ra})
            ms = _maps()
            if DUMP_TEXT and not out["text"]:
                out["text"] = _dump_text(ms)
            if DUMPDIR:
                _dump_mem(ms, "hit%d" % len(out["ras"]))
        return False


gdb.execute("set breakpoint pending on")
for _k in list(os.environ):
    try:
        gdb.execute("unset environment " + _k)
    except Exception:
        pass
gdb.execute("starti")
out["maps"] = _maps()
out["base"] = _base(out["maps"])
if BASEOFF:
    Hit("*%d" % (out["base"] + BASEOFF), "cmp:site")
for s in SPECS:
    Hit(s, ("cmp:" if s in CMP_SYMS else "anc:") + s)
try:
    gdb.execute("kill")
except Exception:
    pass
if PROBES and not NOSET:
    try:
        gdb.execute("set args '" + PROBES[0].replace("'", "'\\''") + "'")
    except Exception as e:
        out["err"] = "setargs:%s" % e
if MODE == "locate":
    try:
        gdb.execute("run")
    except Exception as e:
        out["err"] = (out["err"] + " run:%s" % e).strip()
else:
    for i, p in enumerate(PROBES):
        before = len(out["hits"])
        err = ""
        if not NOSET:
            try:
                gdb.execute("set args '" + p.replace("'", "'\\''") + "'")
            except Exception as e:
                err = "setargs:%s" % e
        if not err:
            try:
                gdb.execute("run")
            except Exception as e:
                err = "run:%s" % e
        out["runs"].append({"i": i, "n": len(out["hits"]) - before, "err": err})
print(SENT + json.dumps(out), flush=True)
"""


@dataclass
class ArgvTransformResult:
    ok: bool
    flag: str | None = None
    candidates: list[str] = field(default_factory=list)
    per_position: list[list[str]] = field(default_factory=list)
    reason: str = ""


@dataclass
class _Code:
    starts: list[int]
    calls: list[tuple[int, int]]
    func_calls: dict
    callers: dict
    plt: set


def solve_argv_transform(path: str, flag_pattern: str | None = None, max_positions: int = 64) -> ArgvTransformResult:
    t0 = time.monotonic()
    kind = runner.target_kind(path)
    if kind != "elf":
        return ArgvTransformResult(False, reason=f"not an elf target ({kind})")
    if not runner._on_linux():
        return ArgvTransformResult(False, reason="no Linux runtime")

    work = Path(tempfile.mkdtemp(prefix="argvx-"))
    drv = work / "driver.py"
    drv.write_text(_DRIVER, encoding="utf-8")
    dumps = work / "dumps"
    dumps.mkdir()
    tgt_base = Path(path).name

    loc = _gdb_run(
        "locate",
        path,
        drv,
        specs=COMPARE_SYMS + ANCHOR_SYMS,
        probes=["A" * 48],
        dump_text=True,
        nosetargs=True,
        extra_argv=("A" * 48,),
        timeout=180.0,
    )
    if loc is None:
        return ArgvTransformResult(False, reason="gdb locate run failed")
    base = loc["base"]
    maps = loc["maps"]
    if not base:
        return ArgvTransformResult(False, reason=f"no base mapping ({loc.get('err', '')})")

    v = None
    hook = ""
    if loc["hits"]:
        sym = loc["hits"][0]["tag"].split(":", 1)[1]
        v = _validate(path, drv, base, maps, tgt_base, sym=sym)
        if v:
            hook = f"sym:{sym}"
    ah = _anchor_ra(loc, base)
    if v is None and ah and loc["text"] and not loc["text"].startswith("ERR"):
        code = _parse_code(loc["text"], base)
        ra_off = ah["ra"] - base
        for cand in _walk_candidates(code, ra_off):
            v = _validate(path, drv, base, maps, tgt_base, baseoff=cand)
            if v:
                hook = f"site:{cand:#x}"
                break
    if v is None:
        res = _plan_b(path, drv, base, tgt_base, dumps, max_positions, flag_pattern, t0)
        return res

    if v["L"] > max_positions:
        return ArgvTransformResult(False, reason=f"input length {v['L']} exceeds max_positions {max_positions}")
    table, t_secs = _build_table(
        path, drv, baseoff=v["baseoff"], sym=v["sym"], L=v["L"], blob_side=v["side"], watch_addr=0
    )
    if not table:
        return ArgvTransformResult(False, reason="transform table empty")
    return _finish(table, v["blob"], v["L"], path, flag_pattern, hook, t_secs)


def _gdb_run(
    mode,
    path,
    drv_path,
    *,
    specs=(),
    baseoff=0,
    probes=(),
    dump_text=False,
    dump_dir="",
    watch_addr=0,
    nosetargs=False,
    extra_argv=(),
    timeout=90.0,
):
    tgt = str(path)
    pairs = [
        "TRG_MODE=" + mode,
        "TRG_SPECS=" + ",".join(specs),
        f"TRG_BASEOFF={baseoff}",
        "TRG_PROBES=" + ",".join(p.encode().hex() for p in probes),
        "TRG_BASENAME=" + Path(path).name,
        "TRG_DUMPTEXT=" + ("1" if dump_text else ""),
        "TRG_DUMPDIR=" + dump_dir,
        f"TRG_WATCH_ADDR={watch_addr}",
        "TRG_WATCH_LEN=512",
        "TRG_NOSETARGS=" + ("1" if nosetargs else ""),
    ]
    gdb_argv = [
        "gdb",
        "-batch",
        "-nx",
        "-iex",
        "set debuginfod enabled off",
        "-iex",
        "set confirm off",
    ]
    if nosetargs and extra_argv:
        gdb_argv += ["-ex", f"source {drv_path}", "--args", tgt, *extra_argv]
    else:
        gdb_argv += ["-ex", f"file '{tgt}'", "-ex", f"source {drv_path}"]
    cmd = ["env", *pairs, *gdb_argv]
    cwd = str(Path(path).parent)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None
    data = None
    for line in p.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith(SENTINEL):
            try:
                data = json.loads(line[len(SENTINEL) :])
            except json.JSONDecodeError:
                data = None
    if data is None:
        return None
    return data


def _run_rows(d):
    hits = list(d["hits"])
    rows = []
    idx = 0
    for run in d["runs"]:
        n = run.get("n", 0)
        if n > 0 and idx < len(hits):
            rows.append(hits[idx])
        else:
            rows.append(None)
        idx += n
    return rows


def _row_bytes(h, L, blob_side, watch):
    if watch:
        return bytes.fromhex(h["b1"])[:L]
    if blob_side == 2:
        return bytes.fromhex(h["b1"])[:L]
    return bytes.fromhex(h["b2"])[:L]


def _table_from_rows(rows, probes, L, blob_side, watch):
    table = {}
    for p, h in zip(probes, rows, strict=True):
        if h is None:
            continue
        table[p[0]] = _row_bytes(h, L, blob_side, watch)
    return table


def _validate(path, drv, base, maps, tgt_base, *, baseoff=0, sym="", lengths=VALIDATE_LENGTHS):
    for L in lengths:
        probes = [c * L for c in ("A", "B", "9")]
        d = _gdb_run(
            "compare",
            path,
            drv,
            specs=(sym,) if sym else (),
            baseoff=baseoff,
            probes=probes,
            timeout=150.0,
        )
        if d is None:
            return None
        rows = _run_rows(d)
        if any(r is None for r in rows):
            continue
        b1s = [bytes.fromhex(r["b1"]) for r in rows]
        b2s = [bytes.fromhex(r["b2"]) for r in rows]
        blob, side = _classify(b1s, b2s, rows[0]["a1"], rows[0]["a2"], maps, tgt_base)
        if not blob:
            continue
        n = _pick_len(blob, rows[0]["rdx"], sym)
        if n:
            return {"baseoff": baseoff, "sym": sym, "side": side, "blob": blob, "L": n}
    return None


def _classify(b1s, b2s, a1, a2, maps, tgt_base):
    c1 = len(set(b1s)) == 1 and b1s[0]
    c2 = len(set(b2s)) == 1 and b2s[0]
    v1 = len(set(b1s)) > 1
    v2 = len(set(b2s)) > 1
    if c1 and v2 and _ro_addr(maps, a1, tgt_base):
        return b1s[0], 1
    if c2 and v1 and _ro_addr(maps, a2, tgt_base):
        return b2s[0], 2
    return b"", 0


def _ro_addr(maps, addr, tgt_base):
    for m in maps:
        if m["s"] > addr or addr >= m["e"] or "r" not in m["p"] or "w" in m["p"]:
            continue
        if m["f"].endswith("/" + tgt_base) or m["f"] == tgt_base:
            return True
    return False


def _pick_len(blob, rdx, sym):
    n = blob.find(b"\x00")
    if 4 <= n:
        return n
    if sym and 0 < rdx <= 512:
        return rdx
    return 0


def _build_table(path, drv, *, baseoff=0, sym="", L, blob_side, watch_addr):
    t0 = time.monotonic()
    probes = [chr(k) * L for k in PRINTABLE]
    watch = bool(watch_addr)
    kw = {"baseoff": baseoff, "watch_addr": watch_addr}
    if sym:
        kw["specs"] = (sym,)
    d = _gdb_run("compare", path, drv, probes=probes, timeout=420.0, **kw)
    table = _table_from_rows(_run_rows(d), probes, L, blob_side, watch) if d else {}
    canary = _canary_rows(path, drv, kw, L, blob_side, watch)
    if any(row is None or table.get(c) != row for c, row in canary.items()):
        table = {}
    for p in probes:
        if p[0] in table:
            continue
        d = _gdb_run("compare", path, drv, probes=[p], nosetargs=True, extra_argv=(p,), timeout=90.0, **kw)
        rows = _run_rows(d) if d else []
        if rows and rows[0] is not None:
            table[p[0]] = _row_bytes(rows[0], L, blob_side, watch)
    if not table:
        return table, time.monotonic() - t0
    if any(table.get(c) != row for c, row in canary.items() if row is not None):
        for c in _SHELL_RISKY:
            table.pop(c, None)
    return table, time.monotonic() - t0


def _canary_rows(path, drv, kw, L, blob_side, watch):
    out = {}
    for p in ("'" * L, "\\" * L, " " * L):
        d = _gdb_run("compare", path, drv, probes=[p], timeout=90.0, **kw)
        rows = _run_rows(d) if d else []
        out[p[0]] = _row_bytes(rows[0], L, blob_side, watch) if rows and rows[0] is not None else None
    return out


def _parse_code(text, base):
    starts, calls, raw = [], [], {}
    prev = ""
    for line in text.splitlines():
        m = _DIS_RE.match(line)
        if not m:
            continue
        off = int(m.group(1), 16) - base
        bs = bytes.fromhex(m.group(2).strip())
        insn = m.group(3).strip()
        if off < 0:
            continue
        raw[off] = bs
        if bs == b"\xf3\x0f\x1e\xfa" or (
            bs == b"\x55" and (prev == "ret" or prev.startswith("nop") or prev == "leave")
        ):
            starts.append(off)
        cm = _CALL_RE.match(insn)
        if cm:
            calls.append((off, int(cm.group(1), 16) - base))
        prev = insn
    if not starts or not calls:
        return None
    starts = sorted(set(starts))
    calls = sorted(set(calls))
    fblobs = {}
    for s in starts:
        chunks = []
        cur = s
        while cur in raw:
            chunks.append(raw[cur])
            cur += len(raw[cur])
        fblobs[s] = b"".join(chunks)
    func_calls = defaultdict(list)
    callers = defaultdict(set)
    plt = set()
    for site, tgt in calls:
        f = _func_of(starts, site)
        func_calls[f].append((site, tgt))
        callers[tgt].add(f)
        bs = fblobs.get(tgt, b"")
        if bs[:2] == b"\xff\x25" or (
            bs[:4] == b"\xf3\x0f\x1e\xfa" and (bs[4:6] == b"\xff\x25" or bs[5:7] == b"\xff\x25")
        ):
            plt.add(tgt)
    return _Code(starts, calls, dict(func_calls), dict(callers), plt)


def _func_of(starts, off):
    i = bisect_right(starts, off) - 1
    return starts[i] if i >= 0 else -1


def _anchor_ra(d, base):
    for h in reversed(d["ras"]):
        off = h["ra"] - base
        if 0 <= off < (2 << 20):
            return h
    return None


def _walk_candidates(code, ra_off, limit=24):
    if code is None or ra_off <= 0:
        return []
    order, seen, depth = [], set(), {}
    queue = [_func_of(code.starts, ra_off)]
    depth[queue[0]] = 0
    while queue:
        f = queue.pop(0)
        d = depth.get(f, 0)
        if f is None or f < 0 or d > 2:
            continue
        cands = []
        for _site, tgt in reversed(code.func_calls.get(f, [])):
            if tgt <= 0 or tgt in code.plt or tgt in cands:
                continue
            cands.append(tgt)
        for t in cands:
            if t not in seen:
                seen.add(t)
                order.append(t)
        if cands:
            for t in cands[:6]:
                if t not in depth and d < 2:
                    depth[t] = d + 1
                    queue.append(t)
        else:
            for caller in sorted(code.callers.get(f, ())):
                if caller not in depth:
                    depth[caller] = d + 1
                    queue.append(caller)
    return order[:limit]


def _plan_b(path, drv, base, tgt_base, dumps, max_positions, pattern, t0):
    tried = 0
    for L in PLAN_B_LENGTHS:
        if L > max_positions or L < 4:
            continue
        pair = {}
        ok = True
        for tag, ch in (("a", "A"), ("b", "B")):
            ddir = dumps / tag
            ddir.mkdir(exist_ok=True)
            d = _gdb_run(
                "locate",
                path,
                drv,
                specs=ANCHOR_SYMS,
                probes=[ch * L],
                dump_dir=str(ddir),
                timeout=150.0,
            )
            if d is None or not d["ras"]:
                ok = False
                break
            pair[tag] = (d, ddir)
        if not ok:
            continue
        hits = {}
        for tag in ("a", "b"):
            ah = _anchor_ra(pair[tag][0], base)
            if ah is None:
                ok = False
                break
            hits[tag] = pair[tag][0]["ras"].index(ah) + 1
        if not ok:
            continue
        span = _diff_span(
            pair["a"][0], pair["b"][0], pair["a"][1], pair["b"][1], "A" * L, "B" * L, hits["a"], hits["b"]
        )
        if span is None:
            continue
        addr, _data = span
        site_off = (pair["a"][0]["ras"][hits["a"] - 1]["ra"] - base) - 5
        if site_off <= 0:
            continue
        st = _gdb_run(
            "compare",
            path,
            drv,
            baseoff=site_off,
            watch_addr=addr,
            probes=["A" * L, "B" * L, "a" * L],
            timeout=150.0,
        )
        if st is None:
            continue
        srows = [_row_bytes(h, L, 1, watch=True) for h in _run_rows(st) if h is not None]
        if len(srows) < 3 or len(set(srows)) == 1:
            continue
        table, t_secs = _build_table(path, drv, baseoff=site_off, sym="", L=L, blob_side=1, watch_addr=addr)
        if not table:
            continue
        ro = _rodata_bytes(pair["a"][0], pair["a"][1], tgt_base, hits["a"])
        for w in _blob_windows(ro, table, L):
            tried += 1
            res = _finish(table, w, L, path, pattern, f"planB@{addr:#x}", t_secs)
            if res.ok and res.flag:
                res.reason += f" planb_windows={tried} total={time.monotonic() - t0:.1f}s"
                return res
    return ArgvTransformResult(
        False, reason=f"no compare hook; plan-b tried {tried} blob windows in {time.monotonic() - t0:.1f}s"
    )


def _clusters(idx, gap):
    if not idx:
        return []
    out = []
    start = prev = idx[0]
    for i in idx[1:]:
        if i - prev > gap:
            out.append((start, prev + 1))
            start = i
        prev = i
    out.append((start, prev + 1))
    return out


def _load_dump(d, dumps, hit=0):
    n = hit or len(d["ras"])
    meta = Path(dumps) / f"meta_hit{n}.json"
    mem = Path(dumps) / f"mem_hit{n}.bin"
    if not meta.exists() or not mem.exists():
        return []
    regions = json.loads(meta.read_text(encoding="utf-8"))["regions"]
    data = mem.read_bytes()
    out = []
    for r in regions:
        out.append((r["s"], r["p"], r["f"], data[r["off"] : r["off"] + r["n"]]))
    return out


def _diff_span(da, db, dir_a, dir_b, pa, pb, hit_a=0, hit_b=0):
    ra = _load_dump(da, dir_a, hit_a)
    rb = _load_dump(db, dir_b, hit_b)
    if not ra or len(ra) != len(rb):
        return None
    best = None
    for (s, p, f, b1), (_s, _p, _f, b2) in zip(ra, rb, strict=True):
        if (s, p, f) != (_s, _p, _f) or len(b1) != len(b2):
            continue
        idx = [i for i in range(len(b1)) if b1[i] != b2[i]]
        for lo, hi in _clusters(idx, gap=8):
            d1 = b1[lo:hi]
            if d1 == pa.encode() or d1 == pb.encode():
                continue
            if hi - lo < 8:
                continue
            if best is None or hi - lo > best[2]:
                best = (s + lo, d1, hi - lo)
    if best is None:
        return None
    return best[0], best[1]


def _rodata_bytes(d, ddir, tgt_base, hit=0):
    out = b""
    for _s, p, f, b in _load_dump(d, ddir, hit):
        if "r" in p and "w" not in p and (f.endswith("/" + tgt_base) or f == tgt_base):
            out += b
    return out


def _blob_windows(ro, table, L, cap=8):
    pos_maps = []
    for i in range(L):
        d = {}
        for c, row in table.items():
            if len(row) > i:
                d.setdefault(row[i], []).append(c)
        pos_maps.append(d)
    wins = []
    for off in range(len(ro) - L + 1):
        w = ro[off : off + L]
        if all(w[i] in pos_maps[i] for i in range(L)):
            wins.append(w)
            if len(wins) >= cap:
                break
    return wins


def _blob_len(blob):
    n = blob.find(b"\x00")
    return n if n > 0 else 0


def _sets_from_table(table, blob, L):
    sets = []
    for i in range(L):
        want = blob[i] if i < len(blob) else None
        if want is None:
            sets.append([])
            continue
        col = [c for c in map(chr, PRINTABLE) if c in table and len(table[c]) > i and table[c][i] == want]
        sets.append(col)
    return sets


def _order_chars(chars):
    def rank(c):
        if c in LEET:
            return (0, LEET.index(c))
        if c.islower():
            return (1, ord(c))
        if c.isupper():
            return (2, ord(c))
        if c.isdigit():
            return (3, ord(c))
        return (4, ord(c))

    return sorted(set(chars), key=rank)


def _candidates(sets):
    orders = [_order_chars(s) for s in sets]
    if any(not o for o in orders):
        return []
    return ["".join(t) for t in itertools.islice(itertools.product(*orders), CAND_CAP)]


def _looks_success(data):
    s = data.decode("utf-8", "ignore").lower()
    return any(w in s for w in ("correct", "congrat", "well done", "success", "win"))


def _verify(path, cands):
    for cand in cands[:3]:
        p = runner.run_target(path, stdin=b"", argv=(cand,), timeout=10.0)
        if _looks_success((p.stdout or b"") + (p.stderr or b"")):
            return cand
    return None


def _finish(table, blob, L, path, pattern, hook, t_secs):
    sets = _sets_from_table(table, blob, L)
    if pattern and len(pattern) == L and not _REGEX_META.search(pattern):
        sets = [[c for c in s if c == pattern[i]] for i, s in enumerate(sets)]
    empty = [i for i, s in enumerate(sets) if not s]
    cands = [] if empty else _candidates(sets)
    if pattern and _REGEX_META.search(pattern):
        cands = [c for c in cands if re.fullmatch(pattern, c)]
    flag = _verify(path, cands)
    ok = not empty
    reason = (
        f"hook={hook} L={L} chars={len(table)} table={t_secs:.1f}s "
        f"candidates={len(cands)} empty={len(empty)} verified={flag is not None}"
    )
    return ArgvTransformResult(ok, flag, cands, sets, reason)
