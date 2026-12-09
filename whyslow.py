import argparse
import collections
import http.server
import json
import math
import os
import queue
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from typing import Iterator

HERE = os.path.dirname(os.path.abspath(__file__))
N1_THRESHOLD = 10  # shortcut: without query text, guess N+1 from the DB round-trip count alone
N1_REPEAT = 5  # the same query shape with this many different values per request is an N+1
NOT_SYNC = ("gthread", "gevent", "eventlet", "uvicorn", "tornado")
WINDOW_S = 60
KEEP_MAX = 100_000  # shortcut: --save keeps at most this many requests in memory; stream to disk for longer runs
BAR = 24
PARTS = (("queued", "█"), ("sql", "▓"), ("off-cpu", "▒"), ("cpu", "░"), ("gc", "•"))
ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F-]{32,36})$")
SQL_STRLEN = 200  # bpftrace 0.14's max str() buffer; it includes the NUL, so a query over 199 bytes arrives as its last 199
SQL_LITERAL = re.compile(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"|\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b")
MYSQL_LIB = re.compile(r"/lib(?:mysqlclient|mariadb)\.so[.\d]*$")
KNOWN_PORTS = {80: "http", 443: "https", 3306: "mysql", 5432: "postgres", 6379: "redis", 11211: "memcached",
               5672: "rabbitmq", 9200: "elasticsearch", 27017: "mongodb"}

MIN_REQS = 3  # a timing finding (GC) on fewer requests is likely a one-off, like a fresh worker's first request
SPANS_MAX = 200  # shortcut: a request keeps its first 200 spans; spans live as long as the 60 s window, keep them only for the newest requests if memory bites at high traffic
BASELINE_MIN = 5  # requests to an endpoint before "usually" means anything
FRAMES = 24  # Python frames read per query; Django's ORM alone is ~12 deep, the app's frame sits above that

# queries: {query shape: [count, wait_ns, duplicates]} where a duplicate is the same query with the same values again;
# calls: {peer: [count, wait_ns]}; connects: {peer: [count, wait_ns, unanswered]}; each None when the request had none.
# spans: tuple of (kind, off_ns, ns, label, site), kind in sql / call / connect / gc, site = the app code that sent
# that one query ("file:line function", or None), or None.
# sites: {query shape: "file:line function"}, the app code that sends that shape (up to 3 callers joined by " + "), or None.
Rec = collections.namedtuple("Rec", "method path run_ns queued_ns offcpu_ns gc_ns sql sql_ns queries calls connects spans sites",
                             defaults=(None, None, None, None, None))


def parse_reqline(escaped: str) -> tuple:
    parts = escaped.split()
    if len(parts) < 2:
        return ("?", "?")
    return (parts[0], parts[1])


def sql_shape(text: str, length: int) -> str:
    """The query with every literal replaced by ?, so the same query with other values groups together
    and no user data (emails, ids) ever reaches the screen."""
    if length > SQL_STRLEN - 1:
        # only the tail was read, and it may start inside a string literal: start at a keyword Django
        # writes right before a quoted name, where we know we're outside any literal
        m = re.search(r"\b(FROM|WHERE) [`(]", text)
        if not m:
            return f"(long query, {length} bytes)"
        text = "… " + text[m.start():]
    s = SQL_LITERAL.sub("?", text)
    stray = re.search(r"['\"]", s)
    if stray:  # a literal cut off (by a newline in the query, which ends bpftrace's line): drop it and the rest
        s = s[:stray.start()] + "?…"
    s = re.sub(r"^SELECT .*? FROM ", "SELECT … FROM ", s)
    s = re.sub(r"\(\?(?:, ?\?)+\)", "(?…)", s)
    return " ".join(s.replace("`", "").split())


def peer(addr: int, port: int) -> str:
    """'redis 10.0.0.5:6379' from whyslow.bt's raw daddr (network byte order, read as a little-endian u32)."""
    # shortcut: IPv6 sockets have no IPv4 daddr, so they show as ?:port; read skc_v6_daddr to name them
    ip = socket.inet_ntoa((addr & 0xFFFFFFFF).to_bytes(4, "little")) if addr else "?"
    name = KNOWN_PORTS.get(port)
    return f"{name} {ip}:{port}" if name else f"{ip}:{port}"


def n1_flag(sql, top_distinct) -> str:
    """'N+1' when one query shape runs with many different values; 'N+1?' when there's no query text
    and only the round-trip count to go on."""
    if top_distinct is not None:
        return "N+1" if top_distinct >= N1_REPEAT else ""
    return "N+1?" if sql >= N1_THRESHOLD else ""


def times(x) -> str:
    return f"{x:.1f}".removesuffix(".0") + "×"


def fmt_ms(x) -> str:
    return f"{x / 1000:.1f} s" if x >= 1000 else f"{x:.1f} ms" if x < 10 else f"{x:.0f} ms"


def breakdown(run_ns, queued_ns, offcpu_ns, gc_ns, sql_ns) -> dict:
    """Split one request's time into parts that add up to its total."""
    # SQL wait is mostly off-CPU, but on a fast local DB it can exceed it; take the larger so parts add up to total
    waited = max(offcpu_ns, sql_ns)
    return {"queued": queued_ns, "sql": sql_ns, "off-cpu": waited - sql_ns,
            "cpu": max(run_ns - waited - gc_ns, 0), "gc": gc_ns}


def waterfall(r) -> list:
    """Every query, outside call, connect and GC pause in the request, in order, with times measured from arrival."""
    rows = []
    if r.queued_ns > 0:
        rows.append({"kind": "queued", "start_ms": 0.0, "ms": r.queued_ns / 1e6,
                     "label": "waiting for a free worker"})
    # a span's offset is from @start, so a request that waited is shifted by queued_ns; a missing @start gives
    # garbage offsets, so drop any outside the request instead of drawing them
    spans = sorted((s for s in (r.spans or ()) if 0 <= s[1] <= r.run_ns), key=lambda s: s[1])
    covered = 0  # ns into the request up to which a span has already run
    for kind, off, ns, label, where in spans:
        gap = off - covered
        if gap >= 1_000_000 and gap >= 0.05 * r.run_ns:
            rows.append({"kind": "python", "start_ms": (r.queued_ns + covered) / 1e6, "ms": gap / 1e6,
                         "label": "python (no query, call or GC)"})
        rows.append({"kind": kind, "start_ms": (r.queued_ns + off) / 1e6, "ms": ns / 1e6, "label": label})
        if where:
            rows[-1]["site"] = where
        covered = max(covered, off + ns)
    gap = r.run_ns - covered
    if gap >= 1_000_000 and gap >= 0.05 * r.run_ns:
        rows.append({"kind": "python", "start_ms": (r.queued_ns + covered) / 1e6, "ms": gap / 1e6,
                     "label": "python (no query, call or GC)"})
    return rows


def format_line(method, path, run_ns, queued_ns, offcpu_ns, gc_ns, sql, sql_ns, gc_ok=True, queries=None, calls=None,
                connects=None) -> str:
    def ms(x):
        return round(x / 1e6)

    p = breakdown(run_ns, queued_ns, offcpu_ns, gc_ns, sql_ns)
    flag = n1_flag(sql, max(k - d for k, _, d in queries.values()) if queries else None)
    # n/a, not 0: without GC probes we don't know, and 0 would claim there was no GC
    gc = f"{ms(gc_ns)}ms gc" if gc_ok else "gc n/a"
    line = (
        f"{method} {path}  {ms(queued_ns + run_ns)}ms → {ms(p['queued'])}ms queued · {ms(p['sql'])}ms in {sql} sql"
        f"{f' ({flag})' if flag else ''} · {ms(p['off-cpu'])}ms off-cpu · {ms(p['cpu'])}ms cpu · {gc}"
    )
    if queries:
        shape, (k, ns, d) = max(queries.items(), key=lambda kv: kv[1][1])
        line += f" · top query {times(k)} {shape} ({ms(ns)}ms{f', {d} duplicates' if d else ''})"
    for name, (n, ns) in sorted((calls or {}).items(), key=lambda kv: -kv[1][1]):
        line += f" · {name} {times(n)} {ms(ns)}ms"
    for name, (n, ns, failed) in sorted((connects or {}).items(), key=lambda kv: -kv[1][1]):
        line += f" · connect {name} {times(n)} {ms(ns)}ms{f' ({failed} unanswered)' if failed else ''}"
    return line


def records(lines, keep=None, site_of=None) -> Iterator[Rec]:
    """Join bpftrace's lines by tid into one Rec per request. U = request line, Q = one query (text + time),
    F = the Python stack that sent a query, X = one outside call, C = one connect (handshake time, answered or
    not), G = one GC pause ≥ 1 ms, R = the request's numbers (it comes last). keep, if given, collects every Rec
    (for --save); site_of(pid, code pointers), if given, names the app code behind each query shape.
    Every Q/F/X/C/G line starts with the offset from when the request was accepted, so they can be ordered."""
    # shortcut: bpftrace reads per-CPU buffers, so a Q/X printed microseconds before its R could arrive after it
    # and count toward that worker's next request; libbpf's ring buffer (one ordered buffer) fixes it in the rewrite
    reqs, queries, calls, connects, spans = {}, {}, {}, {}, {}
    # an F line and its Q line share tid and offset; they can arrive in either order, so they're matched at R
    stacks, qoffs = {}, {}
    for raw in lines:
        line = raw.strip()
        if line.startswith("U "):
            parts = line.split(" ", 2)
            if len(parts) < 3:
                continue
            reqs[parts[1]] = parse_reqline(parts[2])
        elif line.startswith("Q "):
            parts = line.split(" ", 5)
            if len(parts) < 6:
                continue
            try:
                off, length, ns = int(parts[2]), int(parts[3]), int(parts[4])
            except ValueError:
                continue
            shape = sql_shape(parts[5], length)
            q = queries.setdefault(parts[1], {}).setdefault(shape, [0, 0, set()])
            q[0] += 1
            q[1] += ns
            # only a hash of the raw text (values included) is kept, never the text, to tell repeats from N+1
            # shortcut: a long query is compared by its last 199 bytes, so differences before that look like repeats
            q[2].add(hash(parts[5]))
            if len(qoffs.setdefault(parts[1], [])) < 10 * SPANS_MAX:  # past that, the query count is the finding
                qoffs[parts[1]].append((off, shape))
            if len(spans.setdefault(parts[1], [])) < SPANS_MAX:
                spans[parts[1]].append(("sql", off, ns, shape))
        elif line.startswith("F "):
            parts = line.split()
            try:
                off, codes = int(parts[2]), tuple(int(x) for x in parts[3:])
            except (IndexError, ValueError):
                continue
            stacks.setdefault(parts[1], {})[off] = codes
        elif line.startswith("X "):
            parts = line.split()
            if len(parts) != 6:
                continue
            try:
                off, addr, port, ns = (int(x) for x in parts[2:])
            except ValueError:
                continue
            name = peer(addr, port)
            c = calls.setdefault(parts[1], {}).setdefault(name, [0, 0])
            c[0] += 1
            c[1] += ns
            if len(spans.setdefault(parts[1], [])) < SPANS_MAX:
                spans[parts[1]].append(("call", off, ns, name))
        elif line.startswith("C "):
            parts = line.split()
            if len(parts) != 7:
                continue
            try:
                off, addr, port, ns, answered = (int(x) for x in parts[2:])
            except ValueError:
                continue
            name = peer(addr, port)
            c = connects.setdefault(parts[1], {}).setdefault(name, [0, 0, 0])
            c[0] += 1
            c[1] += ns
            c[2] += not answered
            if len(spans.setdefault(parts[1], [])) < SPANS_MAX:
                failed = " (never answered)" if ns >= 1e9 else " (refused or unreachable)"
                spans[parts[1]].append(("connect", off, ns, name + ("" if answered else failed)))
        elif line.startswith("G "):
            parts = line.split()
            if len(parts) != 4:
                continue
            try:
                off, ns = int(parts[2]), int(parts[3])
            except ValueError:
                continue
            if len(spans.setdefault(parts[1], [])) < SPANS_MAX:
                spans[parts[1]].append(("gc", off, ns, "garbage collection"))
        elif line.startswith("R "):
            parts = line.split()
            if len(parts) != 8:
                continue
            try:
                nums = tuple(int(x) for x in parts[2:])
            except ValueError:
                continue
            tid = parts[1]
            qs = {shape: [k, ns, k - len(seen)] for shape, (k, ns, seen) in queries.pop(tid, {}).items()}
            # every query gets its own caller: one shape can come from several places (get_category and
            # get_category_name both run the same query); site_of caches by code object, so this stays cheap
            stack, called, sites = stacks.pop(tid, {}), {}, {}
            for off, shape in qoffs.pop(tid, ()):
                site = site_of(int(tid), stack[off]) if site_of and off in stack else None
                if site:
                    called[off] = site
                    if site not in sites.setdefault(shape, []) and len(sites[shape]) < 3:
                        sites[shape].append(site)
            named = tuple(s + (called.get(s[1]) if s[0] == "sql" else None,) for s in spans.pop(tid, ()))
            rec = Rec(*reqs.pop(tid, ("?", "?")), *nums, qs or None, calls.pop(tid, None), connects.pop(tid, None),
                      named or None, {shape: " + ".join(found) for shape, found in sites.items()} or None)
            if keep is not None and len(keep) < KEEP_MAX:
                keep.append(rec._replace(spans=None))  # --save never needs spans
            yield rec


def process(lines, gc_ok=True, keep=None, site_of=None) -> Iterator[str]:
    for rec in records(lines, keep, site_of):
        yield format_line(*rec[:8], gc_ok=gc_ok, queries=rec.queries, calls=rec.calls, connects=rec.connects)


def route(path: str) -> str:
    """Group /orders/123/ and /orders/124/ into one row, or every ID gets its own."""
    # shortcut: slugs (/blog/my-post/) still get one row each; the real fix is grouping by Django view name
    return "/".join(":id" if ID_SEGMENT.match(s) else s for s in path.split("?")[0].split("/"))


def by_route(recs) -> dict:
    groups = {}
    for r in recs:
        groups.setdefault(f"{r.method} {route(r.path)}", []).append(r)
    return groups


def baselines(recs) -> dict:
    """The usual request per endpoint: median total, median time per part and median query time, once there are
    enough requests to call it usual."""
    base = {}
    for name, rs in by_route(recs).items():
        if len(rs) < BASELINE_MIN:
            continue
        parts = [breakdown(r.run_ns, r.queued_ns, r.offcpu_ns, r.gc_ns, r.sql_ns) for r in rs]
        base[name] = {
            "total_ns": statistics.median(r.queued_ns + r.run_ns for r in rs),
            "parts": {part: statistics.median(p[part] for p in parts) for part in parts[0]},
            "sql": statistics.median(r.sql for r in rs),
        }
    return base


def explain(r, base: dict) -> str:
    """One line comparing this request with its endpoint's usual request; "" when it isn't unusually slow."""
    usual = base.get(f"{r.method} {route(r.path)}")
    if not usual:
        return ""
    total = r.queued_ns + r.run_ns
    excess = total - usual["total_ns"]
    if total < 2 * usual["total_ns"] or excess < 50_000_000:
        return ""
    p = breakdown(r.run_ns, r.queued_ns, r.offcpu_ns, r.gc_ns, r.sql_ns)
    labels = {"queued": "waiting for a worker", "sql": "in sql", "off-cpu": "waiting off-cpu (calls, sleep, disk)",
              "cpu": "on cpu", "gc": "in gc"}
    grown = sorted(((p[part] - usual["parts"][part], part) for part in p if p[part] - usual["parts"][part] >= 0.1 * excess),
                   key=lambda x: -x[0])[:3]
    bits = []
    for grew, part in grown:
        bit = f"+{fmt_ms(grew / 1e6)} {labels[part]}"
        if part == "sql":
            more = round(r.sql - usual["sql"])
            if more >= 1:
                bit += f" ({more} more queries)"
        bits.append(bit)
    return f"{fmt_ms(total / 1e6)}, usually {fmt_ms(usual['total_ns'] / 1e6)}: " + ", ".join(bits)


def merge(recs):
    """Add up each request's queries, calls and connects ({key: [numbers]}) over many requests."""
    merged = ({}, {}, {})
    for r in recs:
        for total, per_req in zip(merged, (r.queries, r.calls, r.connects)):
            for key, vals in (per_req or {}).items():
                t = total.setdefault(key, [0] * len(vals))
                for i, v in enumerate(vals):
                    t[i] += v
    return merged


def site(recs, shape):
    """The app code that sends this query shape most often; None when call sites are off."""
    seen = collections.Counter(r.sites[shape] for r in recs if r.sites and shape in r.sites)
    return seen.most_common(1)[0][0] if seen else None


def details(recs) -> dict:
    """Per request on average: the query shape that cost the most time, the slowest outside calls and connects,
    the N+1 flag."""
    n = len(recs)
    queries, calls, connects = merge(recs)
    top = max(queries.items(), key=lambda kv: kv[1][1], default=None)
    sql = sum(r.sql for r in recs) / n
    return {
        "q": round(sql),
        "n1": n1_flag(sql, max((k - d) / n for k, _, d in queries.values()) if queries else None),
        "top_query": {"sql": top[0], "per_req": top[1][0] / n, "ms": top[1][1] / n / 1e6, "dups": top[1][2] / n,
                      "site": site(recs, top[0])} if top else None,
        "calls": [{"peer": name, "per_req": k / n, "ms": ns / n / 1e6}
                  for name, (k, ns) in sorted(calls.items(), key=lambda kv: -kv[1][1])[:3]],
        "connects": [{"peer": name, "per_req": k / n, "ms": ns / n / 1e6, "unanswered": failed}
                     for name, (k, ns, failed) in sorted(connects.items(), key=lambda kv: -kv[1][1])[:3]],
    }


def summarize(recs) -> list:
    """Per-route rows, worst p95 first: request count, p95, average ms per part, and details()."""
    rows = []
    for name, rs in by_route(recs).items():
        n = len(rs)
        totals = sorted(r.queued_ns + r.run_ns for r in rs)
        parts = [breakdown(r.run_ns, r.queued_ns, r.offcpu_ns, r.gc_ns, r.sql_ns) for r in rs]
        rows.append({
            "endpoint": name,
            "reqs": n,
            "p95_ms": totals[math.ceil(0.95 * n) - 1] / 1e6,  # nearest-rank; with few requests this is the max
            "ms": {k: sum(p[k] for p in parts) / n / 1e6 for k, _ in PARTS},
            **details(rs),
        })
    return sorted(rows, key=lambda r: -r["p95_ms"])


def request_row(r, base=None) -> dict:
    p = breakdown(r.run_ns, r.queued_ns, r.offcpu_ns, r.gc_ns, r.sql_ns)
    return {"endpoint": f"{r.method} {route(r.path)}", "total_ms": (r.queued_ns + r.run_ns) / 1e6,
            "ms": {k: v / 1e6 for k, v in p.items()}, **details([r]),
            "why": explain(r, base or {}), "waterfall": waterfall(r), "capped": len(r.spans or ()) >= SPANS_MAX}


def insights(recs, sat=None, limit=5) -> list:
    """What to fix first. Each finding says how much time the fix would save per request (an estimate from what
    was measured), and the list is ranked by time saved over all requests: a small win on a busy endpoint can
    beat a big one nobody calls."""
    found = []

    def add(kind, endpoint, saved_ms, reqs, what, fix, label="saved"):
        if saved_ms >= 1:  # below a millisecond it isn't worth anyone's time
            found.append({"kind": kind, "endpoint": endpoint, "saved_ms": saved_ms, "reqs": reqs, "label": label,
                          "total_ms": saved_ms * reqs, "what": what, "fix": fix})

    # the fastest query is about one network round trip, so anything much slower is the database doing real work
    # shortcut: one baseline for every database; a far-away replica next to a local DB would look slow, key it by host then
    rtt = min((ns / k / 1e6 for r in recs for k, ns, _ in (r.queries or {}).values()), default=None)

    for name, rs in by_route(recs).items():
        n = len(rs)
        queries, calls, connects = merge(rs)
        for shape, (k, ns, dups) in queries.items():
            each = ns / k / 1e6
            distinct = (k - dups) / n
            where = site(rs, shape)
            at = f" · in {where}" if where else ""
            if distinct >= N1_REPEAT:  # one query per item: batching makes it about one query
                tail = ", mostly round trip)" if rtt and each <= 2 * rtt else ")"
                add("N+1", name, (distinct - 1) * each, n, f"{times(distinct)} {shape} ({fmt_ms(each)} each{tail}{at}",
                    "batch it: select_related / prefetch_related, or one query with __in")
            if rtt and each >= 50 and each >= 10 * rtt:
                add("slow query", name, (each - rtt) * k / n, n,
                    f"{shape} took {fmt_ms(each)} each, {round(each / rtt)}× the fastest query ({fmt_ms(rtt)}){at}",
                    "the database is doing the work, not the network: run EXPLAIN on it and look for a full scan "
                    "or a missing index")
            if dups / n >= 1:
                add("duplicate", name, dups / n * each, n, f"{times(dups / n)} the same query again: {shape}{at}",
                    "same query, same values: run it once and reuse the result")
        for who, (k, ns) in calls.items():
            if k / n >= 2:
                add("calls", name, (k / n - 1) * ns / k / 1e6, n, f"{times(k / n)} calls to {who} per request",
                    "call it once per request, batch the calls, or cache the answer")
        for who, (k, ns, unanswered) in connects.items():
            each = ns / k / 1e6
            if each >= 1000:  # nothing to save by tuning: the time is simply lost until something gives up
                add("hang", name, ns / n / 1e6, n,
                    f"connecting to {who} took {fmt_ms(each)}" + (f", {unanswered} of {k} never answered" if unanswered else ""),
                    "the other side isn't answering (network, VPN, firewall, a host that's down): fix that, and set a "
                    "short connect timeout so it fails fast instead of holding a worker", label="lost")
            elif unanswered:  # failed fast: something answered "no" (refused, unreachable), so a timeout won't help
                add("connect failed", name, ns / n / 1e6, n,
                    f"{unanswered} of {k} connects to {who} failed after {fmt_ms(each)}",
                    "the connection is refused or unreachable, not slow: check the host and port the app is set up "
                    "with, that the service is running, and that the firewall lets it through", label="lost")
            elif k / n >= 0.8:
                add("reconnect", name, k / n * each, n,
                    f"a new connection to {who} on {round(100 * k / n)}% of requests ({fmt_ms(each)} TCP handshake each)",
                    "reuse connections: CONN_MAX_AGE for the database, a pooled client (requests.Session, a Redis pool) "
                    "for services")
        gc_ms = sum(r.gc_ns for r in rs) / n / 1e6
        total_ms = sum(r.queued_ns + r.run_ns for r in rs) / n / 1e6
        if n >= MIN_REQS and gc_ms >= 5 and gc_ms >= 0.1 * total_ms:
            add("GC", name, gc_ms, n, f"garbage collection froze the worker {round(100 * gc_ms / total_ms)}% of the time",
                "fewer long-lived objects per collection: try gc.freeze() once the app has loaded")

    queued_ms = sum(r.queued_ns for r in recs) / max(len(recs), 1) / 1e6
    if sat and sat["level"] == "warn" and sat["peak"] > sat["workers"]:
        add("queue", "all endpoints", queued_ms, len(recs), "requests waited for a free worker", sat["advice"])
    return sorted(found, key=lambda f: -f["total_ms"])[:limit]


def memory(worker_pids):
    """(average worker RSS in MB, MB the system has available), for the workers advice; None if unreadable."""
    try:
        rss = []
        for pid in worker_pids:
            with open(f"/proc/{pid}/status") as f:
                rss += [int(l.split()[1]) / 1024 for l in f if l.startswith("VmRSS:")]
        with open("/proc/meminfo") as f:
            free = next(int(l.split()[1]) / 1024 for l in f if l.startswith("MemAvailable:"))
    except (OSError, StopIteration):
        return None  # a worker restarted since we started (max_requests): skip the RAM note
    return (sum(rss) / len(rss), free) if rss else None


def saturation(window, workers, started, mem=None) -> dict:
    """How busy the workers were over the window, and the most requests in flight at once (served or queued).
    More in flight than there are workers means the rest waited in the accept queue."""
    span = max(min(WINDOW_S, time.monotonic() - started), 1e-3)
    busy = sum(r.run_ns for _, r in window) / 1e9
    # a request was in the system from (done - queued - run) until done; sweep those intervals for the peak overlap
    events = sorted(e for t, r in window for e in ((t - (r.queued_ns + r.run_ns) / 1e9, 1), (t, -1)))
    peak = cur = 0
    for _, d in events:  # at equal times -1 sorts first: a request ending as another arrives doesn't overlap it
        cur += d
        peak = max(peak, cur)
    busy_pct = min(round(100 * busy / (span * workers)), 100)  # requests that began before the window can push it past 100
    longest = max((r.run_ns for _, r in window), default=0) / 1e9
    s = "s" if workers > 1 else ""
    if not events:
        level, advice = "ok", "waiting for requests"
    elif longest >= 10 and longest >= 0.5 * busy:
        # busy isn't the same as working: one stuck request fills the window and would read as "add workers"
        level, advice = "warn", (f"one request held a worker for {fmt_ms(longest * 1000)}: that's a hang, not load, "
                                 f"and more workers won't fix it (see Fix first)")
    elif peak > workers:
        # each sync worker is a whole process, so more workers cost RAM: say how much, and whether it's there
        ram = f" (≈ +{(peak - workers) * mem[0]:.0f} MB RAM, {mem[1]:.0f} MB available)" if mem else ""
        level, advice = "warn", (f"up to {peak} requests at once on {workers} worker{s}, so {peak - workers} waited "
                                 f"in the queue: gunicorn -w {peak} would have served them all at once{ram}")
    elif busy_pct >= 70:
        level, advice = "warn", f"workers are {busy_pct}% busy: add workers before traffic grows"
    else:
        level, advice = "ok", "enough workers: no request waited for one"
    return {"workers": workers, "busy_pct": busy_pct, "peak": peak, "level": level, "advice": advice}


def render(recs, header, gc_ok=True, max_rows=20, sat=None, fixes=None) -> str:
    """The --top screen. max_rows counts table lines, detail lines included."""
    lines = []
    for r in summarize(recs):
        whole = sum(r["ms"].values()) or 1
        bar = "".join(sym * round(BAR * r["ms"][k] / whole) for k, sym in PARTS).ljust(BAR)[:BAR]
        shares = " · ".join(f"{k} {round(100 * v / whole)}%"
                            for k, v in sorted(r["ms"].items(), key=lambda kv: -kv[1]) if v / whole >= 0.05)
        flag = f" {r['n1']}" if r["n1"] else ""
        lines.append(f"{r['endpoint'][:30]:<30} {r['reqs']:>5} {round(r['p95_ms']):>7}ms  {bar}  {shares} ({r['q']}q{flag})")
        if r["top_query"]:
            t = r["top_query"]
            lines.append(f"    ↳ {times(t['per_req'])} {fmt_ms(t['ms'])} {t['sql']}")
        for c in r["calls"]:
            lines.append(f"    ↳ {c['peer']} {times(c['per_req'])} {round(c['ms'])}ms")
        if len(lines) >= max_rows:
            break

    out = [header]
    if sat:
        warn = "⚠ " if sat["level"] == "warn" else ""
        out.append(f"workers {sat['workers']} · {sat['busy_pct']}% busy · peak {sat['peak']} in flight · {warn}{sat['advice']}")
    if fixes:
        out += ["", "FIX FIRST"] + [f"{i}. ~{fmt_ms(f['saved_ms'])} {f['label']}/req  {f['endpoint']}  [{f['kind']}] {f['what']} → {f['fix']}"
                                    for i, f in enumerate(fixes[:3], 1)]
    out += ["", f"{'ENDPOINT':<30} {'REQS':>5} {'p95':>9}  where the time went"]
    out += lines[:max_rows] or ["(waiting for requests…)"]
    out += ["", "  " + "  ".join(f"{sym} {k}" for k, sym in PARTS) + ("" if gc_ok else "  (gc n/a)")]
    return "\n".join(out)


def start_reader(lines, keep=None, site_of=None):
    """Read records on a thread (bpftrace's output blocks) and hand them over through a queue."""
    q = queue.Queue()

    def read():
        for rec in records(lines, keep, site_of):
            q.put((time.monotonic(), rec))

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    return q, reader


def drain(q, window):
    """Move new records into the window and drop the ones older than WINDOW_S."""
    while not q.empty():
        window.append(q.get_nowait())
    while window and time.monotonic() - window[0][0] > WINDOW_S:
        window.popleft()


def top(lines, header, gc_ok=True, workers=1, keep=None, worker_pids=(), site_of=None):
    """Redraw a worst-first table of the last WINDOW_S seconds every 2 s."""
    q, reader = start_reader(lines, keep, site_of)
    window, started = collections.deque(), time.monotonic()
    while True:
        time.sleep(2)
        if not reader.is_alive() and q.empty():
            return  # bpftrace exited: stop without clearing the screen, so its error stays visible
        drain(q, window)
        recs = [r for _, r in window]
        title = f"{header} · {len(window)} req in last {WINDOW_S}s · Ctrl-C to quit"
        sat = saturation(window, workers, started, memory(worker_pids))
        fixes = insights(recs, sat)
        rows = max(shutil.get_terminal_size().lines - 9 - min(len(fixes), 3), 1)
        print("\033[H\033[J" + render(recs, title, gc_ok, rows, sat, fixes), flush=True)


def make_server(lines, header, gc_ok, port, workers=1, keep=None, worker_pids=(), site_of=None):
    """Local dashboard: / serves dashboard.html, /data the current window as JSON (the page polls it)."""
    q, reader = start_reader(lines, keep, site_of)
    window, lock, started = collections.deque(), threading.Lock(), time.monotonic()
    with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
        page = f.read()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                body, ctype = page, "text/html; charset=utf-8"
            elif self.path == "/data":
                with lock:  # handler threads share the window
                    drain(q, window)
                    items = list(window)
                recs = [r for _, r in items]
                sat = saturation(items, workers, started, memory(worker_pids))
                base = baselines(recs)
                body = json.dumps({
                    "title": header, "alive": reader.is_alive(), "gc_ok": gc_ok, "window_s": WINDOW_S,
                    "count": len(recs), "workers": sat, "fixes": insights(recs, sat), "rows": summarize(recs),
                    "recent": [request_row(r, base) for r in reversed(recs[-20:])],
                }).encode()
                ctype = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # the page polls every 2 s; don't flood the terminal

    # localhost only: this process runs as root and shows request paths and query shapes
    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)


def save(path, header, recs):
    """Everything seen this run, summarized (query shapes only, never values), for --compare later."""
    with open(path, "w") as f:
        json.dump({"title": header, "requests": len(recs), "rows": summarize(recs), "fixes": insights(recs)}, f, indent=1)


def compare(before: dict, after: dict) -> str:
    """Two --save runs side by side, endpoint by endpoint, as a markdown table ready to paste into a PR."""
    def change(a, b, fmt):
        pct = f" ({(b - a) / a:+.0%})" if a else ""
        return f"{fmt(a)} → {fmt(b)}{pct}"

    old, new = ({r["endpoint"]: r for r in run["rows"]} for run in (before, after))
    lines = ["| endpoint | requests | avg time | p95 | queries / req | SQL time / req |", "|---|---|---|---|---|---|"]
    for name in sorted(old.keys() & new.keys(), key=lambda e: -old[e]["p95_ms"]):
        b, a = old[name], new[name]
        safe = name.replace("|", "\\|")  # a request path is untrusted text; don't let it break the table
        lines.append(" | ".join([
            f"| {safe}",
            f"{b['reqs']} → {a['reqs']}",
            change(sum(b["ms"].values()), sum(a["ms"].values()), fmt_ms),
            change(b["p95_ms"], a["p95_ms"], fmt_ms),
            change(b["q"], a["q"], str),
            change(b["ms"]["sql"], a["ms"]["sql"], fmt_ms) + " |",
        ]))
    only = sorted(old.keys() ^ new.keys())
    if only:
        lines += ["", "Only in one run: " + ", ".join(only)]
    return "\n".join(lines)


def pids_from_ss(ss_output: str) -> list:
    """PIDs holding the listen socket: the gunicorn master and every worker (they inherit it)."""
    return sorted({int(p) for p in re.findall(r"pid=(\d+)", ss_output)})


def worker_pids(pids) -> list:
    """The workers among the socket holders: the ones whose parent also holds it (gunicorn's master doesn't)."""
    def ppid(pid):
        with open(f"/proc/{pid}/stat") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])  # after "(comm)", which may contain spaces

    workers = [p for p in pids if ppid(p) in pids]
    return workers or pids  # a single process serving on its own


def python_binaries(pid: int) -> list:
    """The process's executable plus any libpython it maps; the interpreter (and its USDT probes) lives in one of them."""
    # shortcut: host paths only; a process in a container needs /proc/<pid>/root, add with container support
    paths = [os.path.realpath(f"/proc/{pid}/exe")]
    with open(f"/proc/{pid}/maps") as f:
        paths += sorted({line.split()[-1] for line in f if "libpython" in line})
    return paths


def has_gc_probes(path: str) -> bool:
    # the probe name is only in the .note.stapsdt section, which exists only in --with-dtrace builds
    with open(path, "rb") as f:
        return b"gc__start" in f.read()


def mysql_client_lib(pids):
    """The MySQL client library a worker maps, else the system one. A uprobe sits on the file,
    so it also fires in workers that load the library later (Django connects on the first query)."""
    for pid in pids:
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                if MYSQL_LIB.search(line.rstrip()):
                    return line.split()[-1]
    try:
        out = subprocess.run(["ldconfig", "-p"], capture_output=True, text=True).stdout
    except OSError:
        return None
    m = re.search(r"=> (\S+)$", next((l for l in out.splitlines() if MYSQL_LIB.search(l.rstrip())), ""))
    return m.group(1) if m else None


# Run by the app's own interpreter, as a separate process: finds where that CPython build keeps what the call-site
# probe walks (thread states, frames, code objects, strings) by looking in its own memory for pointers and values
# it already knows. Asking the interpreter beats a table of offsets per Python version and distro build.
OFFSETS_PROBE = r'''
import ctypes, json, sys, sysconfig, threading
if not (3, 9) <= sys.version_info[:2] <= (3, 10):
    print("{}")  # 3.11 moved frames out of the thread state; 3.8 has no PyInterpreterState_Get
    sys.exit()
api = ctypes.pythonapi
api.PyThreadState_Get.restype = api.PyInterpreterState_Get.restype = ctypes.c_void_p
def find(base, size, value, kind=ctypes.c_uint64):
    return next((o for o in range(0, size, ctypes.sizeof(kind)) if kind.from_address(base + o).value == value), None)
rt = ctypes.addressof(ctypes.c_char.in_dll(api, "_PyRuntime"))
interp, ts, main = api.PyInterpreterState_Get(), api.PyThreadState_Get(), threading.main_thread().ident
me, ts_frame = id(sys._getframe()), None
for o in range(0, 512, 8):  # a plain loop: calling a Python function here would make that the current frame
    if ctypes.c_uint64.from_address(ts + o).value == me:
        ts_frame = o
        break
seen = {}
def other():  # a new thread's state goes in front of ours, so its `next` points at ours
    seen["next"] = find(api.PyThreadState_Get(), 512, ts)
t = threading.Thread(target=other)
t.start()
t.join()
ns = {"sys": sys}
exec(compile("\n" * 12344 + "def f():\n    return sys._getframe()", "probe", "exec"), ns)
f = ns["f"]()
s = "whyslow-probe-string-of-37-characters"
data = ctypes.string_at(id(s), 128).find(s.encode())
maps = [l.split() for l in open("/proc/self/maps")]
path = next(m[-1] for m in maps if int(m[0].split("-")[0], 16) <= rt < int(m[0].split("-")[1], 16))
base = next(int(m[0].split("-")[0], 16) for m in maps if m[-1] == path and m[2] == "00000000")
print(json.dumps({
    "rt_file": path, "rt_from_base": rt - base, "rt_interp_head": find(rt, 2048, interp),
    "rt_main_thread": find(rt, 2048, main), "is_tstate_head": find(interp, 256, ts), "ts_next": seen["next"],
    "ts_thread_id": find(ts, 512, main), "ts_frame": ts_frame,
    "f_back": find(id(f), 128, id(f.f_back)), "f_code": find(id(f), 128, id(f.f_code)),
    "co_filename": find(id(f.f_code), 256, id(f.f_code.co_filename)),
    "co_name": find(id(f.f_code), 256, id(f.f_code.co_name)),
    "co_firstlineno": find(id(f.f_code), 256, 12345, ctypes.c_int32),
    "str_len": find(id(s), data, len(s)), "str_data": data, "stdlib": sysconfig.get_paths()["stdlib"],
}))
'''


def callsite_offsets(python_bin) -> dict:
    """Where this interpreter keeps what the call-site probe needs; {} when the probe can't run on it."""
    try:
        out = subprocess.run([python_bin, "-I", "-c", OFFSETS_PROBE], capture_output=True, text=True, timeout=30).stdout
        offsets = json.loads(out or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {}
    return offsets if offsets and None not in offsets.values() else {}


def runtime_address(pid, offsets):
    """Where _PyRuntime sits in this worker: its file's load address plus the offset the probe measured."""
    # all workers are forks of one master, so the address found in one worker fits them all
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            parts = line.split()
            if parts[-1] == offsets["rt_file"] and parts[2] == "00000000":
                return int(parts[0].split("-")[0], 16) + offsets["rt_from_base"]
    return None


class CallSites:
    """Names the app code behind a query from the code objects bpftrace saw (innermost frame first): the first
    one that isn't the standard library or an installed package. Reads the worker's memory, so it needs root."""

    def __init__(self, offsets):
        self.o, self.names, self.mem, self.cwd = offsets, {}, {}, {}

    def read(self, pid, addr, size):
        if pid not in self.mem:
            self.mem[pid] = open(f"/proc/{pid}/mem", "rb", buffering=0)
        self.mem[pid].seek(addr)
        return self.mem[pid].read(size)

    def word(self, pid, addr, size=8):
        return int.from_bytes(self.read(pid, addr, size), "little")

    def text(self, pid, ptr):
        # shortcut: compact ASCII strings only (nearly every path and name); anything else reads as unknown
        n = self.word(pid, ptr + self.o["str_len"])
        return self.read(pid, ptr + self.o["str_data"], n).decode("ascii") if 0 < n < 4096 else None

    def code(self, pid, ptr):
        """(file, line the function starts on, function name) of one code object, cached by address."""
        # shortcut: a freed code object's address can be reused by another; rare outside exec()/eval()-heavy apps
        if (pid, ptr) not in self.names:
            try:
                self.names[(pid, ptr)] = (self.text(pid, self.word(pid, ptr + self.o["co_filename"])),
                                          self.word(pid, ptr + self.o["co_firstlineno"], 4),
                                          self.text(pid, self.word(pid, ptr + self.o["co_name"])))
            except (OSError, ValueError, OverflowError, UnicodeDecodeError):  # a stale or bad pointer
                self.names[(pid, ptr)] = None
        return self.names[(pid, ptr)]

    def __call__(self, pid, codes):
        for ptr in codes:
            if not ptr:
                break
            path, line, name = self.code(pid, ptr) or (None, 0, None)
            if not path or not name or path.startswith("<") or path.startswith(self.o["stdlib"] + "/") \
                    or "/site-packages/" in path or "/dist-packages/" in path:
                continue
            if pid not in self.cwd:
                try:
                    self.cwd[pid] = os.readlink(f"/proc/{pid}/cwd")
                except OSError:
                    self.cwd[pid] = ""
            cwd = self.cwd[pid]
            # shortcut: the line the function starts on, not the line that ran the query (that needs f_lasti
            # and the code's line table)
            return f"{os.path.relpath(path, cwd) if cwd and path.startswith(cwd + '/') else path}:{line} {name}"
        return None


def fill_script(template: str, python_bin, mysql_lib=None, callsite=None) -> str:
    """Put the binaries into the template; drop a block whose binary isn't there (its probe couldn't attach).
    callsite = the offsets from callsite_offsets() plus "rt", _PyRuntime's address in the workers; None drops the
    call-site walk."""
    for tag, placeholder, path in (("GC", "PYTHON_BIN", python_bin), ("SQL", "MYSQL_LIB", mysql_lib)):
        if path:
            template = template.replace(placeholder, path)
        else:
            template = re.sub(rf"// {tag}-BEGIN.*?// {tag}-END\n", "", template, flags=re.S)
    if not callsite:
        return re.sub(r"[ \t]*// CALLSITE-BEGIN.*?// CALLSITE-END\n", "", template, flags=re.S)
    # bpftrace 0.14 can't index variables in a loop, so the walk is written out: one code pointer per frame
    walk = "".join(f"        $c{i} = (uint64)0;\n"
                   f"        if ($f != 0) {{ $c{i} = *(uint64 *)($f + {callsite['f_code']}); "
                   f"$f = *(uint64 *)($f + {callsite['f_back']}); }}\n" for i in range(FRAMES))
    for placeholder, value in (("        FRAME_WALK\n", walk), ("FRAME_FMT", " %lld" * FRAMES),
                               ("FRAME_ARGS", ", ".join(f"$c{i}" for i in range(FRAMES))),
                               ("RT_ADDR", callsite["rt"]), ("RT_INTERP_HEAD", callsite["rt_interp_head"]),
                               ("RT_MAIN_THREAD", callsite["rt_main_thread"]), ("IS_TSTATE_HEAD", callsite["is_tstate_head"]),
                               ("TS_THREAD_ID", callsite["ts_thread_id"]), ("TS_NEXT", callsite["ts_next"]),
                               ("TS_FRAME", callsite["ts_frame"])):
        template = template.replace(placeholder, str(value))
    return template


def main():
    ap = argparse.ArgumentParser(description="Why was this Django request slow? Watches gunicorn sync workers from the kernel.")
    ap.add_argument("--port", type=int, help="port gunicorn listens on")
    ap.add_argument("--db", type=int, default=3306, help="database port (3306 MySQL, 5432 Postgres)")
    view = ap.add_mutually_exclusive_group()
    view.add_argument("--top", action="store_true", help=f"live per-endpoint table of the last {WINDOW_S}s instead of one line per request")
    view.add_argument("--web", type=int, metavar="PORT", help="live dashboard in the browser at http://127.0.0.1:PORT/")
    ap.add_argument("--save", metavar="FILE", help="on exit, write a summary of the whole run (query shapes, no values) to FILE")
    ap.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"), help="compare two --save files as a markdown table, then exit")
    ap.add_argument("--dry-run", action="store_true", help="print what would run, then exit (no root needed)")
    args = ap.parse_args()

    if args.compare:
        runs = []
        for path in args.compare:
            with open(path) as f:
                runs.append(json.load(f))
        print(compare(*runs))
        return
    if args.port is None:
        ap.error("--port is required (or use --compare)")

    ss = subprocess.run(["ss", "-ltnpH", f"sport = :{args.port}"], capture_output=True, text=True).stdout
    pids = pids_from_ss(ss)
    if not pids:
        sys.exit(f"whyslow: nothing listening on :{args.port} (or not visible to you: run with sudo)")
    for pid in pids:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmdline = f.read().decode(errors="replace")
        if len(os.listdir(f"/proc/{pid}/task")) > 1 or any(k in cmdline for k in NOT_SYNC):
            print(f"whyslow: warning: pid {pid} does not look like a gunicorn sync worker; numbers will be wrong", file=sys.stderr)
    # shortcut: workers restarted later (max_requests) aren't seen: their RAM drops out of the advice
    wpids = worker_pids(pids)
    workers = len(wpids)

    gc_bin = next((p for p in python_binaries(pids[0]) if has_gc_probes(p)), None)
    sql_lib = mysql_client_lib(pids)
    # call sites ride on the query probe, and need a CPython whose layout the offsets probe understands
    offsets = callsite_offsets(python_binaries(pids[0])[0]) if sql_lib else {}
    rt = runtime_address(wpids[0], offsets) if offsets else None
    callsite = dict(offsets, rt=rt) if rt else None
    site_of = CallSites(callsite) if callsite else None
    with open(os.path.join(HERE, "whyslow.bt")) as f:
        prog = fill_script(f.read(), gc_bin, sql_lib, callsite)
    gc_note = f"gc via {gc_bin}" if gc_bin else "gc n/a (python built without USDT probes)"
    sql_note = f"sql text via {sql_lib}" if sql_lib else "sql text n/a (no MySQL client library)"
    site_note = "call sites on" if callsite else "call sites n/a (needs CPython 3.9/3.10 and sql text)"
    print(f"whyslow: watching :{args.port} ({workers} worker{'s' if workers > 1 else ''}, pids {', '.join(map(str, pids))})"
          f" · db :{args.db} · {gc_note} · {sql_note} · {site_note}", file=sys.stderr)

    cmd = ["bpftrace", "-B", "line", "-e", prog, str(args.port), str(args.db)]
    if gc_bin:
        # CPython's GC probes sit behind semaphores; this switches them on in the already-running workers
        cmd.insert(3, "--usdt-file-activation")
    if args.dry_run:
        print(f"BPFTRACE_STRLEN={SQL_STRLEN} " + " ".join(cmd[:-4] + ["-e", "<program below>"] + cmd[-2:]))
        print(prog)
        return
    if os.geteuid() != 0:
        sys.exit("whyslow: eBPF needs root, run with sudo")

    # errors="replace": a query can hold bytes that aren't UTF-8, and one bad byte must not kill the reader
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace",
                            env=dict(os.environ, BPFTRACE_STRLEN=str(SQL_STRLEN)))
    header = f"whyslow · :{args.port} · db :{args.db}"
    keep = [] if args.save else None
    try:
        if args.web:
            try:
                server = make_server(proc.stdout, header, bool(gc_bin), args.web, workers, keep, wpids, site_of)
            except OSError as e:
                proc.terminate()
                sys.exit(f"whyslow: can't serve the dashboard on :{args.web}: {e.strerror}")
            print(f"whyslow: dashboard at http://127.0.0.1:{args.web}/ · Ctrl-C to quit", file=sys.stderr)
            server.serve_forever()
        elif args.top:
            top(proc.stdout, header, bool(gc_bin), workers, keep, wpids, site_of)
        else:
            for out in process(proc.stdout, gc_ok=bool(gc_bin), keep=keep, site_of=site_of):
                print(out, flush=True)
    except KeyboardInterrupt:
        pass  # Ctrl-C also reaches bpftrace, which exits
    if args.save:
        save(args.save, header, list(keep))
        print(f"whyslow: saved {len(keep)} requests to {args.save}", file=sys.stderr)
    rc = proc.wait()
    if rc:
        sys.exit(f"whyslow: bpftrace exited with code {rc} (its error is above)")


if __name__ == "__main__":
    main()
