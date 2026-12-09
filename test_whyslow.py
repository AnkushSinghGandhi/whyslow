import ctypes
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import whyslow


class TestWhyslow(unittest.TestCase):
    def test_full_line(self):
        out = list(whyslow.process([
            "Attaching 10 probes...",
            r"U 101 GET /n1/ HTTP/1.1\x0d\x0aHost: x",
            "R 101 812000000 2003000000 600000000 20000000 31 250000000",
        ]))
        self.assertEqual(out, [
            "GET /n1/  2815ms → 2003ms queued · 250ms in 31 sql (N+1?) · 350ms off-cpu · 192ms cpu · 20ms gc"
        ])

    def test_r_without_u(self):
        self.assertEqual(
            list(whyslow.process(["R 7 1000000 0 0 0 0 0"])),
            ["? ?  1ms → 0ms queued · 0ms in 0 sql · 0ms off-cpu · 1ms cpu · 0ms gc"],
        )

    def test_format_line(self):
        self.assertEqual(
            whyslow.format_line("GET", "/x/", 5000000, 0, 4000000, 2000000, 9, 1000000),
            "GET /x/  5ms → 0ms queued · 1ms in 9 sql · 3ms off-cpu · 0ms cpu · 2ms gc",
        )

    def test_sql_wait_longer_than_off_cpu(self):
        # parts must still add up to the total
        self.assertEqual(
            whyslow.format_line("GET", "/y/", 10000000, 0, 2000000, 0, 1, 5000000),
            "GET /y/  10ms → 0ms queued · 5ms in 1 sql · 0ms off-cpu · 5ms cpu · 0ms gc",
        )

    def test_interleaved_tids(self):
        out = list(whyslow.process([
            r"U 1 GET /a/ HTTP/1.1",
            r"U 2 GET /b/ HTTP/1.1",
            "R 2 1000000 0 0 0 0 0",
            "R 1 1000000 0 0 0 0 0",
        ]))
        self.assertTrue(out[0].startswith("GET /b/ "))
        self.assertTrue(out[1].startswith("GET /a/ "))

    def test_malformed(self):
        self.assertEqual(list(whyslow.process(["R 1 notanumber 0 0 0 0 0", "R 1 0 0 0 0 0", "garbage"])), [])

    def test_gc_unavailable_says_na_not_zero(self):
        out = list(whyslow.process(["R 7 1000000 0 0 0 0 0"], gc_ok=False))
        self.assertEqual(out, ["? ?  1ms → 0ms queued · 0ms in 0 sql · 0ms off-cpu · 1ms cpu · gc n/a"])

    def test_pids_from_ss(self):
        ss = 'LISTEN 0 2048 127.0.0.1:8000 0.0.0.0:* users:(("gunicorn",pid=445,fd=5),("gunicorn",pid=440,fd=5))\n'
        self.assertEqual(whyslow.pids_from_ss(ss), [440, 445])
        self.assertEqual(whyslow.pids_from_ss(""), [])

    def test_has_gc_probes(self):
        with tempfile.TemporaryDirectory() as d:
            yes, no = os.path.join(d, "yes"), os.path.join(d, "no")
            with open(yes, "wb") as f:
                f.write(b"\x7fELF...python\0gc__start\0...")
            with open(no, "wb") as f:
                f.write(b"\x7fELF...python\0...")
            self.assertTrue(whyslow.has_gc_probes(yes))
            self.assertFalse(whyslow.has_gc_probes(no))

    def test_fill_script(self):
        with open(os.path.join(os.path.dirname(__file__), "whyslow.bt")) as f:
            template = f.read()
        with_gc = whyslow.fill_script(template, "/usr/bin/python3.10")
        self.assertIn("usdt:/usr/bin/python3.10:python:gc__start", with_gc)
        self.assertNotIn("PYTHON_BIN", with_gc)
        without_gc = whyslow.fill_script(template, None)
        self.assertNotIn("usdt:", without_gc)
        self.assertNotIn("PYTHON_BIN", without_gc)
        self.assertIn("kprobe:tcp_close", without_gc)  # only the GC block is dropped
        self.assertNotIn("@gcts", without_gc)  # anything left outside the block would be an undefined map
        # Ubuntu's bpftrace 0.14 can't attach BEGIN/END (stripped trigger symbols)
        self.assertNotRegex(template, r"(?m)^(BEGIN|END)\b")
        with_sql = whyslow.fill_script(template, None, "/usr/lib/libmysqlclient.so.21")
        self.assertIn("uprobe:/usr/lib/libmysqlclient.so.21:mysql_real_query", with_sql)
        self.assertIn("uretprobe:/usr/lib/libmysqlclient.so.21:mysql_real_query", with_sql)
        for m in ("@qptr", "@qlen", "@qstart"):  # used outside the block, they'd be undefined once it's dropped
            self.assertNotIn(m, without_gc)
        for prog in (with_gc, without_gc, with_sql):
            self.assertNotIn("MYSQL_LIB", prog)
        self.assertNotIn("uprobe:", without_gc)

    def test_fill_script_call_sites(self):
        with open(os.path.join(os.path.dirname(__file__), "whyslow.bt")) as f:
            template = f.read()
        lib = "/usr/lib/libmysqlclient.so.21"
        found = {"rt": 1000, "rt_interp_head": 32, "rt_main_thread": 72, "is_tstate_head": 8, "ts_thread_id": 176,
                 "ts_next": 8, "ts_frame": 24, "f_code": 32, "f_back": 24}
        on = whyslow.fill_script(template, None, lib, found)
        self.assertIn('printf("F %d %lld' + " %lld" * whyslow.FRAMES + '\\n"', on)
        self.assertIn(f"$c{whyslow.FRAMES - 1} = *(uint64 *)($f + 32)", on)
        # no offsets, or no query probe to hang the walk on: the walk is gone, and nothing is left unfilled
        for prog in (on, whyslow.fill_script(template, None, lib), whyslow.fill_script(template, None, None, found)):
            for placeholder in ("RT_ADDR", "RT_INTERP_HEAD", "RT_MAIN_THREAD", "IS_TSTATE_HEAD", "TS_THREAD_ID",
                                "TS_NEXT", "TS_FRAME", "FRAME_WALK", "FRAME_FMT", "FRAME_ARGS"):
                self.assertNotIn(placeholder, prog)
        for prog in (whyslow.fill_script(template, None, lib), whyslow.fill_script(template, None, None, found)):
            self.assertNotIn("F %d", prog)
            self.assertNotIn("CALLSITE", prog)

    def test_call_sites_join_their_query_in_any_order(self):
        # F (the Python stack) is printed when a query starts, Q when it returns: they can arrive either way round
        names = {11: "app.py:43 n1", 33: "views.py:9 other"}
        lines = [r"U 5 GET /n1/ HTTP/1.1", "F 5 1000 11 99 0"]
        lines += [f"Q 5 {1000 + i} 8 2000000 SELECT {i}" for i in range(6)]
        lines += ["F 5 1001 33 0",  # the same shape from a second caller (like get_category and get_category_name)
                  "Q 5 2000 22 50000 SELECT `x` FROM `y`", "F 5 2000 33 0", "F 5 3000 44 0", "R 5 50000000 0 0 0 7 12050000"]
        (rec,) = whyslow.records(lines, site_of=lambda pid, codes: names.get(codes[0]))
        both = "app.py:43 n1 + views.py:9 other"
        self.assertEqual(rec.sites, {"SELECT ?": both, "SELECT … FROM y": "views.py:9 other"})
        self.assertEqual(whyslow.details([rec])["top_query"]["site"], both)
        n1 = next(f for f in whyslow.insights([rec]) if f["kind"] == "N+1")
        self.assertTrue(n1["what"].endswith(f"· in {both}"))
        # each query in the waterfall names its own caller; one without an F line names none
        self.assertEqual([w.get("site") for w in whyslow.waterfall(rec) if w["kind"] == "sql"][:3],
                         ["app.py:43 n1", "views.py:9 other", None])
        self.assertIsNone(next(whyslow.records(lines)).sites)  # no resolver (not root, old Python): no sites, no harm

    @unittest.skipUnless((3, 9) <= sys.version_info[:2] <= (3, 10), "call sites support CPython 3.9 and 3.10")
    def test_call_sites_read_real_code_objects(self):
        # the walk the bpftrace probe does, done on this test's own memory with the offsets the interpreter reported
        o = whyslow.callsite_offsets(sys.executable)
        rt = whyslow.runtime_address(os.getpid(), o)
        self.assertEqual(rt, ctypes.addressof(ctypes.c_char.in_dll(ctypes.pythonapi, "_PyRuntime")))
        u = lambda a: ctypes.c_uint64.from_address(a).value
        main, t = u(rt + o["rt_main_thread"]), u(u(rt + o["rt_interp_head"]) + o["is_tstate_head"])
        while t and u(t + o["ts_thread_id"]) != main:  # other tests leave threads running
            t = u(t + o["ts_next"])
        f = ctypes.c_uint64.from_address(t + o["ts_frame"]).value  # inline: a helper's frame would be the current one
        codes = []
        while f and len(codes) < whyslow.FRAMES:
            codes.append(u(f + o["f_code"]))
            f = u(f + o["f_back"])
        me = sys._getframe().f_code
        self.assertEqual(codes[0], id(me))
        # read back through /proc/<pid>/mem: the stdlib frame is skipped, this test is the first app frame
        path = os.path.relpath(me.co_filename) if me.co_filename.startswith(os.getcwd() + "/") else me.co_filename
        stdlib = json.decoder.JSONDecoder.decode.__code__
        self.assertEqual(whyslow.CallSites(o)(os.getpid(), [id(stdlib), id(me)]), f"{path}:{me.co_firstlineno} {me.co_name}")

    def test_sql_shape_hides_values(self):
        q = ("SELECT `a`.`id`, `a`.`email` FROM `a` WHERE `a`.`email` = 'bob@x.com' AND `a`.`n` IN (1, 2, 3) "
             "AND `a`.`t` = \"it's\" LIMIT 21")
        self.assertEqual(whyslow.sql_shape(q, len(q)), "SELECT … FROM a WHERE a.email = ? AND a.n IN (?…) AND a.t = ? LIMIT ?")
        self.assertEqual(whyslow.sql_shape("SELECT 7", 8), "SELECT ?")
        self.assertEqual(whyslow.sql_shape(r"SELECT 1 FROM `t` WHERE `t`.`s` = 'a\'b''c'", 40), "SELECT … FROM t WHERE t.s = ?")
        # a newline in a literal ends bpftrace's line, leaving the literal unterminated: drop it, never show it
        cut = whyslow.sql_shape("UPDATE `u` SET `bio` = 'line one", 90)
        self.assertNotIn("line", cut)
        self.assertTrue(cut.endswith("?…"))

    def test_sql_shape_long_query_tail(self):
        # only the last 200 bytes arrive, starting anywhere (here inside a literal)
        tail = "ice@x.com', `t`.`b` FROM `t` WHERE `t`.`id` = 5"
        self.assertEqual(whyslow.sql_shape(tail, 900), "… FROM t WHERE t.id = ?")
        self.assertEqual(whyslow.sql_shape("x', 'bob@x.com')", 900), "(long query, 900 bytes)")
        # str() keeps 199 bytes of text (its 200-byte buffer holds the NUL), so 200 bytes is already a tail
        self.assertEqual(whyslow.sql_shape("ob@x.com' FROM `t` WHERE `t`.`id` = 5 LIMIT 1", 200), "… FROM t WHERE t.id = ? LIMIT ?")
        self.assertEqual(whyslow.sql_shape("SELECT 1 FROM `t` LIMIT 1", 199), "SELECT … FROM t LIMIT ?")

    def test_peer(self):
        lo = int.from_bytes(bytes([127, 0, 0, 1]), "little")
        self.assertEqual(whyslow.peer(lo, 6379), "redis 127.0.0.1:6379")
        self.assertEqual(whyslow.peer(int.from_bytes(bytes([10, 0, 0, 200]), "little"), 8001), "10.0.0.200:8001")
        self.assertEqual(whyslow.peer(0, 443), "https ?:443")

    def test_queries_and_calls_join_their_request(self):
        lo = int.from_bytes(bytes([127, 0, 0, 1]), "little")
        lines = [r"U 5 GET /n1/ HTTP/1.1"]
        lines += [f"Q 5 {i * 1000000} 8 100000 SELECT {i}" for i in range(30)] + ["Q 5 22000000 22 50000 SELECT `x` FROM `y`"]
        lines += [f"X 5 50000000 {lo} 8001 300000000", f"X 5 60000000 {lo} 8001 100000000", "R 5 500000000 0 450000000 0 31 2000000"]
        lines += [r"U 5 GET /fast/ HTTP/1.1", "R 5 1000000 0 0 0 0 0"]  # same worker, next request: starts clean
        recs = list(whyslow.records(lines))
        self.assertEqual(recs[0].queries, {"SELECT ?": [30, 3000000, 0], "SELECT … FROM y": [1, 50000, 0]})
        self.assertEqual(recs[0].calls, {"127.0.0.1:8001": [2, 400000000]})
        self.assertIsNone(recs[1].queries)
        out = list(whyslow.process(lines))
        self.assertIn("31 sql (N+1) ·", out[0])  # confirmed by the repeated shape, so no "?"
        self.assertIn("top query 30× SELECT ? (3ms)", out[0])
        self.assertIn("127.0.0.1:8001 2× 400ms", out[0])
        self.assertNotIn("N+1", out[1])

    def test_duplicates_are_told_apart_from_n_plus_1(self):
        # the cnext pattern: exists() twice and then first(), with the same values, for every article
        lines = []
        for article in range(10):
            lines += [f"Q 9 0 60 77000000 SELECT 1 FROM `m` WHERE (`m`.`article_id` = {article} AND `k`.`entity_id` = 17) LIMIT 1"] * 3
        lines.append("R 9 2400000000 0 2300000000 0 30 2310000000")
        (rec,) = whyslow.records(lines)
        self.assertEqual(rec.queries, {"SELECT … FROM m WHERE (m.article_id = ? AND k.entity_id = ?) LIMIT ?": [30, 2310000000, 20]})
        found = {f["kind"]: f for f in whyslow.insights([rec])}
        self.assertAlmostEqual(found["N+1"]["saved_ms"], 9 * 77)  # 10 different articles → 1 batched query
        self.assertAlmostEqual(found["duplicate"]["saved_ms"], 20 * 77)  # the 2 extra copies per article
        self.assertEqual(whyslow.insights([rec])[0]["kind"], "duplicate")  # biggest saving first

    def test_insights_rank_by_total_time_saved(self):
        ms = 1000000
        busy = [whyslow.Rec("GET", "/busy/", 20 * ms, 0, 0, 10 * ms, 0, 0) for _ in range(100)]  # 10 ms GC × 100 requests
        rare = [whyslow.Rec("GET", "/rare/", 200 * ms, 0, 0, 100 * ms, 0, 0)] * 3  # 100 ms GC × 3 requests
        fixes = whyslow.insights(busy + rare)
        self.assertEqual([f["endpoint"] for f in fixes], ["GET /busy/", "GET /rare/"])
        self.assertEqual(fixes[0]["kind"], "GC")
        # one slow GC on a single request (a fresh worker's first request, say) is not a finding yet
        self.assertEqual(whyslow.insights(rare[:1]), [])
        calm = [whyslow.Rec("GET", "/ok/", 20 * ms, 0, 0, 0, 1, ms, {"SELECT ?": [1, ms, 0]})]
        self.assertEqual(whyslow.insights(calm), [])  # nothing worth fixing → empty, not noise
        now = time.monotonic()
        queued = [(now, whyslow.Rec("GET", "/q/", 100 * ms, 300 * ms, 0, 0, 0, 0))] * 4
        sat = whyslow.saturation(queued, 1, now - 60, mem=(250, 9000))
        self.assertIn("≈ +750 MB RAM, 9000 MB available", sat["advice"])
        self.assertEqual(whyslow.insights([r for _, r in queued], sat)[0]["kind"], "queue")

    def test_connect_that_never_answers_is_a_hang(self):
        # the dogfood case: staging DB unreachable, gunicorn kills the worker at 120 s, still waiting on connect
        db = int.from_bytes(bytes([10, 0, 0, 9]), "little")
        lines = [r"U 3 GET /api/1/locations/ HTTP/1.1", f"C 3 100000 {db} 3306 121000000000 0",
                 "R 3 121400000000 0 121300000000 0 0 0"]
        (rec,) = whyslow.records(lines)
        self.assertEqual(rec.connects, {"mysql 10.0.0.9:3306": [1, 121000000000, 1]})
        self.assertEqual([(w["kind"], w["label"]) for w in whyslow.waterfall(rec)],
                         [("connect", "mysql 10.0.0.9:3306 (never answered)")])
        (fix,) = whyslow.insights([rec])
        self.assertEqual((fix["kind"], fix["label"]), ("hang", "lost"))
        self.assertIn("1 of 1 never answered", fix["what"])
        self.assertIn("connect mysql 10.0.0.9:3306 1× 121000ms (1 unanswered)", list(whyslow.process(lines))[0])
        # and the workers card must not read the stuck worker as load
        sat = whyslow.saturation([(time.monotonic(), rec)], 2, time.monotonic() - 60)
        self.assertIn("that's a hang, not load", sat["advice"])
        self.assertNotIn("gunicorn -w", sat["advice"])

    def test_connect_refused_fast_is_not_a_hang(self):
        # the lab's /hang/ on a network that rejects 10.255.255.1 at once: the fix is the address, not a timeout
        lines = [r"U 6 GET /hang/ HTTP/1.1", "C 6 100000 0 81 4400000 0", "R 6 6000000 0 5000000 0 0 0"]
        (rec,) = whyslow.records(lines)
        (fix,) = whyslow.insights([rec])
        self.assertEqual((fix["kind"], fix["label"]), ("connect failed", "lost"))
        self.assertEqual(fix["what"], "1 of 1 connects to ?:81 failed after 4.4 ms")
        self.assertIn("refused or unreachable", fix["fix"])
        self.assertEqual(whyslow.waterfall(rec)[0]["label"], "?:81 (refused or unreachable)")

    def test_reconnect_every_request(self):
        ms = 1000000
        lines = []
        for _ in range(4):  # CONN_MAX_AGE=0: Django connects to the DB again on every request
            lines += [r"U 4 GET /x/ HTTP/1.1", f"C 4 0 0 3306 {80 * ms} 1", f"R 4 {200 * ms} 0 {150 * ms} 0 3 {100 * ms}"]
        recs = list(whyslow.records(lines))
        (fix,) = whyslow.insights(recs)
        self.assertEqual(fix["kind"], "reconnect")
        self.assertAlmostEqual(fix["saved_ms"], 80)
        self.assertIn("CONN_MAX_AGE", fix["fix"])

    def test_save_and_compare(self):
        ms = 1000000
        q = "SELECT … FROM t WHERE t.id = ?"
        before = [whyslow.Rec("GET", "/a/", 1000 * ms, 0, 900 * ms, 0, 162, 900 * ms, {q: [162, 900 * ms, 0]})] * 2
        after = [whyslow.Rec("GET", "/a/", 100 * ms, 0, 50 * ms, 0, 6, 50 * ms, {q: [6, 50 * ms, 0]}),
                 whyslow.Rec("GET", "/new|x/", ms, 0, 0, 0, 0, 0)]
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, n) for n in ("before.json", "after.json")]
            for path, recs in zip(paths, (before, after)):
                whyslow.save(path, "hdr", recs)
            runs = [json.load(open(p)) for p in paths]
        table = whyslow.compare(*runs)
        self.assertIn("| GET /a/ | 2 → 1 | 1.0 s → 100 ms (-90%) | 1.0 s → 100 ms (-90%) | 162 → 6 (-96%) | 900 ms → 50 ms (-94%) |", table)
        self.assertIn("Only in one run: GET /new|x/", table)
        self.assertEqual(runs[0]["fixes"][0]["kind"], "N+1")

    def test_worker_pids_skip_the_master(self):
        self.assertEqual(whyslow.worker_pids([os.getppid(), os.getpid()]), [os.getpid()])
        self.assertEqual(whyslow.worker_pids([os.getpid()]), [os.getpid()])  # one process serving on its own
        rss, free = whyslow.memory([os.getpid()])
        self.assertGreater(rss, 1)
        self.assertGreater(free, 1)

    def test_n1_needs_a_repeat_when_query_text_is_known(self):
        many_different = {f"SELECT … FROM t{i}": [1, 0, 0] for i in range(20)}
        r = whyslow.Rec("GET", "/x/", 1, 0, 0, 0, 20, 0, many_different)
        self.assertEqual(whyslow.details([r])["n1"], "")
        self.assertEqual(whyslow.details([r._replace(queries=None)])["n1"], "N+1?")

    def test_saturation_staircase(self):
        ms, now = 1000000, time.monotonic()
        # the lab's 5 /slow/ requests on 1 worker: all arrived together, each served for 1 s after the ones before it
        window = [(now - 5 + i, whyslow.Rec("GET", "/slow/", 1000 * ms, (i - 1) * 1000 * ms, 0, 0, 0, 0)) for i in range(1, 6)]
        s = whyslow.saturation(window, 1, now - 60)
        self.assertEqual((s["peak"], s["level"]), (5, "warn"))
        self.assertIn("gunicorn -w 5", s["advice"])
        self.assertEqual(s["busy_pct"], 8)  # 5 s of work in 60 s
        one_at_a_time = [(now - 10 + 2 * i, whyslow.Rec("GET", "/x/", 1000 * ms, 0, 0, 0, 0, 0)) for i in range(3)]
        self.assertEqual(whyslow.saturation(one_at_a_time, 1, now - 60)["level"], "ok")
        self.assertEqual(whyslow.saturation([], 1, now)["advice"], "waiting for requests")

    @unittest.skipUnless(importlib.util.find_spec("MySQLdb"), "mysqlclient not installed")
    def test_mysql_client_lib_found_in_maps(self):
        import MySQLdb  # noqa: F401  (maps libmysqlclient into this process)
        self.assertRegex(whyslow.mysql_client_lib([os.getpid()]), r"/lib(mysqlclient|mariadb)\.so")

    def test_route_groups_ids(self):
        self.assertEqual(whyslow.route("/orders/123/"), "/orders/:id/")
        self.assertEqual(whyslow.route("/u/550e8400-e29b-41d4-a716-446655440000/x"), "/u/:id/x")
        self.assertEqual(whyslow.route("/search/?q=42"), "/search/")
        self.assertEqual(whyslow.route("/v2/items/"), "/v2/items/")

    def test_breakdown_adds_up_to_total(self):
        p = whyslow.breakdown(812000000, 2003000000, 600000000, 20000000, 250000000)
        self.assertEqual(sum(p.values()), 2003000000 + 812000000)

    def test_render_worst_first_and_grouped(self):
        ms = 1000000
        recs = [
            whyslow.Rec("GET", "/orders/1/", 100 * ms, 0, 50 * ms, 0, 37, 50 * ms),
            whyslow.Rec("GET", "/orders/2/", 300 * ms, 0, 50 * ms, 0, 37, 50 * ms),
            whyslow.Rec("GET", "/slow/", 1000 * ms, 3000 * ms, 1000 * ms, 0, 0, 0),
        ]
        out = whyslow.render(recs, "hdr").splitlines()
        rows = [l for l in out if l.startswith("GET ")]
        self.assertEqual(len(rows), 2)  # both orders requests in one row
        self.assertTrue(rows[0].startswith("GET /slow/"))  # worst p95 first
        self.assertIn("queued 75%", rows[0])
        self.assertTrue(rows[1].startswith("GET /orders/:id/"))
        self.assertIn("    2 ", rows[1])  # REQS
        self.assertIn("300ms", rows[1])  # p95 of [100, 300] is 300
        self.assertIn("(37q N+1?)", rows[1])

    def test_render_empty_and_gc_na(self):
        out = whyslow.render([], "hdr", gc_ok=False)
        self.assertIn("(waiting for requests…)", out)
        self.assertIn("(gc n/a)", out)

    def test_web_dashboard_serves_page_and_data(self):
        lines = [r"U 1 GET /orders/7/?token=secret HTTP/1.1", "Q 1 1000000 50 900000 SELECT `o`.`id` FROM `o` WHERE `o`.`t` = 'secret'",
                 "R 1 300000000 400000000 280000000 0 37 250000000"]
        server = whyslow.make_server(iter(lines), "hdr", True, 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        get = urllib.request.build_opener(urllib.request.ProxyHandler({})).open  # never via a proxy
        try:
            for _ in range(250):  # the reader thread needs a moment (up to 5 s on a busy machine)
                data = json.loads(get(base + "/data").read())
                if data["count"]:
                    break
                time.sleep(0.02)
            self.assertEqual(data["rows"][0]["endpoint"], "GET /orders/:id/")
            self.assertEqual(data["rows"][0]["q"], 37)
            self.assertEqual(data["recent"][0]["total_ms"], 700)
            self.assertEqual(data["rows"][0]["top_query"]["sql"], "SELECT … FROM o WHERE o.t = ?")
            self.assertEqual(data["recent"][0]["why"], "")
            self.assertIn("SELECT … FROM o WHERE o.t = ?", [w["label"] for w in data["recent"][0]["waterfall"]])
            self.assertEqual(data["workers"]["workers"], 1)
            self.assertNotIn("secret", json.dumps(data))  # URL query strings and SQL values never reach the page
            self.assertIn(b"<title>whyslow</title>", get(base + "/").read())
            with self.assertRaises(urllib.error.HTTPError):
                get(base + "/whyslow.py")  # serves the page and the data, no files
        finally:
            server.shutdown()
            server.server_close()

    def test_python_binaries_includes_own_interpreter(self):
        self.assertIn(os.path.realpath(sys.executable), whyslow.python_binaries(os.getpid()))

    def test_waterfall_in_time_order_with_python_gaps(self):
        lo = int.from_bytes(bytes([127, 0, 0, 1]), "little")
        lines = [r"U 7 GET /w/ HTTP/1.1", "Q 7 10000000 8 20000000 SELECT 1", f"X 7 40000000 {lo} 8001 30000000",
                 "G 7 72000000 5000000", "Q 7 999000000000 8 1000000 SELECT 2",  # offset past the end: not drawn
                 "R 7 100000000 50000000 60000000 5000000 2 21000000"]
        (rec,) = whyslow.records(lines)
        self.assertEqual(rec.queries["SELECT ?"][0], 2)
        rows = whyslow.waterfall(rec)
        self.assertEqual([(w["kind"], w["start_ms"], w["ms"]) for w in rows],
                         [("queued", 0.0, 50.0), ("python", 50.0, 10.0), ("sql", 60.0, 20.0), ("python", 80.0, 10.0),
                          ("call", 90.0, 30.0), ("gc", 122.0, 5.0), ("python", 127.0, 23.0)])
        self.assertEqual((rows[2]["label"], rows[4]["label"]), ("SELECT ?", "127.0.0.1:8001"))

    def test_spans_are_capped_and_not_kept_for_save(self):
        lines = [f"Q 8 {i} 8 1000 SELECT {i}" for i in range(250)] + ["R 8 1000000000 0 0 0 250 250000"]
        keep = []
        (rec,) = whyslow.records(lines, keep)
        self.assertEqual(len(rec.spans), whyslow.SPANS_MAX)
        self.assertTrue(whyslow.request_row(rec)["capped"])
        self.assertIsNone(keep[0].spans)

    def test_explain_slow_request_against_usual(self):
        ms = 1000000
        usual = [whyslow.Rec("GET", "/x/", 300 * ms, 0, 250 * ms, 0, 2, 250 * ms)] * 5
        slow = whyslow.Rec("GET", "/x/", 1200 * ms, 3000 * ms, 1150 * ms, 0, 14, 1150 * ms)
        base = whyslow.baselines(usual + [slow])
        self.assertEqual(whyslow.explain(slow, base),
                         "4.2 s, usually 300 ms: +3.0 s waiting for a worker, +900 ms in sql (12 more queries)")
        self.assertEqual(whyslow.explain(usual[0], base), "")
        self.assertEqual(whyslow.explain(slow, whyslow.baselines(usual[:3] + [slow])), "")  # too few to know "usual"

    def test_slow_query_vs_round_trips(self):
        ms = 1000000
        q = {"SELECT ?": [30, 3 * ms, 0], "SELECT SLEEP(?)": [1, 500 * ms, 0]}
        found = {f["kind"]: f for f in whyslow.insights([whyslow.Rec("GET", "/slowq/", 600 * ms, 0, 550 * ms, 0, 31, 503 * ms, q)] * 3)}
        self.assertTrue(found["slow query"]["what"].startswith("SELECT SLEEP(?) took 500 ms each, 5000× the fastest query"))
        self.assertIn("EXPLAIN", found["slow query"]["fix"])
        self.assertAlmostEqual(found["slow query"]["saved_ms"], 499.9)
        self.assertTrue(found["N+1"]["what"].endswith("mostly round trip)"))
        # every query equally slow (a far-away DB): that's round trips, not a slow query
        same = {"SELECT … FROM m WHERE m.id = ?": [30, 30 * 77 * ms, 0]}
        kinds = [f["kind"] for f in whyslow.insights([whyslow.Rec("GET", "/m/", 2400 * ms, 0, 2300 * ms, 0, 30, 2310 * ms, same)] * 3)]
        self.assertNotIn("slow query", kinds)


if __name__ == "__main__":
    unittest.main()
