# whyslow lab

Prove the probe on a local gunicorn sync worker + MySQL.

1. `sudo apt install bpftrace`
2. `sudo docker run -d --name whyslow-mysql -e MYSQL_ROOT_PASSWORD=whyslow -p 127.0.0.1:3306:3306 mysql:8.0` (wait ~20 s)
3. Terminal 1: `cd ~/Downloads/whyslow/lab && gunicorn -w 1 -b 127.0.0.1:8000 app:application`
   and a stand-in outside service for `/api/`: `python3 ~/Downloads/whyslow/lab/slow_api.py &`
4. Terminal 2 (start **after** gunicorn — GC probes are only switched on in processes already running):
   `cd ~/Downloads/whyslow && sudo python3 whyslow.py --port 8000 --db 3306`
   (add `--top` for a live per-endpoint table of the last 60 s, worst first;
   add `--web 9000` for the same as a browser dashboard at http://127.0.0.1:9000/ (localhost only);
   both start with a "fix first" list ranked by the time each fix would save;
   add `--save before.json` to keep a summary of the run (query shapes, never values) when you press Ctrl-C;
   add `--dry-run` to see what it found and the bpftrace program it would run, without root)
   Prove a fix: save a run before and after it, then `python3 whyslow.py --compare before.json after.json`
   prints a markdown table for the PR.
5. Terminal 3, with expected output:
   - `curl -s 127.0.0.1:8000/fast/` → queued ≈ 0 ms
   - `for i in 1 2 3 4 5; do curl -s -o /dev/null 127.0.0.1:8000/slow/ & done; wait` → queued ≈ 0, 1000, 2000, 3000, 4000 ms; off-cpu ≈ 1000 ms each.
     With `--top` / `--web`: workers line says peak 5 in flight on 1 worker → `gunicorn -w 5`
   - `curl -s 127.0.0.1:8000/n1/` → `… ms in 30 sql (N+1) · … · top query 30× SELECT ?` (first request after start has a few extra for the MySQL handshake)
   - `curl -s 127.0.0.1:8000/gc/` → gc > 0 ms
   - `curl -s 127.0.0.1:8000/api/` → off-cpu ≈ 600 ms · `127.0.0.1:8001 2× 600ms`
   - `curl -s 127.0.0.1:8000/hang/` → `connect 10.255.255.1:81 1× 3000ms (1 unanswered)`, and a "hang" in Fix first
     (a network that rejects that address at once gives a `connect failed` in a few ms instead: refused, not slow)
   - `curl -s 127.0.0.1:8000/n1/` then `curl -s 127.0.0.1:8000/slowq/` a few times → Fix first shows
     `slow query`: `SELECT SLEEP(?) took 500 ms each, …× the fastest query` (the DB is doing the work, not the network)
   - `--web`: click a recent request → waterfall; for `/n1/` it shows 30 `SELECT ?` rows in order
   - call sites (CPython 3.9/3.10): each query says which function sent it, `↳ app.py:43 n1`, and Fix first
     ends with `· in app.py:43 n1`; the startup line says `call sites on`
   - send 5 `/slow/` one at a time, then the 5-at-once loop → the later ones say
     `usually 1.0 s: +… waiting for a worker`
   - Control: restart gunicorn with `-w 5`, repeat the `slow/` loop → every queued ≈ 0 ms
6. `gc n/a` means your Python was built without USDT probes (official Docker images, pyenv); Ubuntu/Debian's system Python has them.
   gc always 0 on a GC-heavy view means the probes were not switched on: step 4 was started before gunicorn, or gunicorn was restarted after it.
7. `sql text n/a` means no MySQL client library was found; you still get query counts and time, just no query text.
   Query text never shows values: every literal becomes `?`.
