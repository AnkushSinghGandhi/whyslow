<a href="https://warriorwhocodes.com"><img src="repo_images/header.jpg"></a>

<p align="center">
  <a href="https://ankushsinghgandhi.github.io">
    <img src="https://img.shields.io/badge/Website-3b5998?style=flat-square&logo=google-chrome&logoColor=white" />
  </a>
  <a href="http://twitter.com/ankushsgandhi">
    <img src="https://img.shields.io/badge/-Twitter-blue?style=flat-square&logo=twitter&logoColor=white" />
  </a>
   <a href="https://www.linkedin.com/in/ankush-singh-gandhi-2487771aa/">
    <img src="https://img.shields.io/badge/-LinkedIn-0e76a8?style=flat-square&logo=Linkedin&logoColor=white" />
  </a>
  <a href="https://dev.to/@ankushsinghgandhi">
    <img src="https://img.shields.io/badge/-Dev.to-grey?style=flat-square&logo=dev.to&logoColor=white"/>
  </a>
  <a href="https://stackoverflow.com/users/13790266/ankush-singh">
    <img src="https://img.shields.io/badge/-Stackoverflow-orange?style=flat-square&logo=stackoverflow&logoColor=white"/>
  </a>
  <a href="https://leetcode.com/ankushsinghgandhi/">
    <img src="https://img.shields.io/badge/-Leetcode-yellow?style=flat-square&logo=Leetcode&logoColor=white"/>
  </a>
    <a href="https://www.hackerrank.com/ankushsgandhi">
    <img src="https://img.shields.io/badge/-HackerRank-green?style=flat-square&logo=Hackerrank&logoColor=white"/>
  </a>
    <a href="https://www.hackerearth.com/@bhanusinghank">
    <img src="https://img.shields.io/badge/-Hackerearth-purple?style=flat-square&logo=Hackerearth&logoColor=white"/>
  </a>
</p>

# whyslow

> **Why was this Django request slow?** One command, zero code changes.

```
GET /orders/  820ms → 400ms queued · 250ms in 37 SQL queries (N+1!) · 90ms GC pause · 80ms Python CPU
```

whyslow watches a running gunicorn + Django app from the Linux kernel using eBPF and adds up, for every request, where the time actually went, including the time your APM never sees.

> 🚧 **Status: MVP.** Works in a local lab (gunicorn sync worker + MySQL, bpftrace 0.14, kernel 6.8). Try it with [lab/README.md](lab/README.md). Being built in public while learning eBPF.

## Why

Tracing shows you the spans you instrumented. A request can still lose time before and between those spans:

- waiting in the server's accept queue before a worker picks it up
- frozen in a garbage-collection pause
- waiting for the GIL, or sleeping off-CPU
- making the same SQL query 37 times (N+1)

ClickPost found exactly this in production: requests queued for up to 11 s in gunicorn, and GC pauses of up to 1.27 s ([write-up](https://forum.djangoproject.com/t/how-we-found-2-seconds-of-hidden-latency-in-our-django-app-using-ebpf/46114)).

## What's different

Good tools already measure each of these on its own (see [Related work](#related-work)). whyslow joins them into **one line per request**: queue + CPU + off-CPU + GC + SQL. It runs in your terminal, needs no backend, and you change no app code.

## whyslow vs APM

> Your APM says a request took 820 ms, but its spans add up to 300 ms. **whyslow shows where the other 520 ms went.**

whyslow does not replace your APM. An APM agent runs inside your Python process, so it times the code it patched. It cannot time what happens before Python sees the request, or while Python itself is frozen in GC or waiting for the GIL. whyslow watches from the kernel, so it can.

The whyslow column lists v1 goals. The MVP already measures queue, SQL, off-CPU and GC time; GIL wait is not built yet.

| | APM (Datadog, New Relic, Sentry) | whyslow |
|---|---|---|
| Setup | SDK, config, hosted account | one command (needs root) |
| Time in the accept queue | only if your proxy sets an `X-Request-Start` header | read from the kernel, no proxy needed |
| SQL count and N+1 | yes (Sentry flags N+1 by default) | yes |
| GC pause per request | GC counts, not pause time | yes |
| GIL wait and off-CPU per request | no clear per-request view | yes |
| Traces across services | yes | no, one machine |
| Errors, alerts, history | yes | no, terminal only |

Use both: your APM for the big picture, whyslow when the numbers don't add up.

## v1 scope

- Linux only (eBPF), with kernel BTF (`/sys/kernel/btf/vmlinux`)
- gunicorn **sync** workers: one request per process at a time, so attribution is simple
- Django with MySQL or Postgres
- **Not in v1:** async/ASGI (uvicorn), threaded workers (gthread), Celery, macOS

## Roadmap

- [ ] eBPF basics with bpftrace
- [ ] Python internals: frames, GC and GIL hooks
- [x] Per-request timeline: queue → CPU → off-CPU → GC
- [ ] Count SQL queries per request from MySQL/Postgres wire traffic, and flag N+1
- [ ] Rewrite with libbpf + CO-RE (C) and a Go userspace (cilium/ebpf)
- [ ] Map URLs to Django view names
- [ ] CLI output, then OpenTelemetry export
- [ ] Publish an honest overhead benchmark

## Related work

- [OpenTelemetry eBPF Instrumentation (OBI)](https://opentelemetry.io/docs/zero-code/obi/): zero-code HTTP and database spans for many languages, including Python
- [python-ebpf-profiling](https://github.com/deepanshu406/python-ebpf-profiling) (ClickPost): eBPF trackers for GC pauses, GIL wait, off-CPU and gunicorn handoff (CPython 3.11)
- [OriginTracer](https://github.com/Humbulani1234/origintracer): causal graph across nginx, gunicorn, Django and Celery, using a Django middleware plus probes
- [Coroot](https://coroot.com/blog/instrumenting-python-gil-with-ebpf): GIL contention measured with eBPF
- [Parca](https://github.com/parca-dev/parca-agent) and [Grafana Pyroscope](https://grafana.com/docs/alloy/latest/reference/components/pyroscope/pyroscope.ebpf/): continuous CPU profiling with Python stacks

## License

[MIT](LICENSE)

