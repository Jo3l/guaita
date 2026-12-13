# guaita-bench

A load generator for the Guaita reverse proxy. It answers one question and answers it the same
way every time: **how many requests per second does this proxy path carry on this machine, and how
long does each one take at the tail?**

It is deliberately small: no async runtime, no connection pool, no pipelining. One OS thread per
connection, blocking sockets, one request in flight per connection.

## What it measures

- **Throughput**: completed responses per second, over the measured window only.
- **Latency**: per request, in microseconds, from the first byte written to the last byte of the
  response read. Reported as p50 / p95 / p99 / max (and min / mean).
- **Errors**: responses that could not be completed (connect failure, truncated or malformed
  response).
- **Reconnects**: keep-alive connections the server closed *between* requests. nginx closes one
  every `keepalive_requests` requests (1000 by default) and that is normal traffic, not an error, so
  it is counted apart and the request is retried on a fresh connection.
- **Concurrency**: the number of connections, printed with every result. In a closed loop that
  number *is* the concurrency: N connections always have exactly N requests outstanding.

It does not measure: keep-alive ramp-up, TLS session resumption, HTTP/2 multiplexing, large
responses, or anything a real browser does.

## The closed-loop model

The client never sleeps and never paces. Each of the `--connections` workers does:

```
connect (once, or once per request with --keepalive off)
loop until the deadline:
    write request
    read response to the end
```

So the offered load is whatever the proxy can absorb with N requests outstanding. A slow proxy
gets fewer requests, not queued ones — latency and throughput are two views of the same
measurement, which is exactly what "how does this proxy behave under N concurrent clients" means.
It also means the number is **not** a fixed rate: comparing two scenarios at 50 connections compares
them at whatever load each could sustain, not at a matched request rate.

A consequence worth remembering: with keep-alive off, every request pays a TCP handshake (and a TLS
handshake, for `https`) that the per-request latency does not include — the clock starts after the
connection is up. The throughput does include it, because the worker spends that time not
requesting.

Warmup (`--warmup`, 1 s by default) runs the same traffic before the measured window and throws the
samples away, so the first connections, the first route lookups and the first allocations do not
skew the result.

## Why the absolute numbers only mean something on the same machine

The generator and the proxy share one kernel and one CPU. Loopback traffic costs a full syscall
round trip per hop, the irq/softirq work runs on the same cores, and both processes compete for the
same page cache. That makes these numbers:

- **comparable across scenarios on the same box** — that is what they are for: the cost of putting
  the core in the path, of TLS, of 20 rules;
- **not comparable across machines**, and not a prediction of what a proxy will do on different
  hardware or a different kernel. A different `net.core.somaxconn`, a different scheduler, a
  different NIC path or a container with different CPU shares changes the result;
- **not a spec sheet**. There is no "Guaita does N req/s" number. There is "this build, on this
  machine, with this kernel, through this path, does N req/s at 50 connections".

Each run records the CPU model, the vCPU count, the kernel, the nginx version and the core version
for that reason (`docs/bench/latest.json`).

**Repeat it before you trust a difference.** Three identical runs of the harness gave a spread of
about 1 % on the keep-alive scenarios and up to 10 % on `no-keepalive`, which pays a TCP handshake
per request and therefore depends on the kernel's ephemeral-port and backlog behaviour. A gap
smaller than that is noise, not a regression.

**A debug build is not a release build.** The dev stack runs `target/debug/guaita` with
`RUST_LOG=guaita=debug`, so `inspect: true` scenarios measure a debug binary writing debug logs on
the hot path: treat those figures as a floor, not as the product's cost. The harness records the
binary it found in `proxy.core_binary` so the report cannot be read out of context.

## Usage

```
guaita-bench --url http://127.0.0.1:8091/ --host bench.local \
             --connections 50 --duration 10 --keepalive on --json
```

| flag | meaning | default |
|---|---|---|
| `--url URL` | target, `http://` or `https://`, path included | required |
| `--host NAME` | `Host` header sent with every request (nginx routes by it) | the URL's authority |
| `--connections, -c N` | concurrent connections | 50 |
| `--duration, -d S` | measured seconds | 10 |
| `--warmup S` | seconds of traffic discarded before measuring | 1 |
| `--keepalive on\|off` | reuse the connection | on |
| `--body-size B` | send a `POST` with a body of B bytes instead of a `GET` | 0 |
| `--sni NAME` | TLS server name | `--host`, else the URL host |
| `--json` | one JSON object on stdout | off |
| `--serve [--port P]` | run the in-memory upstream instead of the client | port 18099 |

`--serve` answers `200 ok` (2 bytes) from memory, with keep-alive and `Content-Length`. It exists so
a benchmark of the proxy does not accidentally measure the application behind it.

### TLS

The `https://` path is a Rustls client that **does not verify the certificate chain**: Guaita hands
out self-signed certificates for hosts without ACME, and those are exactly what the `tls` scenario
has to measure. This is a load generator, not a browser — never point it at a target where the
identity of the server matters. ALPN offers `http/1.1` only.

### Output

`--json` prints one object; the numbers below show the shape of the output, they are not a
measurement of any particular machine:

```json
{"tool":"guaita-bench","version":"0.1.0","url":"http://127.0.0.1:8091/","scheme":"http",
 "host":"bench.local","connections":50,"keepalive":true,"body_size":0,"duration_s":10,
 "warmup_s":1,"elapsed_s":10.004,"requests":531204,"errors":0,"reconnects":530,
 "rps":53098.6,"latency_us":{"min":48,"mean":938.2,"p50":912,"p95":1210,"p99":1580,"max":9034}}
```

Percentiles are nearest-rank over every measured request.

## The harness

`docs/bench/bench.sh` is the reproducible part: it starts the in-memory upstream, creates one host
through the admin API, applies each scenario with a `PATCH`, waits until nginx has *rendered and
reloaded* it (`/api/nginx/status` must report the served config equal to the expected one), runs
this tool, and writes `docs/bench/latest.json` + `latest.md`. It restores the host list on exit,
including after Ctrl-C, and refuses to leave benchmark fixtures behind.

```sh
BENCH_CORE_CONTAINER=guaita-dev-guaita-1 bash docs/bench/bench.sh
```

Requirements: bash, curl, python3 (JSON only) and a reachable admin API. The panel and the proxy
itself are never modified.

## Licence

GPL-3.0-only, like the rest of Guaita.
