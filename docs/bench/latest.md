# Guaita benchmark — latest run

Generated 2026-12-13T11:58:14Z by `docs/bench/bench.sh`.

- **machine**: Genuine Intel(R) CPU 0000 @ 2.60GHz (4 vCPU)
- **kernel**: `6.12.74+deb13+1-amd64` — Debian GNU/Linux 13 (trixie)
- **nginx**: `nginx/1.30.8` — **core**: `0.1.5`
- **core binary**: `target/debug/guaita`
- **environment**: the core runs from target/debug/guaita with RUST_LOG=guaita=debug (dev stack), so inspect:on is a floor rather than the release build's cost; generator and proxy share the same 4 cores and kernel, all traffic on loopback
- **upstream**: guaita-bench --serve — 200 ok, 2 bytes, in memory (http://127.0.0.1:18090)
- **load model**: closed loop, 50 connections, one request in flight per connection, 10s measured after 1s of warmup, keep-alive unless the row says otherwise
- **latencies in microseconds**; `reconnects` counts keep-alive connections nginx closed between requests (`keepalive_requests 1000`), which are traffic, not failures

| scenario | requests | req/s | errors | reconnects | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `baseline-nginx` | 524,912 | 52,473 | 0 | 500 | 925 | 1,120 | 1,377 | 12,005 |
| `inspect-on` | 81,443 | 8,139 | 0 | 50 | 5,994 | 9,251 | 11,222 | 20,581 |
| `no-keepalive` | 284,223 | 28,414 | 0 | 0 | 1,704 | 2,068 | 2,439 | 9,373 |
| `tls` | 372,639 | 37,252 | 0 | 400 | 1,287 | 1,634 | 2,039 | 9,840 |
| `rules` | 80,303 | 8,025 | 0 | 50 | 6,100 | 9,354 | 11,120 | 15,859 |

- `baseline-nginx` — inspect: false — nginx proxying straight to the in-memory upstream (the ceiling)
- `inspect-on` — inspect: true — the request goes nginx -> core (Unix socket) -> upstream
- `no-keepalive` — inspect: false, keep-alive off — one TCP connection per request
- `tls` — inspect: false over TLS on :8443 with the host's self-signed certificate (not verified by the client)
- `rules` — inspect: true plus 20 enabled block rules bound to the host (same traffic)

Exact command lines:

```
# baseline-nginx
guaita-bench --url http://127.0.0.1:8091/ --host bench.local --connections 50 --duration 10 --warmup 1 --keepalive on --json
# inspect-on
guaita-bench --url http://127.0.0.1:8091/ --host bench.local --connections 50 --duration 10 --warmup 1 --keepalive on --json
# no-keepalive
guaita-bench --url http://127.0.0.1:8091/ --host bench.local --connections 50 --duration 10 --warmup 1 --keepalive off --json
# tls
guaita-bench --url https://127.0.0.1:8443/ --host bench.local --connections 50 --duration 10 --warmup 1 --keepalive on --json
# rules
guaita-bench --url http://127.0.0.1:8091/ --host bench.local --connections 50 --duration 10 --warmup 1 --keepalive on --json
```

Fixtures: one host (`bench`) and 20 block rules bound to it; both the host and every rule are deleted before the harness exits, and the host list is compared against the snapshot taken at the start. Hosts before the run: `_`, `dev.guaita.local`.
