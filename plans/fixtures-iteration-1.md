# Fixtures iteration 1: nginx, Node, and browsers in Docker

**Status:** plan only. No fixture code exists yet. Please red-line this before any code is written.
**Why:** `pqtoken inspect` compares token sizes with *documented* limits from [research §3](../research/sizes-and-limits.md#3-real-world-limits). This iteration adds *measured* results for a small slice: what actually happens when a post-quantum-sized token is sent through stock nginx, stock Node, and real browsers, and how it fails. Everything must be reproducible by anyone with Docker, on amd64 and arm64.

**Wording used here:** results describe *tested configurations for these versions in these containers*. They are not claims about production deployments, and they do not replace the cited research. Anything not measured is labeled as a prediction or an unknown.

---

## 1. Goal

One command, run from the repo root:

```
docker compose -f fixtures/compose.yaml run --rm probe
```

produces a results table (JSON and Markdown) showing, for each algorithm's token, each path through the stack, and each way of sending the token, what happened: success, an error status, a dropped connection, or silent truncation.

## 2. Versions and documented defaults (checked 10 December 2026)

| Component | Proposed pin | Documented default relevant here | Source |
|---|---|---|---|
| nginx (stable) | official `nginx:1.30.9` image | `large_client_header_buffers 4 8k`: "A request line cannot exceed the size of one buffer, or the 414 (Request-URI Too Large) error is returned"; "A request header field cannot exceed the size of one buffer as well, or the 400 (Bad Request) error is returned". `client_header_buffer_size 1k`. | [nginx core module docs](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers), [nginx download page](https://nginx.org/en/download.html) |
| nginx, upstream side | same | `proxy_buffer_size 4k\|8k` (one memory page, "depending on a platform") holds the first part of the *upstream response*. If the upstream response header exceeds it, nginx logs "upstream sent too big header" and returns 502. | [nginx proxy module docs](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffer_size) |
| Node.js (LTS) | official `node:26.15.0` image | `--max-http-header-size` "Defaults to 16 KiB" (raised from 8 KiB in v13.13.0). On header overflow (`HPE_HEADER_OVERFLOW`) Node's default handler replies `431 Request Header Fields Too Large`. | [Node.js CLI docs](https://nodejs.org/api/cli.html#--max-http-header-sizesize), [Node.js releases](https://nodejs.org/en/blog/release), Node source `lib/internal/http/server.js` |
| Playwright | `mcr.microsoft.com/playwright:v1.65.2-noble` | Image ships Chromium, Firefox and WebKit builds plus system dependencies; the Playwright package itself is not included and must match the image version. Published for linux/amd64 and linux/arm64. | [Playwright Docker docs](https://playwright.dev/docs/docker), [MCR image tags](https://mcr.microsoft.com/artifact/mar/playwright) |

All images are pinned by digest (the multi-arch index digest), and the digest is recorded in the results. Versions above are the current ones at the time of writing; re-check when implementation starts.

## 3. Containers

| Container | Built from | Role |
|---|---|---|
| `node` | `node:26.15.0` | Tiny echo server using only the Node standard library (`node:http`). For every request it replies with JSON describing what *actually arrived*: request-line length, each header's name and byte length, total header bytes, `Cookie` length, query-string length. This is how silent truncation is detected: if the echoed lengths are shorter than what was sent, something in the path cut the request. It also serves a `/set-cookie/<alg>` route that responds with `Set-Cookie: session=<token>` for the browser test. |
| `nginx` | `nginx:1.30.9` | Reverse proxy in front of `node`, so the chain is tested, not just each server alone. |
| `probe` | built from this repo (multi-stage, official `golang` image, static binary) | Runs the new `pqtoken probe` subcommand against every path and writes the results. It also collects version stamps (see §5). |
| `browser` | `mcr.microsoft.com/playwright:v1.65.2-noble` | Runs Chromium and Firefox for the cookie test (§4.3). |

### 3.1 Stock and tuned variants

Each of `nginx` and `node` has two configs:

- **stock:** the image's default configuration, no limit directives changed.
- **tuned:** limits raised with one documented knob. Proposed values (open question §9): nginx `large_client_header_buffers 4 32k` plus `proxy_buffer_size 32k` for the response side; Node `maxHeaderSize` 32768 via the server option or `--max-http-header-size`.

Compose profiles (or separate service names) give these paths:

| Path | nginx | node | What it shows |
|---|---|---|---|
| `node-stock` | none (direct) | stock | Node alone, default |
| `node-tuned` | none (direct) | tuned | Node alone, raised |
| `nginx-stock/node-stock` | stock | stock | The default chain |
| `nginx-tuned/node-stock` | tuned | stock | **Weakest-link case:** does raising nginx help if Node behind it still has its default? |
| `nginx-stock/node-tuned` | stock | tuned | The reverse |
| `nginx-tuned/node-tuned` | tuned | tuned | Both raised |

## 4. What gets sent and measured

### 4.1 Tokens

The probe reuses the existing signing code and the built-in sample ID token, so token sizes match [research §4.2](../research/sizes-and-limits.md#42-compact-lengths): ES256 299, RS256 555, ML-DSA-44 3,446, ML-DSA-65 4,631, ML-DSA-87 6,389, SLH-DSA-SHA2-128s 10,704 characters. Signature sizes are fixed for these algorithms, so the compact lengths are the same on every run even though fresh keys are generated. Cookie name: `session` (the `inspect` default).

### 4.2 Server probe: `pqtoken probe --target URL`

A new subcommand next to `inspect`. For each algorithm and each target it sends the token three ways:

1. **Bearer:** `Authorization: Bearer <token>` request header.
2. **Cookie:** `Cookie: session=<token>` request header.
3. **Query:** `GET /echo?id_token=<token>`.

For each request it records one outcome category:

| Outcome | Meaning |
|---|---|
| `ok` | 2xx and the echoed lengths match what was sent |
| `status <code>` | an error status came back (for example 400, 414, 431, 502), with which hop produced it if the body or headers say |
| `reset` | the connection was closed or reset with no HTTP response |
| `truncated` | 2xx, but the echo shows fewer bytes than were sent |

It also records the sent size of each field, so the table shows how close each token is to each limit.

The same subcommand can point at any URL, so anyone can check their own stack. **Only probe systems you own or are authorized to test.**

### 4.3 Browser cookie test

In the Playwright container, for Chromium and Firefox and each algorithm:

1. Open a page served by `node` at `/set-cookie/<alg>`, which responds with `Set-Cookie: session=<token>; Path=/`.
2. Check whether the browser stored the cookie (Playwright's cookie listing for the context).
3. Load a second page and check whether the browser sent the cookie back, using the echo server's report of the received `Cookie` header and its length.

This tests the claim, made in the project's LinkedIn post, that browsers "quietly drop" an oversized cookie, and records exactly what the browser does instead (for example, whether anything is logged to the console).

**Safari is not covered.** The WebKit in the Linux Playwright image is a Linux build, not Safari; Safari uses Apple's own networking and cookie stack. Results will say "Chromium and Firefox (Linux builds, via Playwright)" and leave Safari unconfirmed, as [research §7](../research/sizes-and-limits.md#7-unverified--open-questions) does today.

## 5. Output

A committed `fixtures/results/` folder:

- `results.json`: one record per (algorithm, path, send method) and per (algorithm, browser), plus a `versions` block.
- `results.md`: the same as a readable table, generated from the JSON.

Every run stamps: image digests for every container, nginx version (`nginx -v`), Node version, browser build versions reported by Playwright, the pqtoken commit, and the host architecture (amd64 or arm64). Timestamps are kept out of the compared part of the results, so a rerun on the same versions should produce an identical table. CI can diff against the committed results to catch drift.

Example shape of the Markdown table (layout only, no results yet):

```
PATH                    METHOD   ES256  RS256  ML-DSA-44  ML-DSA-65  ML-DSA-87  SLH-DSA-SHA2-128s
nginx-stock/node-stock  bearer   ?      ?      ?          ?          ?          ?
...
chromium                cookie   ?      ?      ?          ?          ?          ?
```

## 6. Hypotheses to test

These are **predictions** from the documented defaults and the worked example, written down before measuring so the results can confirm or refute them. Sizes below are from [research §4.2](../research/sizes-and-limits.md#42-compact-lengths), with cookie name `session` (7 bytes). "Header field" sizes include the `Authorization: Bearer ` or `Cookie: session=` prefix.

| # | Prediction | Basis |
|---|---|---|
| H1 | Direct to stock Node: every algorithm, all three send methods, is `ok`, including SLH-DSA-SHA2-128s (Bearer field 10,726 bytes). | Node default 16 KiB total headers |
| H2 | Stock nginx, Bearer and Cookie: ES256 through ML-DSA-87 `ok`; SLH-DSA-SHA2-128s rejected with **400**. | nginx 8k per header field; SLH Bearer 10,726, Cookie about 10,720 |
| H3 | Stock nginx, Query: SLH-DSA-SHA2-128s rejected with **414**; the others `ok`. | nginx 8k per request line |
| H4 | Weakest link: tuned nginx in front of stock Node changes nothing for these tokens, because stock Node's 16 KiB is larger than stock nginx's 8k. The chain's limit is nginx's. | H1 + H2 |
| H5 | Stock nginx in front of tuned Node: same as H2 and H3. Raising Node does not help a request nginx already rejects. | H2 |
| H6 | Tuned/tuned: every algorithm `ok` on all three send methods. | Tuned limits of 32 KiB |
| H7 | No path silently truncates; failures are explicit statuses or resets. | Not documented either way; this is the interesting unknown |
| H8 | Browsers, request side: Chromium and Firefox store and send back ES256, RS256 and ML-DSA-44 cookies (name+value up to 3,453 bytes); ML-DSA-65 (4,638), ML-DSA-87 (6,396) and SLH-DSA-SHA2-128s (10,711) are not stored, with no visible error to the page. | Chromium and Firefox 4,096 name+value caps, [research §3.1](../research/sizes-and-limits.md#31-cookies-and-the-cookie-header) |
| H9 | Through the nginx chain, the browser cookie test may fail earlier than H8 for large tokens, because nginx reads Node's `Set-Cookie` *response* header with `proxy_buffer_size` (4k or 8k, by platform) and answers 502 if it does not fit. | nginx proxy docs and source (`upstream sent too big header`) |
| H10 | amd64 and arm64 give identical outcomes, except possibly where a limit depends on memory page size (H9). | To be checked by running on both |

H9 is worth flagging: the browser cookie limit is not the only thing between a server's `Set-Cookie` and the browser. A proxy in the middle has its own response-header buffer.

## 7. Verification

- **Go probe code:** stays at 100% statement coverage, enforced by the existing CI gate. Tests use `httptest` servers that imitate each outcome: 2xx with a matching echo, error statuses, a closed connection, and a deliberately truncated echo.
- **Node echo server:** small `node --test` unit tests for the length reporting, run inside its container build.
- **End to end:** a CI job runs the full compose stack on pull requests and uploads `fixtures/results/` as an artifact, and diffs it against the committed results. The workflow change lands in its own PR (slice 6).
- **Architectures:** CI runs on amd64; arm64 is checked at least once before results are published (open question §9).

## 8. Out of scope for iteration 1

To be stated in the README when the fixtures land:

- CDNs, cloud load balancers and API gateways (CloudFront, Front Door, Cloudflare, and others). They cannot be run in a container; they stay cited only.
- Apache, Tomcat, Envoy, IIS.
- Safari (see §4.3).
- HTTP/2 and HTTP/3 (iteration 1 uses HTTP/1.1 on every hop).
- The performance or memory cost of raising limits.

## 9. Implementation slices

Each slice is one small PR with its own done criteria.

| # | PR | Done when |
|---|---|---|
| 1 | `pqtoken probe --target URL`: sends Bearer, Cookie and Query for each algorithm, classifies outcomes, prints JSON | Unit tests with `httptest` cover every outcome category; 100% coverage; help text documents the subcommand and the "only systems you own or are authorized to test" note |
| 2 | `fixtures/`: Node echo server (stdlib only), stock nginx config, compose file, probe image | `docker compose run --rm probe` runs paths `node-stock` and `nginx-stock/node-stock` and prints raw per-request results; images pinned by digest |
| 3 | Tuned variants and the remaining paths | All six paths in §3.1 run from the same command; tuned configs contain only the documented limit changes, shown in a diff in the PR |
| 4 | Browser cookie test (Chromium, Firefox) | Stored / sent-back recorded per algorithm per browser; results state "Linux builds via Playwright; not Safari" |
| 5 | Results writer (JSON + Markdown) with version stamps, and a README section on running the fixtures and what is out of scope | Committed `fixtures/results/`; rerunning produces an identical table; README explains how to reproduce |
| 6 | CI workflow that runs the compose stack on PRs and uploads results | Workflow passes on a PR; does not weaken the 100% coverage gate |

## 10. Open questions for the owner

1. **Tuned values:** 32 KiB for both nginx and Node, or something else? Should tuned nginx also raise `proxy_buffer_size` (response side), or keep that separate so request and response limits are not mixed?
2. **Cookie name:** `session` (the `inspect` default) or `id_token` (used in research §4.1)? This shifts cookie sizes by one byte.
3. **Algorithms:** the six defaults, or add Ed25519?
4. **Browser through the chain:** run the browser cookie test both directly against Node and through nginx (to test H9), or directly only in iteration 1?
5. **arm64:** is an amd64 CI run plus one manual arm64 run enough, or should CI use an arm64 runner?
6. **Results location:** `fixtures/results/` (proposed) or a top-level `results/`?
7. **Probe exit codes:** should `probe` reuse `inspect`'s exit codes (0 ok, 1 a limit failed, 2 usage error), and should a measured failure make the command exit non-zero?
8. **Publishing:** when results are published, link them from the research as "measured" next to the "cited" defaults, or keep them in `fixtures/` only?
