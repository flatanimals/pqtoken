# pqtoken

See how a JWT grows under post-quantum signatures, and which real-world size limits it would break.

`pqtoken` takes a JWT (or just its claims), re-signs the same header and payload with classical and post-quantum algorithms using freshly generated keys, and reports the compact token length and whether it fits common cookie, header and URL limits. Sizes are measured by signing, not looked up.

It is an educational tool. Every size and limit it prints is cited in [`research/`](research/), with primary sources linked inline.

## Signatures are not urgent the way key exchange is

Harvest-now-decrypt-later (record traffic today, decrypt it with a future quantum computer) is a confidentiality threat, so it applies to key exchange. It does not apply to signatures: a recorded token does not let anyone forge new ones later ([research §6.1](research/sizes-and-limits.md#61-why-key-exchange-is-the-urgent-problem)).

The practical risk for signatures is infrastructure. NIST IR 8547 deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035 ([research §6.2](research/sizes-and-limits.md#62-nist-deprecation-timeline-sourced)). The replacements are much larger, and a lot of infrastructure has size limits nobody has budgeted for. This tool helps you find them before a migration deadline does.

## Install

```
go install github.com/flatanimals/pqtoken@latest
```

Requires a current Go toolchain. The module has one dependency, [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl), for ML-DSA and SLH-DSA. ES256, RS256 and Ed25519 use the Go standard library.

## Usage

```
pqtoken inspect --sample                      # built-in example ID token
pqtoken inspect --payload claims.json         # your claims, in a JSON file
pqtoken inspect - < token.txt                 # a JWT from stdin (preferred)
pqtoken inspect <jwt>                         # a JWT as an argument

pqtoken inspect --sample --json               # machine-readable output
pqtoken inspect --sample -v                   # full report with limits and sources
pqtoken inspect --sample --algs ES256,ML-DSA-44
pqtoken inspect --sample --cookie-name id_token
pqtoken inspect --payload claims.json --fail-on cookie,bearer   # CI gate
```

| Flag | Meaning |
|---|---|
| `--sample` | Use a built-in 131-byte example ID token payload. |
| `--payload FILE` | Use the claims in a JSON object file. |
| `--algs LIST` | Comma-separated algorithms, or `all`. Default: `ES256,RS256,ML-DSA-44,ML-DSA-65,ML-DSA-87,SLH-DSA-SHA2-128s`. `Ed25519` (alias `EdDSA`) is also supported. |
| `--cookie-name NAME` | Cookie name counted in the cookie limits. Default `session`. |
| `-v`, `--verbose` | Show the full report: signature bytes, measured sizes, limits with sources, and algorithm notes. The default is the short report shown below. |
| `--json` | Print JSON. Always complete; `-v` does not change it. |
| `--fail-on LIST` | Exit 1 if any chosen algorithm exceeds one of these limits: `cookie`, `set-cookie`, `bearer`, `url`, `query`, or `any`. Comma-separated or repeated. |

Exit codes: `0` success, `1` a `--fail-on` limit was exceeded, `2` usage or input error.

**What it does with your token.** The input signature is not verified, and the input is never printed back. The full report (`-v`) and the JSON output show lengths and claim names only, never values, because tokens can contain personal data. Keys are generated on every run and are never printed or written. Prefer stdin over an argument so a token stays out of shell history and process lists. For anything sensitive, use `--payload` with a representative claims file instead of a real token.

**Header handling.** The header is re-encoded with the same parameters in the same order; only `alg` changes. If the input header carries `x5c`, `jwk`, `jku` or `x5u`, the tool says so: those would need post-quantum keys or certificates and make the token far larger ([research §2.3](research/sizes-and-limits.md#23-where-public-keys-and-certificate-chains-travel)).

**Algorithm names.** `ML-DSA-44/65/87` are the JOSE names in RFC 9964 ([research §1.2](research/sizes-and-limits.md#12-ml-dsa-fips-204--josecose-are-standardized)). `SLH-DSA-SHA2-128s` is from an Internet-Draft, not yet an RFC, so the name is provisional ([research §1.3](research/sizes-and-limits.md#13-slh-dsa-fips-205), [§7](research/sizes-and-limits.md#7-unverified--open-questions)). `RS256` is measured with a fresh RSA-2048 key.

## Sample output

`pqtoken inspect --sample` (the default cookie name is `session`):

```
pqtoken: sample ID token, 131-byte payload, ES256 baseline 299 chars

ALG                TOKEN   VS BASE  COOKIE  SET-COOKIE  BEARER  URL   QUERY
ES256                 299     1.0x  ok      ok          ok      ok    ok
RS256                 555     1.9x  ok      ok          ok      ok    ok
ML-DSA-44           3,446    11.5x  ok      ok          ok      ok    ok
ML-DSA-65           4,631    15.5x  FAIL    ok          ok      ok    FAIL
ML-DSA-87           6,389    21.4x  FAIL    ok          ok      ok    FAIL
SLH-DSA-SHA2-128s  10,704    35.8x  FAIL    FAIL        FAIL    FAIL  FAIL

Verdict: Breaks a single cookie and a 4 KB query string from ML-DSA-65 up.
Breaks a Set-Cookie header, a bearer header, and a full URL from SLH-DSA-SHA2-128s up.

Sources: https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md  (run with -v for limits and details)
```

The first line names the input, its payload size, and the baseline that the `VS BASE` multiples are measured against. The verdict is generated from the table: it says which limits hold for every chosen algorithm and, for each limit that breaks, the first algorithm in the table that breaks it. Limits that first break at the same algorithm are listed together.

Add `-v` or `--verbose` for the full report, with signature bytes, the measured size for each limit, the limit table with sources, and notes on algorithm names:

<details>
<summary><code>pqtoken inspect --sample -v</code></summary>

```
pqtoken: how a JWT grows under post-quantum signatures

input     built-in sample ID token
header    alg, typ
payload   131 bytes; claims: iss, sub, aud, exp, iat, nonce
baseline  ES256 token, 299 chars (multiples are against this)
cookie    name "session" (7 bytes)

ALG                SIG BYTES  TOKEN CHARS  VS BASE  COOKIE      SET-COOKIE  BEARER      URL         QUERY
ES256              64         299          1.0x     ok 306      ok 319      ok 321      ok 341      ok 308
RS256              256        555          1.9x     ok 562      ok 575      ok 577      ok 597      ok 564
ML-DSA-44          2420       3446         11.5x    ok 3453     ok 3466     ok 3468     ok 3488     ok 3455
ML-DSA-65          3309       4631         15.5x    FAIL 4638   ok 4651     ok 4653     ok 4673     FAIL 4640
ML-DSA-87          4627       6389         21.4x    FAIL 6396   ok 6409     ok 6411     ok 6431     FAIL 6398
SLH-DSA-SHA2-128s  7856       10704        35.8x    FAIL 10711  FAIL 10724  FAIL 10726  FAIL 10746  FAIL 10713

A limit passes when the measured size is at or under it. Sizes are bytes.

Limits
  cookie      4096  cookie name + token (attributes not counted)
                    source: Chrome kMaxCookieNamePlusValueSize and Firefox kMaxBytesPerCookie are 4096; RFC 6265 s6.1
                    ref:    https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#31-cookies-and-the-cookie-header
  set-cookie  8192  "Set-Cookie: name=token" response header field (attributes not counted)
                    source: Tomcat 11 maxHttpHeaderSize default 8192 applies to responses too; attributes only add to this
                    ref:    https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies
  bearer      8192  "Authorization: Bearer token" request header field
                    source: nginx large_client_header_buffers 8k; Tomcat maxHttpHeaderSize 8192; Apache LimitRequestFieldSize is 8190
                    ref:    https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies
  url         8192  full URL "https://app.example.com/callback?id_token=token"
                    source: CloudFront, Azure Front Door and API Gateway (edge) cap URLs at 8,192; nginx and Apache request lines are about 8K
                    ref:    https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment
  query       4096  query string "id_token=token"
                    source: Azure Front Door max query string is 4,096 bytes
                    ref:    https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment

Algorithm names (sizes cited in https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md#1-signature-algorithms)
  ES256              RFC 7518
  RS256              RFC 7518
  ML-DSA-44          RFC 9964
  ML-DSA-65          RFC 9964
  ML-DSA-87          RFC 9964
  SLH-DSA-SHA2-128s  draft-ietf-cose-sphincs-plus-11 (Internet-Draft)
  ES256 is measured with P-256 and a raw R||S signature (64 bytes).
  RS256 is measured with a fresh RSA-2048 key (256-byte signature).

Every size and limit above is cited in https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md
Items the research could not confirm (Safari caps, PQ certificate sizes, CNSA 2.0 dates) are listed under its section 7 and are not used here.

Signatures are not urgent the way key exchange is: harvest-now-decrypt-later does
not apply to them. The practical risk is infrastructure limits breaking during migration.
```

</details>

Signature sizes are from FIPS 204 and FIPS 205 and RFC 7518, and are measured here by real signing ([research §1](research/sizes-and-limits.md#1-signature-algorithms), [§2.2](research/sizes-and-limits.md#22-jws-signature-segment-lengths)). The compact token lengths for this sample (299, 555, 3,446, 4,631, 6,389 and 10,704 characters) are the worked example in [research §4.2](research/sizes-and-limits.md#42-compact-lengths), and a test fails if the tool and that table ever disagree ([§4.4](research/sizes-and-limits.md#44-reproduce-the-worked-example)).

## Limits checked

A token passes a limit when the measured size is at or under it. These are documented defaults; many can be raised. Each row links to the research section that cites the primary documents.

| Id | Limit (bytes) | What is counted | Documented defaults | Research |
|---|---|---|---|---|
| `cookie` | 4096 | cookie name + token | Chrome and Firefox name+value cap; RFC 6265 minimum | [§3.1](research/sizes-and-limits.md#31-cookies-and-the-cookie-header) |
| `set-cookie` | 8192 | `Set-Cookie: name=token` header field, attributes not counted | Tomcat 11 `maxHttpHeaderSize` (one server's default, applied to a response field) | [§3.2](research/sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies), [§3.6](research/sizes-and-limits.md#36-how-pqtoken-applies-these-limits) |
| `bearer` | 8192 | `Authorization: Bearer token` header field | nginx 8K buffer, Tomcat 8192 (Apache is 8190, 2 bytes lower) | [§3.2](research/sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies) |
| `url` | 8192 | full URL with the token in the query | CloudFront, Azure Front Door, API Gateway (edge) | [§3.3](research/sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways), [§3.4](research/sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment) |
| `query` | 4096 | `id_token=token` query string | Azure Front Door max query string | [§3.3](research/sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways), [§3.4](research/sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment) |

Larger limits (Node.js 16 KiB, AWS ALB 16 K per header, Envoy 60 KiB, Cloudflare 128 KB and others) are in [research §3.2](research/sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies) and [§3.3](research/sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways). `pqtoken` does not check them.

## What to do about it

Details and sources are in [research §5](research/sizes-and-limits.md#5-mitigations-brief) and the [migration cheatsheet](research/pq-migration-cheatsheet.md).

1. **Measure.** Run this on a token from your own system, with your real claims, and find where each token travels.
2. **Keep claims lean.** The signature is a fixed cost, so every other byte counts against the same limit.
3. **Use reference (opaque) tokens or token exchange at the edge.** Keep large signed tokens at the authorization server and trusted backends; give browsers and gateways a short token ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662), [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)).
4. **Raise header limits deliberately.** Know every hop on the path, and change the ones that need it on purpose rather than discovering them through 400 and 431 errors.
5. **Keep tokens out of URLs, and be careful with cookies.** Bearer tokens in page URLs are already discouraged ([RFC 6750 §5](https://www.rfc-editor.org/rfc/rfc6750#section-5)); prefer an `Authorization` header or `response_mode=form_post`. Do not embed `x5c` or `jwk` in the token header; use `kid` and a JWKS.

## Research and sources

Everything here traces to [`research/`](research/):

- [`research/sizes-and-limits.md`](research/sizes-and-limits.md): sizes, limits, the worked example, timelines, mitigations, and the primary-source list. Every figure has an inline citation.
- [`research/pq-migration-cheatsheet.md`](research/pq-migration-cheatsheet.md): a checklist of places to check when moving to post-quantum signatures.

### Unverified / open questions

These are not stated as fact anywhere in this repository. The full list is [research §7](research/sizes-and-limits.md#7-unverified--open-questions).

- Safari / WebKit cookie and URL length caps.
- Exact post-quantum certificate sizes (`x5c` chains, X.509).
- CNSA 2.0 dates (primary documents not retrieved).
- Current maximum navigation URL length in browsers.
- Final FN-DSA (FIPS 206) sizes; the standard is not published. FN-DSA and composite signatures are not supported by this tool.

## Development

```
go vet ./...
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
go build -o pqtoken .
```

The tests cover the size math against the published reference numbers, limit evaluation, the JSON shape, exit codes, and that links in the README and research resolve to real sections.

Statement coverage is 100%, and CI fails if it drops below that. To check it yourself:

```
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | tail -1
```

## License

[MIT](LICENSE)
