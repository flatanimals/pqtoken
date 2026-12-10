# Post-quantum token sizes and real-world limits

**Used by:** the [`pqtoken`](../README.md) command line tool. Every size and limit it prints traces to a section here.  
**Date researched:** 5 December 2026 (America/New_York). Vendor defaults change; re-check before treating a cap as current.  
**Rule used here:** every figure has a citation to a primary document, linked inline. If a number could not be confirmed from a primary source, it is listed in [§7, Unverified / open questions](#7-unverified--open-questions) or omitted, and it is not stated as fact anywhere in this repository.

This document is educational background. It is not a threat advisory. Signatures and key-exchange have different urgency; see [§6](#6-honesty-notes-timeline-and-why-signatures-are-less-urgent-than-key-exchange).

The worked example in [§4](#4-worked-example) is reproducible: the tool signs the sample token with freshly generated keys, and a Go test pins every number in [§4.2](#42-compact-lengths). See [§4.4](#44-reproduce-the-worked-example). The encoding math is `ceil(4N/3)` unpadded base64url characters for `N` raw bytes, which is the JWS compact signature segment length ([RFC 7515 §2](https://www.rfc-editor.org/rfc/rfc7515#section-2), [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5)).

---

## 1. Signature algorithms

Sizes below are **raw** public-key and signature byte strings as defined by the cited standard, before JOSE/COSE encoding. Private-key sizes are included only where the standard states them; they do not travel with a JWT.

### 1.1 Classic algorithms used in JOSE

Primary sources: [RFC 7518 §3](https://www.rfc-editor.org/rfc/rfc7518#section-3) (JWA signature algorithms) and [§6.2.1](https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1) (EC keys), [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) (RSA signature length), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) (Ed25519), [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) and [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) (EdDSA names in JOSE).

| Algorithm (JOSE `alg`) | Public key (raw) | Signature (raw) | JOSE `alg` status | COSE / notes |
|---|---|---|---|---|
| RS256 with RSA-2048 | Modulus `n` is 256 octets; public exponent `e` is a separate integer (often 65537, 3 octets) | **256 octets** (`k`, the octet length of `n`) | `RS256` — RFC 7518 §3.1 / §3.3, Recommended | RSA signature length is `k` for both RSASSA-PKCS1-v1_5 and RSASSA-PSS (RFC 8017: `k` = “length in octets of the RSA modulus `n`”; RSASSA-PSS-VERIFY requires `S` to be `k` octets). RS256 does not itself fix a modulus size; 2048-bit and 3072-bit are common choices. |
| RS256 with RSA-3072 | `n` is 384 octets; `e` as above | **384 octets** | same `RS256` identifier | Same RFC 8017 rule with `k = 3072/8 = 384`. |
| PS256 with RSA-2048 or RSA-3072 | Same as the corresponding RSA public key | Same as RS256 for the same `k` (256 or 384) | `PS256` — RFC 7518 §3.1 / §3.5, Optional | RSASSA-PSS using SHA-256 and MGF1 with SHA-256. |
| ES256 (ECDSA P-256 + SHA-256) | Affine coordinates `x` and `y` are 32 octets each in JWK (RFC 7518 §6.2.1). Uncompressed SEC 1 points also have a 0x04 prefix (65 octets); JOSE does not use that prefix in JWK. | **64 octets** | `ES256` — RFC 7518 §3.1 / §3.4, Recommended+ | RFC 7518 §3.4: R and S are 256-bit unsigned integers, each encoded as 32 octets, concatenated `R \|\| S`. Validation “MUST be a 64-octet sequence.” |
| ES384 (ECDSA P-384 + SHA-384) | `x` and `y` are 48 octets each | **96 octets** | `ES384` — RFC 7518 §3.1 / §3.4, Optional | RFC 7518 §3.4: “R and S will be 384 bits each, resulting in a 96-octet sequence.” |
| EdDSA on Ed25519 | **32 octets** | **64 octets** | Historical polymorphic name `EdDSA` (RFC 8037 §3.1) with JWK `kty=OKP`, `crv=Ed25519`. RFC 9864 §2.2 / §4.1.1 registers the fully specified JOSE algorithm **`Ed25519`** and describes the older polymorphic `EdDSA` identifier as deprecated in that registration action. | RFC 8032 introduction: Ed25519 uses “small public keys (32 or 57 bytes) and signatures (64 or 114 bytes) for Ed25519 and Ed448, respectively.” Signature encoding is the `2*b`-bit string `ENC(R) \|\| ENC(S)` with `b = 256` for Ed25519 (RFC 8032 §3.3 and §5.1). |

### 1.2 ML-DSA (FIPS 204) — JOSE/COSE are standardized

[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), *Module-Lattice-Based Digital Signature Standard*, published 13 August 2024, Table 2, “Sizes (in bytes) of keys and signatures of ML-DSA”:

| Parameter set | NIST category (FIPS 204 §4) | Private key (expanded) | Public key | Signature |
|---|---|---|---|---|
| ML-DSA-44 | Category 2 | 2560 | **1312** | **2420** |
| ML-DSA-65 | Category 3 | 4032 | **1952** | **3309** |
| ML-DSA-87 | Category 5 | 4896 | **2592** | **4627** |

FIPS 204 also allows storing only a 32-byte seed in place of the expanded private key (text immediately above Table 2). RFC 9964 uses the seed form in JOSE/COSE (`priv` MUST be 32 bytes).

**JOSE/COSE identifiers (Standards Track, not a draft):** [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (May 2026) and the [IANA JOSE registry](https://www.iana.org/assignments/jose) register the algorithm names **`ML-DSA-44`**, **`ML-DSA-65`**, and **`ML-DSA-87`** as JOSE `alg` values (Implementation Requirements: Optional). COSE numeric identifiers are **−48**, **−49**, and **−50** respectively ([IANA COSE Algorithms registry](https://www.iana.org/assignments/cose); RFC 9964). The key type is **`AKP`** (Algorithm Key Pair). RFC 9964 Table 1 repeats FIPS 204 Table 2 and notes that compact JWS signatures are base64url-encoded and therefore larger than the raw sizes.

X.509 conventions for the same raw sizes are in [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) (October 2025), which encodes the public key as an OCTET STRING of 1312 / 1952 / 2592 octets.

### 1.3 SLH-DSA (FIPS 205)

[FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), *Stateless Hash-Based Digital Signature Standard*, published August 2024, Table 2. SHA2 and SHAKE parameter sets that share the same `n,h,d,…` values have **identical** public-key and signature sizes. The `s` sets are “small” signatures; the `f` sets are “fast” signing.

| Parameter set (SHA2 and SHAKE) | Security category | Public key (bytes) | Signature (bytes) |
|---|---|---|---|
| SLH-DSA-*-128s | 1 | **32** | **7,856** |
| SLH-DSA-*-128f | 1 | **32** | **17,088** |
| SLH-DSA-*-192s | 3 | **48** | **16,224** |
| SLH-DSA-*-192f | 3 | **48** | **35,664** |
| SLH-DSA-*-256s | 5 | **64** | **29,792** |
| SLH-DSA-*-256f | 5 | **64** | **49,856** |

Private keys are `4n` bytes (`SK.seed \|\| SK.prf \|\| PK.seed \|\| PK.root`), so 64 / 96 / 128 bytes at `n = 16/24/32` (FIPS 205 representation; also stated in draft-ietf-cose-sphincs-plus-11 §4).

**JOSE/COSE identifiers (Internet-Draft only, as of 5 December 2026):** [draft-ietf-cose-sphincs-plus-11](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/) (19 November 2026, expires 23 May 2027) registers only the two Category 1 “small” sets for JOSE:

- `alg` **`SLH-DSA-SHA2-128s`**
- `alg` **`SLH-DSA-SHAKE-128s`**

COSE values in that draft are still TBD (requested −51 and −52). The draft does **not** register the `f` variants or the 192/256-bit sets; it says future documents may. It also states, as a check on the encoding math: the 7,856-byte signature “corresponding base64url-encoded JWS signature value is 10,475 characters.” That matches `ceil(7856 * 4 / 3) = 10475` in [§2.2](#22-jws-signature-segment-lengths) and [§4.4](#44-reproduce-the-worked-example).

### 1.4 FN-DSA / Falcon (FIPS 206 is not published)

[NIST’s PQC project page](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization), as of 5 December 2026, states that FIPS 203/204/205 were published 13 August 2024 and that “FALCON was also selected and will be published in FIPS 206 (in development).” There is **no final FIPS 206** and **no official FIPS Table of FN-DSA sizes** to cite.

The following sizes are from **Internet-Draft** [draft-ietf-cose-falcon-03](https://datatracker.ietf.org/doc/html/draft-ietf-cose-falcon-03) (12 October 2025, expires 15 April 2026), Table 1, which says they “are the same as in the original Falcon specification” and proposes JOSE/COSE `alg` names **`FN-DSA-512`** and **`FN-DSA-1024`**:

| Parameter set | Signature (bytes) | Public key (bytes) | Private key (bytes) |
|---|---|---|---|
| FN-DSA-512 | 666 | 897 | 1281 |
| FN-DSA-1024 | 1280 | 1793 | 2305 |

These match the **padded / fixed-length** Falcon encodings. The Open Quantum Safe algorithm page (not a NIST standard) lists a compressed Falcon-512 signature size of 752 bytes and Falcon-padded-512 of 666 bytes. Because FIPS 206 is still in development, **these byte sizes may change**. Treat every FN-DSA figure in this document as pre-standard.

### 1.5 Composite / hybrid signatures (Internet-Draft)

[draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) (23 November 2026, expires 27 May 2027) registers JOSE `alg` values that concatenate an ML-DSA signature with a traditional one, including:

- `ML-DSA-44-ES256`
- `ML-DSA-65-ES256`, `ML-DSA-65-ES384`
- `ML-DSA-87-ES384`
- `ML-DSA-44-Ed25519`

The traditional component is not always a raw JOSE `R\|\|S` string; the draft describes a DER `Ecdsa-Sig-Value` encoding for the ECDSA half, whose length varies slightly with leading zeros and sign bits (on the order of ~70 bytes for P-256, not a single fixed number). A composite signature is therefore **larger than the ML-DSA signature alone** by about the size of the traditional signature plus any combiner prefix/label required by that draft. Exact composite wire sizes are **not tabulated here** because they depend on a moving Internet-Draft encoding. The educational takeaway is: hybrids do not shrink the token; they add the classic signature on top of the already-large PQ signature.

---

## 2. Encoded overhead

### 2.1 Compact JWS and base64url

Primary sources: [RFC 7515 §3.1 and §7.1](https://www.rfc-editor.org/rfc/rfc7515), [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5).

RFC 7515 §3.1 and §7.1 define compact serialization as:

```
BASE64URL(UTF8(JWS Protected Header)) || '.' ||
BASE64URL(JWS Payload) || '.' ||
BASE64URL(JWS Signature)
```

RFC 7515 defines Base64url Encoding as RFC 4648 §5 (URL-safe alphabet) **with all trailing `=` characters omitted**. For `N` raw bytes, the unpadded base64url length is `ceil(4N/3)` characters.

Two dots add 2 characters. The protected header length depends on the `alg` string (for example `ES256` vs `ML-DSA-44` vs `SLH-DSA-SHA2-128s`).

### 2.2 JWS signature segment lengths

| Algorithm | Raw signature (bytes) | Compact JWS signature segment (`ceil(4N/3)` chars) | Arithmetic |
|---|---|---|---|
| ES256, Ed25519 | 64 | 86 | `ceil(256/3) = 86` |
| ES384 | 96 | 128 | `ceil(384/3) = 128` |
| RS256/PS256, RSA-2048 | 256 | 342 | `ceil(1024/3) = 342` |
| RS256/PS256, RSA-3072 | 384 | 512 | `ceil(1536/3) = 512` |
| ML-DSA-44 | 2420 | 3227 | `ceil(9680/3) = 3227` |
| ML-DSA-65 | 3309 | 4412 | `ceil(13236/3) = 4412` |
| ML-DSA-87 | 4627 | 6170 | `ceil(18508/3) = 6170` |
| SLH-DSA-SHA2-128s (and SHAKE-128s) | 7856 | 10475 | `ceil(31424/3) = 10475` |
| SLH-DSA-SHA2-128f | 17088 | 22784 | `ceil(68352/3) = 22784` |
| SLH-DSA-SHA2-192s | 16224 | 21632 | `ceil(64896/3) = 21632` |
| FN-DSA-512 (draft, padded) | 666 | 888 | `ceil(2664/3) = 888` |
| FN-DSA-1024 (draft, padded) | 1280 | 1707 | `ceil(5120/3) = 1707` |

A compact JWT is **header + `.` + payload + `.` + those signature characters**. For a small ID-token payload the header and payload together are only a few hundred characters; the signature segment dominates once you leave ECDSA/EdDSA.

### 2.3 Where public keys and certificate chains travel

Primary sources: [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) (JWK, `jku`), [RFC 7515 §4.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1) (`jwk`, `x5c`, `x5t#S256`), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (`pub` parameter).

Tokens are usually verified with a key obtained **out of band**, not by embedding the key in every token:

- **JWKS** (RFC 7517 `jku` / OIDC `jwks_uri`): each public key is a JSON Web Key. For ML-DSA, RFC 9964 puts the raw public key in the `pub` parameter, base64url-encoded. That is `ceil(1312*4/3) = 1750` characters for ML-DSA-44, 2603 for ML-DSA-65, and 3456 for ML-DSA-87, plus JSON members (`kty`, `alg`, `kid`, …). SLH-DSA public keys stay small (`ceil(32*4/3) = 43` characters). JWKS is fetched as an HTTP body, so these sizes are usually fine; they are not cookie-sized objects.

- **`jwk` header** (RFC 7515 §4.1.3): embeds a JWK in the token header. That header is then base64url-encoded *again* as the first compact-JWS segment. Putting an ML-DSA-44 public key in `jwk` adds roughly 1750+ characters of JSON *before* the second base64url expansion and is a bad idea for size-sensitive tokens.

- **`x5c` header** (RFC 7515 §4.1.6): a JSON array of **standard base64** (RFC 4648 §4, *not* base64url) DER certificates, starting with the signer’s certificate. A PQ certificate must carry at least the public key and is itself signed with a PQ signature, so the DER size is at least on the order of the raw key plus the raw signature, **plus** ASN.1/X.509 wrappers, subject, SAN, extensions, and any chain certificates. Those extras are **variable**; this document does not invent a certificate size. Two further expansions then apply: certificate → base64 (`x5c` member) → the whole JOSE header is base64url-encoded into the compact token. Embedding `x5c` in a PQ-signed JWT is one of the fastest ways to blow header limits. Prefer `kid` + JWKS (or `x5t#S256` thumbprints, RFC 7515 §4.1.8).

---

## 3. Real-world limits

Unless noted, these are **documented defaults**. Operators can raise many of them; some cloud quotas cannot be raised. “8k” / “16 K” are quoted as the vendor wrote them (often 8192 or 16384, sometimes 16×1024).

### 3.1 Cookies and the Cookie header

| Limit | Value | What is counted | Source |
|---|---|---|---|
| RFC 6265 minimum a general-use user agent SHOULD support | **at least 4096 bytes per cookie**; at least **50 cookies per domain**; at least **3000 cookies total** | “the sum of the length of the cookie’s name, value, **and attributes**” | [RFC 6265 §6.1](https://www.rfc-editor.org/rfc/rfc6265#section-6.1) |
| Chrome / Chromium | **4096** bytes name+value; **1024** bytes per attribute value | Name plus value only; attributes have a separate cap | Chromium `net/cookies/parsed_cookie.h`: `kMaxCookieNamePlusValueSize = 4096`, `kMaxCookieAttributeValueSize = 1024`, with a comment that the name/value pair limit follows RFC 6265bis. File: <https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/cookies/parsed_cookie.h> |
| Firefox | **4096** bytes name+value; domain and path attribute values capped at **1024** | `name().Length() + value().Length() <= kMaxBytesPerCookie` | Firefox [`netwerk/cookie/CookieValidation.cpp`](https://hg.mozilla.org/mozilla-central/file/tip/netwerk/cookie/CookieValidation.cpp) on mozilla-central (as of 5 December 2026): `kMaxBytesPerCookie = 4096`, `kMaxBytesPerDomain = 1024`, `kMaxBytesPerPath = 1024`. Attribute values are also capped at 1024 in `CookieParser.cpp` (`ATTRIBUTE_MAX_LENGTH`, [`CookieParser.cpp`](https://hg.mozilla.org/mozilla-central/file/tip/netwerk/cookie/CookieParser.cpp)). |
| Safari / WebKit exact constants | **UNVERIFIED** | — | No primary WebKit or Apple document with a numeric cap was found; see [§7](#7-unverified--open-questions). Do not assume 4096 without checking. RFC 6265 still states the 4096-byte *minimum* a general-use UA SHOULD provide (name+value+attributes). |
| Total `Cookie` request header | No single browser “max Cookie header” constant was found in a primary source | The request header is the concatenation of stored cookies the UA chooses to send. The practical cap is the **server or proxy** header-size limit in the tables below. | — |

**Implication:** a JWT stored as a cookie value is limited by `4096 - len(cookie_name)` bytes on Chrome and Firefox, *before* `Path`, `Domain`, `Expires`, `Secure`, `HttpOnly`, or `SameSite` are added to the `Set-Cookie` line. RFC 6265’s 4096 figure includes attributes, so it is a slightly tighter budget if attributes are counted against the same 4096.

### 3.2 HTTP servers, language runtimes, and proxies

| System | Default limit | What is counted | Source |
|---|---|---|---|
| nginx | `large_client_header_buffers 4 8k`; `client_header_buffer_size 1k` | A request line or a single request header field cannot exceed **one** large buffer (default **8K bytes**); 414 or 400 otherwise. Four such buffers exist. HTTP/2 and HTTP/3: one buffer also limits a compressed field; “the maximum size of the entire request header is limited after decompression.” | [nginx `ngx_http_core_module`](https://nginx.org/en/docs/http/ngx_http_core_module.html) directives `large_client_header_buffers` and `client_header_buffer_size` |
| Apache HTTP Server 2.4 | `LimitRequestFieldSize 8190`; `LimitRequestLine 8190`; `LimitRequestFields 100` | Per header field; request-line (method + URI + version); number of fields | [Apache core](https://httpd.apache.org/docs/2.4/mod/core.html) |
| Node.js | `--max-http-header-size` defaults to **16 KiB** (changed from 8 KiB in v13.13.0) | “maximum size, in bytes, of HTTP headers” | [Node.js CLI docs](https://nodejs.org/api/cli.html#--max-http-header-sizesize) (v26.14.0 docs as of 5 December 2026) |
| Go `net/http` | `DefaultMaxHeaderBytes = 1 << 20` (**1 MB**) | “maximum permitted size of the headers in an HTTP request”; override with `Server.MaxHeaderBytes` | [pkg.go.dev/net/http](https://pkg.go.dev/net/http#DefaultMaxHeaderBytes) |
| Envoy HTTP connection manager | `max_request_headers_kb` default **60 KiB** | Incoming request headers; oversize → **431**. Individual HTTP/2 / HTTP/3 fields have separate codec limits. | [Envoy HCM proto](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto.html) (docs were labeled envoy 1.41.0-dev at the time of writing) |
| Apache Tomcat 11 | `maxHttpHeaderSize` default **8192 (8 KiB)** | Default for both request and response; request setting is “request line and headers,” counting “line terminators and whitespace as well as the request line, header names and header values.” | [Tomcat 11 HTTP Connector](https://tomcat.apache.org/tomcat-11.0-doc/config/http.html) |
| IIS / HTTP.sys | `MaxFieldLength` default **16384**; `MaxRequestBytes` default **16384**; ranges 64–65534 and 256–16,777,216 respectively | Per header; total request line + headers. Docs note MaxFieldLength “translates to approximately 32k characters for a URL.” Changing these is flagged as dangerous (more memory, attack surface). | Microsoft Learn, KB 820129, [Http.sys registry settings](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/httpsys-registry-windows) |

### 3.3 Cloud load balancers, CDNs, and API gateways

| System | Documented limit | Source |
|---|---|---|
| **AWS Application Load Balancer** | Request header exceeded **16 K per request line**, **16 K per single header**, or **64 K for the entire request header** (ALB-generated HTTP 400). Target **response** headers: **32 K** entire response header. | [Troubleshoot your Application Load Balancers](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html) (“The load balancer generates an HTTP error” / HTTP 400 and 502) |
| **AWS API Gateway REST** | Total combined size of all header values, including names, values, line terminators, and whitespace: **20,480 bytes** (cannot be increased). Private APIs: **8,000 bytes**. URL length: **8,192** characters (edge-optimized or private), **10,240** (Regional). | [Quotas for configuring and running a REST API in API Gateway](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html) |
| **Amazon CloudFront** | Maximum length of a request or origin response, including headers and query strings, not including body: **32,768 bytes**. Maximum URL length: **8,192 bytes**. | [CloudFront quotas](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html) (“General quotas”) |
| **Cloudflare** (proxied HTTP) | URLs: **16 KB**. Request headers: **128 KB total**. Response headers: **128 KB total**. | [Cloudflare connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/) (as of 5 December 2026). Cloudflare announced the header increase to 128 KB on 16 October 2025; older unofficial guides still quote 32 KB. |
| **Azure Front Door** (Standard/Premium) | HTTP header size limit (**total** header size): **64 KB**; **32 KB** when the origin is Private Link. Max URL (scheme+host+port+path+query): **8,192 bytes**. Max query string: **4,096 bytes**. Classic tier documents **64 KB per header** (wording differs from Standard/Premium “total”). | Microsoft Learn subscription limits / Front Door include, also in the public GitHub source [front-door-limits.md](https://raw.githubusercontent.com/MicrosoftDocs/azure-docs/main/includes/front-door-limits.md) (ms.date 14 July 2026), included from [Azure subscription service limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits) |
| **Azure Application Gateway** | Maximum URL length **32 KB**; maximum header size **32 KB**; HTTP/2 maximum header **field** size **8 KB**; HTTP/2 maximum header size **16 KB**. | [application-gateway-limits.md](https://raw.githubusercontent.com/MicrosoftDocs/azure-docs/main/includes/application-gateway-limits.md) (same Learn limits page) |
| **Azure CDN** (classic CDN profile table, not Front Door) | HTTP header size limit (**per header**) **32 KB** | Same Learn limits page, “Azure Content Delivery Network limits” |
| **Google Cloud external Application Load Balancers** | Global external ALB: maximum client request header size **60 KiB**, and “the combined size of the request URL and request header must be less than or equal to 60 KiB.” Classic ALB: **64 KiB** combined, same internal-header caveat. “Of this … limit, Google Cloud might use up to 6 KiB for internal headers.” Backend response headers for external ALBs: about **128 KB**. These limits cannot be increased. | [Cloud Load Balancing quotas](https://cloud.google.com/load-balancing/docs/quotas), section “Header size for Application Load Balancers” |

### 3.4 URL length (tokens in redirects, query, or fragment)

There is no single HTTP-standard maximum URL length (RFC 9110 does not define one). Practical caps that were sourced:

| Place | Limit | Source |
|---|---|---|
| nginx request line | One `large_client_header_buffers` buffer (default 8K); else 414 | nginx docs, above |
| Apache request line | `LimitRequestLine` default **8190** | Apache core, above |
| CloudFront | **8,192 bytes** | CloudFront quotas, above |
| API Gateway | **8,192** / **10,240** / **8,192** characters (edge / Regional / private) | API Gateway quotas, above |
| Azure Front Door | URL **8,192 bytes**; query string **4,096 bytes** | Front Door limits, above |
| Azure Application Gateway | URL **32 KB** | App Gateway limits, above |
| Cloudflare | URL **16 KB** | Cloudflare connection limits, above |
| Browser address-bar / navigation URL caps (Chrome, Firefox, Safari) | **UNVERIFIED** as exact current constants | Historic Microsoft documentation for Internet Explorer (2,083 characters) still circulates; it is not a reliable figure for current Chromium or WebKit and is not used below. |

### 3.5 Where OAuth / OIDC tokens appear

These placements are why the limits above matter.

| Placement | Role | Source |
|---|---|---|
| `Authorization: Bearer <token>` request header | Access token at a resource server | RFC 6750 §2.1 |
| Form body `access_token=` | Alternative access-token transport | RFC 6750 §2.2 |
| Query string `access_token=` | Defined but RFC 6750 §5 says bearer tokens **SHOULD NOT** be passed in page URLs (browser history, logs) | RFC 6750 §2.3 and §5 |
| OIDC implicit / hybrid: `id_token` (and sometimes `access_token`) in the **URL fragment** | Default response for some implicit/hybrid combinations | [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) §3.2 (Implicit), §3.3 (Hybrid) |
| `response_mode=form_post` | Authorization response parameters as auto-submitted HTML form POST fields (not in the URL) | [OAuth 2.0 Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html) |
| Cookies (`Set-Cookie` / `Cookie`) | Common for session IDs, and sometimes for `id_token` or access tokens in SPAs or BFF patterns; not required by OIDC Core | Subject to §3.1 and every proxy header limit |
| JARM (JWT-Secured Authorization Response Mode) | Authorization *response* is itself a JWT (`response` parameter), which can appear in query, fragment, or form_post | [OpenID JARM](https://openid.net/specs/oauth-v2-jarm-1_0.html) (not RFC 9101; RFC 9101 is JAR, the secured *request*) |
| Token endpoint JSON (`id_token`, `access_token`, `refresh_token`) | Body, typically not header-limited the same way; still subject to payload / gateway body limits (out of scope here unless a gateway imposes one) | RFC 6749 §5.1; OIDC Core §3.1.3 |

### 3.6 How `pqtoken` applies these limits

`pqtoken` checks five placements. Each uses one documented default from the sections above, plus the bytes around the token. Operators can often raise these defaults; the checks show where the defaults are, not where your stack must be.

| `pqtoken` id | Limit (bytes) | What is counted | Documented in |
|---|---|---|---|
| `cookie` | 4096 | cookie name + token (attributes not counted) | [§3.1](#31-cookies-and-the-cookie-header) (Chromium, Firefox, RFC 6265) |
| `set-cookie` | 8192 | `Set-Cookie: name=token` as one response header field (attributes not counted, so a lower bound) | [§3.2](#32-http-servers-language-runtimes-and-proxies), Tomcat row. This is one server's default applied to a response field, not a general standard. |
| `bearer` | 8192 | `Authorization: Bearer <token>` as one request header field (22 bytes of prefix) | [§3.2](#32-http-servers-language-runtimes-and-proxies): nginx 8K buffer, Tomcat 8192; Apache is 8190, 2 bytes lower than the value used |
| `url` | 8192 | `https://app.example.com/callback?id_token=<token>` (42 bytes of prefix) | [§3.3](#33-cloud-load-balancers-cdns-and-api-gateways) and [§3.4](#34-url-length-tokens-in-redirects-query-or-fragment): CloudFront, Azure Front Door, API Gateway (edge) |
| `query` | 4096 | `id_token=<token>` (9 bytes of prefix) | [§3.3](#33-cloud-load-balancers-cdns-and-api-gateways) and [§3.4](#34-url-length-tokens-in-redirects-query-or-fragment): Azure Front Door max query string |

A token passes a limit when the measured size is at or under it. The default cookie name in the CLI is `session` (7 bytes); the worked example below uses `id_token` (8 bytes).

---

## 4. Worked example

### 4.1 Assumed token

This is a **deliberately small** ID token, so the signature is almost the whole story. Real ID tokens often also carry `email`, `name`, `groups`, or custom claims and will be larger by the same amount in every column.

Protected header (compact JSON, no whitespace), with `alg` set to the algorithm under test:

```json
{"alg":"<ALG>","typ":"JWT"}
```

Payload (131 UTF-8 bytes), illustrative values, not from a real issuer:

```json
{"iss":"https://auth.example.com","sub":"248289761001","aud":"s6BhdRkqt3","exp":1733400000,"iat":1733396400,"nonce":"n-0S6_WzA2Mj"}
```

Payload base64url length: `ceil(131 * 4 / 3) = 175`.

Surrounding syntax used when comparing limits:

- Cookie name `id_token` (8 bytes). Chrome/Firefox name+value = `8 + compact_JWS`.
- `Authorization: Bearer ` prefix = 22 bytes, so the header field is `22 + compact_JWS`.
- Redirect prefixes `https://app.example.com/callback#id_token=` and `...?id_token=` are each 42 bytes.
- Query string `id_token=<jws>` is `9 + compact_JWS` (relevant to Azure Front Door’s 4,096-byte query-string cap).

The CLI signs with freshly generated keys, so signature bytes are measured. Only the lengths matter for this example. The RS256 row uses a 2048-bit key, and the RSA-3072 row is arithmetic only (the CLI does not generate RSA-3072 keys; 384-byte signature per [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017)).

### 4.2 Compact lengths

Reproduced by the tool and pinned by a test ([§4.4](#44-reproduce-the-worked-example)):

| Algorithm | Header JSON (bytes) | Header b64url | Sig b64url | **Compact JWS** | `Authorization: Bearer` field | Cookie name+value | Redirect URL |
|---|---|---|---|---|---|---|---|
| ES256 | 27 | 36 | 86 | **299** | 321 | 307 | 341 |
| RS256, RSA-2048 | 27 | 36 | 342 | **555** | 577 | 563 | 597 |
| RS256, RSA-3072 | 27 | 36 | 512 | **725** | 747 | 733 | 767 |
| ML-DSA-44 | 31 | 42 | 3227 | **3446** | 3468 | 3454 | 3488 |
| ML-DSA-65 | 31 | 42 | 4412 | **4631** | 4653 | 4639 | 4673 |
| ML-DSA-87 | 31 | 42 | 6170 | **6389** | 6411 | 6397 | 6431 |
| SLH-DSA-SHA2-128s | 39 | 52 | 10475 | **10704** | 10726 | 10712 | 10746 |

Example arithmetic for ML-DSA-44:

```
header b64url  = ceil(31 * 4 / 3) = 42
payload b64url = ceil(131 * 4 / 3) = 175
sig b64url     = ceil(2420 * 4 / 3) = 3227
compact        = 42 + 1 + 175 + 1 + 3227 = 3446
```

Compared with ES256 (299 characters), ML-DSA-44 is about **11.5×** larger, and the 3,227-character signature segment alone is already most of a 4,096-byte cookie budget.

### 4.3 Which listed limits this small token crosses

“Exceeds” means the constructed field or URL is **strictly larger** than the documented default. Header-total limits are tested with the `Authorization: Bearer` field alone; a real request also has `Host`, `User-Agent`, and other fields, so a value near a total-header cap would fail earlier in production.

| Limit | ES256 | RS256-2048 | RS256-3072 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | SLH-DSA-128s |
|---|---|---|---|---|---|---|---|
| Chrome/Firefox cookie name+value (4096) | ok | ok | ok | ok (3454) | **exceeds** (4639) | **exceeds** | **exceeds** |
| RFC 6265 4096 minimum (name+value; attributes would only add more) | ok | ok | ok | ok | **exceeds** | **exceeds** | **exceeds** |
| Azure Front Door max query string (4096) | ok | ok | ok | ok (3455) | **exceeds** (4640) | **exceeds** | **exceeds** |
| nginx 8K / Apache 8190 / Tomcat 8 KiB | ok | ok | ok | ok | ok | ok | **exceeds** (~10.7k) |
| CloudFront / Azure FD / API Gateway edge URL (8192) | ok | ok | ok | ok | ok | ok | **exceeds** (10746) |
| IIS / Node 16 KiB; ALB 16 K per header | ok | ok | ok | ok | ok | ok | ok (10726 < 16384) |
| API Gateway combined headers (20480), CloudFront 32768, App Gateway 32 KB, ALB/Front Door 64 KB, GCP 60–64 KiB, Envoy 60 KiB, Cloudflare 128 KB, Go 1 MB | ok | ok | ok | ok | ok | ok | ok for this small token |

**How to read this without overclaiming:**

- Even a *minimal* ML-DSA-44 ID token uses **3,454** of **4,096** cookie name+value bytes. A few ordinary extra claims (email, name, a groups list) will push ML-DSA-44 over the cookie cap. The signature segment is 3,227 characters no matter how small the payload is.
- ML-DSA-65 already misses cookie storage and Azure Front Door query-string redirects on this minimal example.
- SLH-DSA-128s, the *smallest* standardized SLH-DSA signature, misses cookies, default nginx/Apache/Tomcat header or request-line limits, and 8,192-byte CDN/API URL limits, while still fitting in a 16 KiB single-header budget on this example.
- SLH-DSA-128f (22,784-character signature segment) and the 192/256-bit sets are far beyond 16 KiB headers; they are poor fits for tokens and better reserved for software/firmware signing, which is also how the JOSE SLH-DSA draft frames the algorithm.

If the same token is sent together with other cookies, or if `x5c` is added to the header, every “ok” cell should be treated as optimistic.

### 4.4 Reproduce the worked example

Every number in [§4.2](#42-compact-lengths) comes from signing, not from a table lookup. To reproduce it:

```
go run github.com/flatanimals/pqtoken@latest inspect --sample --cookie-name id_token --algs all
```

or from a checkout:

```
go build -o pqtoken . && ./pqtoken inspect --sample --cookie-name id_token --algs ES256,RS256,ML-DSA-44,ML-DSA-65,ML-DSA-87,SLH-DSA-SHA2-128s
go test ./internal/cli -run TestWorkedExample -v
```

`TestWorkedExample` (in `internal/cli/research_reference_test.go`) fails if any value in the §4.2 table (header and signature encoded lengths, compact token, `Authorization` field, cookie name+value, redirect URL) or any limit verdict in the §4.3 table changes. The arithmetic behind it is only `ceil(4N/3)` per segment, so it can also be done by hand, as in the ML-DSA-44 example above.

---

## 5. Mitigations (brief)

| Approach | What it does for size | Source / status |
|---|---|---|
| **Reference / opaque access tokens + introspection** | The token that crosses the browser or API gateway can be a short opaque string. The resource server presents it to the authorization server and receives claims. The big signature never rides on every request. | RFC 6749 treats an access token as an opaque string to the client. [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) (OAuth 2.0 Token Introspection) is the standard lookup protocol. |
| **Server-side sessions** | Store the ID token or session state on the server; give the browser a small session cookie (a random identifier, not a JWT). | Common deployment pattern; not a single RFC. The cookie then stays well under 4096 bytes. |
| **Token exchange / downscoping** | A large token obtained at the token endpoint is exchanged for a narrow, possibly opaque, token for a given resource. | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) (OAuth 2.0 Token Exchange). |
| **Keep PQ JWTs off the URL and out of cookies** | Use `Authorization` headers and `form_post` rather than query/fragment; RFC 6750 already discourages tokens in URLs. A 16 KiB header limit is more forgiving than a 4,096-byte cookie or a 4,096-byte query string. | RFC 6750 §5; OAuth form_post response mode. |
| **Do not put `x5c` or `jwk` in the JOSE header** | Use `kid` and a JWKS (or a trusted certificate store) so the compact token carries only header + claims + signature. | RFC 7515 header parameter definitions; see §2.3. |
| **Split cookies** | Some applications shard a large value across `id_token_1`, `id_token_2`, … cookies. There is **no RFC** that defines this. It can dodge a per-cookie 4096 cap but still has to fit the **total** `Cookie` header through nginx, ALB, API Gateway, and so on, and it is easy to get reconstruction and security attributes wrong. Treat as a last-resort engineering tactic, not a standard. | Practice; unsourced as a standard. |
| **Hybrid / composite signatures** | Useful when an organization wants classical *and* PQ verification during a transition. They **increase** size (ML-DSA plus ECDSA/EdDSA plus encoding). They do not solve cookie or header overflow. | draft-ietf-jose-pq-composite-sigs-07 (work in progress). |
| **KEM-style alternatives (research)** | Ideas such as KEMTLS replace some handshake *signatures* with key encapsulation, which can cut handshake certificate-chain size. That work is about TLS, not JWT profile tokens. It does not give you a drop-in smaller JWT signature. | Research literature (for example KEMTLS, Schwabe–Stebila–Wiggers); **not** a token standard. Labeled research only. |

The size problem is easier if signed JWTs stay at the authorization server and at trusted backends, and everything in the browser or at the load balancer is a short reference.

---

## 6. Honesty notes: timeline and why signatures are less urgent than key exchange

### 6.1 Why key exchange is the urgent problem

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), *Transition to Post-Quantum Cryptography Standards* (final, October 2026), explains the **“harvest now, decrypt later”** (HNDL) threat: an adversary records ciphertext today and decrypts it later with a cryptanalytically relevant quantum computer. That threat applies to **confidentiality**, and therefore to **key establishment**. IR 8547 §3 (and the discussion of key-establishment migration in §4.1.2) is explicit that HNDL “underscores the necessity of acting immediately” for confidentiality, and that HNDL “needs to be considered when determining a migration timeline for the key-establishment scheme.”

A digital signature does not encrypt a session. Recording a signed JWT today does not let a future quantum attacker recover a private key from the signature in a way that decrypts past traffic. Forgery becomes interesting **once a relevant quantum computer exists** (or once a stored private key is otherwise compromised). Expired tokens, already-used authorization codes, and short-lived access tokens are then the wrong objects to worry about; the objects that matter are long-lived trust anchors, software/firmware signatures, and the ability to issue *new* tokens. That is a planning and infrastructure problem, not a “your tokens are being harvested” problem.

This document’s claim is therefore: **when signatures move to ML-DSA or SLH-DSA, real deployments will hit cookie, header, and URL limits that almost nobody is budgeting for.** It is not: **you are exposed to quantum forgery today.**

### 6.2 NIST deprecation timeline (sourced)

From [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), Table 2, “Quantum-vulnerable digital signature algorithms,” and the surrounding §4.1.1 text:

| Algorithm family | Parameters in the table | Transition |
|---|---|---|
| ECDSA (FIPS 186) | ≥ 112 bits of classical security strength | **Deprecated after 2030**; **disallowed after 2035** |
| EdDSA (FIPS 186) | ≥ 128 bits of classical security strength | **Deprecated after 2030**; **disallowed after 2035** |
| RSA (FIPS 186) | ≥ 112 bits of classical security strength | **Deprecated after 2030**; **disallowed after 2035** |

IR 8547: “Deprecated means that the algorithm and key length/strength may be used, but there is a security risk, and alternatives should be used if possible.” “Disallowed means that the algorithm … is no longer approved.” Federal high-value assets and related systems also have earlier obligations under OMB Memorandum M-26-15 and EO 14412, referenced in the same section (key establishment by 31 December 2030; signatures by 31 December 2031 for the most sensitive federal systems; NSM-10 still targets completion of federal PQC migration by 2035).

The same “deprecated after 2030 / disallowed after 2035” pattern is stated for quantum-vulnerable key-establishment schemes (IR 8547 Table 4 / §4.1.2), with a stronger immediate-confidentiality rationale because of HNDL.

### 6.3 CNSA 2.0

NSA’s Commercial National Security Algorithm Suite 2.0 is the National Security Systems profile and has its own timelines (historically earlier for software and firmware signing than for general web traffic). Official documents:

- [CNSA 2.0 algorithms advisory (PDF)](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- [CNSA 2.0 FAQ (PDF)](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)

The primary documents were not retrieved for this research, so **no year-by-year CNSA dates are quoted here** and none appear anywhere in this repository. Take dates from the current NSA documents, not from secondary summaries. See [§7](#7-unverified--open-questions). NIST IR 8547 is the only timeline used by `pqtoken`.

---

## 7. Unverified / open questions

Nothing in this section is stated as fact by the tool, the README, or the rest of this document. These are the gaps. Treat each as "measure it in your own environment".

| Open question | Status | What to do |
|---|---|---|
| **Safari / WebKit cookie size cap** and **WebKit URL length cap** | No primary WebKit or Apple document with a numeric cap was found. | Test in the Safari versions you support. Do not assume 4096. RFC 6265 states only the 4096-byte *minimum* a general-use user agent SHOULD support ([RFC 6265 §6.1](https://www.rfc-editor.org/rfc/rfc6265#section-6.1)). |
| **Current Chrome / Firefox / Safari maximum navigation (address-bar) URL length** | Not confirmed from current browser source. Server and CDN URL limits in [§3.3](#33-cloud-load-balancers-cdns-and-api-gateways) and [§3.4](#34-url-length-tokens-in-redirects-query-or-fragment) are used instead. The old 2,083-character Internet Explorer figure still circulates and is not used. | Test redirects end to end in the browsers you support. |
| **Exact PQ certificate sizes** (ML-DSA, SLH-DSA X.509, `x5c` chains) | Only raw key and signature sizes are sourced ([§1.2](#12-ml-dsa-fips-204--josecose-are-standardized), [§1.3](#13-slh-dsa-fips-205)). A certificate adds ASN.1 wrappers, names, extensions and chain length, which vary. The `x5c` impact is a lower bound plus encoding, not a number. | Measure your own certificates. |
| **CNSA 2.0 timetable dates** | Primary documents not retrieved; see [§6.3](#63-cnsa-20). | Read the current NSA documents. |
| **Maximum cookies per host in current browsers** | RFC 6265’s “at least 50” is sourced; live browser constants were seen at more than one value across revisions and were not confirmed. | Check the browser source or test. |
| **FIPS 206 / FN-DSA final sizes** | Standard not published ([§1.4](#14-fn-dsa--falcon-fips-206-is-not-published)). Draft sizes are labeled pre-standard. `pqtoken` does not support FN-DSA. | Wait for the standard. |
| **Exact composite JOSE signature lengths** | The encoding is still an Internet-Draft and the ECDSA half is DER with slightly variable length ([§1.5](#15-composite--hybrid-signatures-internet-draft)). `pqtoken` does not support composites. | Wait for the RFC. |
| **SLH-DSA JOSE `alg` name** | `SLH-DSA-SHA2-128s` comes from an Internet-Draft ([§1.3](#13-slh-dsa-fips-205)), not an RFC. The name could change. The signature size itself is from FIPS 205. | Treat the name as provisional. |
| **HTTP/2 HPACK and HTTP/3 QPACK compression** of large tokens | Limits above are on decompressed size where the vendor says so; compressed on-the-wire size is not estimated. | Measure on the wire if it matters. |
| **Typical production ID-token payload sizes** | The worked example is intentionally small. | Run `pqtoken inspect` on a token from your own system, or `--payload` with your claims. |
| **Other servers and runtimes** | Only the products in [§3](#3-real-world-limits) are covered. Python, non-Tomcat Java, .NET Kestrel, Ruby, PHP and HTTP client libraries were not checked. | Check your own defaults. |
| **Whether a given default still applies** | All vendor values are defaults as of 5 December 2026. Many are configurable and some change between versions. | Re-check before relying on a cap. |

---

## 8. Primary sources

1. NIST FIPS 204 (13 August 2024), Table 2. <https://doi.org/10.6028/NIST.FIPS.204> — PDF: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
2. NIST FIPS 205 (August 2024), Table 2. <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
3. NIST PQC project page (FIPS 206 “in development”). <https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization>
4. NIST IR 8547, final, October 2026. <https://csrc.nist.gov/pubs/ir/8547/final> — PDF: <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
5. RFC 9964, ML-DSA for JOSE and COSE (May 2026). <https://www.rfc-editor.org/rfc/rfc9964>
6. RFC 9881, ML-DSA in X.509 (October 2025). <https://www.rfc-editor.org/rfc/rfc9881>
7. RFC 7515, JSON Web Signature. <https://www.rfc-editor.org/rfc/rfc7515>
8. RFC 7518, JSON Web Algorithms, §3.3–3.5, §6.2. <https://www.rfc-editor.org/rfc/rfc7518>
9. RFC 8017, PKCS #1 v2.2 (definition of `k`; RSASSA-PSS and RSASSA-PKCS1-v1_5 signature length). <https://www.rfc-editor.org/rfc/rfc8017>
10. RFC 8032, Ed25519/Ed448. <https://www.rfc-editor.org/rfc/rfc8032>
11. RFC 8037, EdDSA in JOSE. <https://www.rfc-editor.org/rfc/rfc8037>
12. RFC 9864, fully specified `Ed25519` / `Ed448` JOSE algorithms. <https://www.rfc-editor.org/rfc/rfc9864>
13. RFC 6265 §6.1, cookie storage minima. <https://www.rfc-editor.org/rfc/rfc6265>
14. RFC 6750, Bearer tokens. <https://www.rfc-editor.org/rfc/rfc6750>
15. RFC 6749, OAuth 2.0. <https://www.rfc-editor.org/rfc/rfc6749>
16. RFC 7662, Token Introspection. <https://www.rfc-editor.org/rfc/rfc7662>
17. RFC 8693, Token Exchange. <https://www.rfc-editor.org/rfc/rfc8693>
18. RFC 4648 §5, base64url. <https://www.rfc-editor.org/rfc/rfc4648>
19. draft-ietf-cose-sphincs-plus-11. <https://datatracker.ietf.org/doc/html/draft-ietf-cose-sphincs-plus-11>
20. draft-ietf-cose-falcon-03. <https://datatracker.ietf.org/doc/html/draft-ietf-cose-falcon-03>
21. draft-ietf-jose-pq-composite-sigs-07. <https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07>
22. IANA JOSE algorithm registry. <https://www.iana.org/assignments/jose>
23. IANA COSE algorithms registry. <https://www.iana.org/assignments/cose>
24. OpenID Connect Core 1.0. <https://openid.net/specs/openid-connect-core-1_0.html>
25. OAuth 2.0 Form Post Response Mode. <https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html>
26. OAuth 2.0 JARM. <https://openid.net/specs/oauth-v2-jarm-1_0.html>
27. nginx `ngx_http_core_module`. <https://nginx.org/en/docs/http/ngx_http_core_module.html>
28. Apache 2.4 core (`LimitRequestFieldSize`). <https://httpd.apache.org/docs/2.4/mod/core.html>
29. Node.js CLI `--max-http-header-size`. <https://nodejs.org/api/cli.html#--max-http-header-sizesize>
30. Go `net/http.DefaultMaxHeaderBytes`. <https://pkg.go.dev/net/http#DefaultMaxHeaderBytes>
31. Envoy HCM `max_request_headers_kb`. <https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto.html>
32. Tomcat 11 HTTP Connector. <https://tomcat.apache.org/tomcat-11.0-doc/config/http.html>
33. Microsoft HTTP.sys registry (KB 820129). <https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/httpsys-registry-windows>
34. AWS ALB troubleshooting (16 K / 16 K / 64 K). <https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html>
35. AWS API Gateway quotas. <https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html>
36. Amazon CloudFront quotas. <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html>
37. Cloudflare connection limits. <https://developers.cloudflare.com/fundamentals/reference/connection-limits/>
38. Azure subscription / Front Door / Application Gateway limits. <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits>
39. Google Cloud Load Balancing quotas. <https://cloud.google.com/load-balancing/docs/quotas>
40. Chromium `parsed_cookie.h` (name+value 4096, attribute 1024). <https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/cookies/parsed_cookie.h>
41. Firefox `CookieValidation.cpp` (`kMaxBytesPerCookie = 4096`). <https://hg.mozilla.org/mozilla-central/file/tip/netwerk/cookie/CookieValidation.cpp> (as of 5 December 2026), and `CookieParser.cpp` (`ATTRIBUTE_MAX_LENGTH`). <https://hg.mozilla.org/mozilla-central/file/tip/netwerk/cookie/CookieParser.cpp>

42. RFC 7517, JSON Web Key. <https://www.rfc-editor.org/rfc/rfc7517>
43. CNSA 2.0 algorithms advisory and FAQ (cited for existence only; dates not quoted). <https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF>, <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
