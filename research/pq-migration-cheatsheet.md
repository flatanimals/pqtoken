# PQ signature migration cheatsheet

Where organizations need to change identity/token and adjacent infrastructure to support ML-DSA, SLH-DSA, and (when standardized) FN-DSA.

Companion to [`sizes-and-limits.md`](sizes-and-limits.md). Numbers below are from that research; do not treat them as exhaustive of every vendor or version. Checklist is for teams to work through. Items with no figure are labeled **check** (no sourced number). Items the research could not pin down are **UNVERIFIED** and are collected in [sizes-and-limits.md §7](sizes-and-limits.md#7-unverified--open-questions). Every numeric item links to the section of `sizes-and-limits.md` that cites its primary source inline, or to the primary document directly.

## Why this matters

PQ signatures are large: an ES256 signature is 64 bytes (86 characters in a compact JWS); ML-DSA-44 is 2,420 bytes (3,227 characters); SLH-DSA-SHA2-128s is 7,856 bytes (10,475 characters). See [sizes-and-limits.md §2.2](sizes-and-limits.md#22-jws-signature-segment-lengths).

NIST IR 8547 (final, October 2026) **deprecates** RSA, ECDSA, and EdDSA after **2030** and **disallows** them after **2035**. See [§6.2](sizes-and-limits.md#62-nist-deprecation-timeline-sourced).

This is an infrastructure-breakage problem, not harvest-now-decrypt-later. HNDL applies to key exchange and confidentiality, not to signatures. See [§6.1](sizes-and-limits.md#61-why-key-exchange-is-the-urgent-problem).

A *minimal* ID token (131-byte payload) was used for the worked example: ES256 299 characters, ML-DSA-44 3,446, ML-DSA-65 4,631, ML-DSA-87 6,389, SLH-DSA-SHA2-128s 10,704. Real tokens with email, groups, or custom claims are larger in every column. See [§4.2](sizes-and-limits.md#42-compact-lengths) and [§4.3](sizes-and-limits.md#43-which-listed-limits-this-small-token-crosses).

---

## Tokens and claims design

- [ ] Inventory every JWT/JWS you issue or accept (ID tokens, access tokens, logout tokens, JARM responses, DPoP, request objects) and record compact length plus remaining budget against 4,096 / 8,192 / 16,384-byte caps. [§4.2](sizes-and-limits.md#42-compact-lengths), [§3](sizes-and-limits.md#3-real-world-limits)
- [ ] Treat the ML-DSA-44 signature segment (3,227 characters) as already most of a 4,096-byte cookie; keep claims lean or stop putting PQ JWTs in cookies. [§2.2](sizes-and-limits.md#22-jws-signature-segment-lengths), [§4.3](sizes-and-limits.md#43-which-listed-limits-this-small-token-crosses)
- [ ] Do not put `jwk` or `x5c` in the JOSE header of a PQ-signed token — the header is base64url-encoded again (`x5c` is already standard base64 of a DER cert). Use `kid` + JWKS. [§2.3](sizes-and-limits.md#23-where-public-keys-and-certificate-chains-travel)
- [ ] Prefer opaque or reference access tokens for anything that crosses browsers, CDNs, or load balancers; keep the large signed artifact at the authorization server and trusted backends. [§5](sizes-and-limits.md#5-mitigations-brief), [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)
- [ ] PQ/T composite `alg` values (for example `ML-DSA-44-ES256`) add the classic signature on top of ML-DSA — they do not shrink the token. Draft only: [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07), [§1.5](sizes-and-limits.md#15-composite--hybrid-signatures-internet-draft)
- [ ] Do not plan production JOSE around FN-DSA sizes yet: FIPS 206 is still in development; padded draft sizes (666 / 1,280-byte signatures) may change. [§1.4](sizes-and-limits.md#14-fn-dsa--falcon-fips-206-is-not-published)
- [ ] **SAML (check, no SAML-specific size sourced):** HTTP-Redirect bindings put the message in the query string (same URL caps as [§3.4](sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment)); HTTP-POST is safer. Assertion and signing-cert signatures will grow like the JWS case if those keys move to ML-DSA or SLH-DSA.

## Browser and cookies

- [ ] Re-measure any ID token, access token, or session JWT stored in a cookie: Chrome and Firefox allow **4,096 bytes for name+value** (`kMaxCookieNamePlusValueSize` / `kMaxBytesPerCookie`), so a cookie named `id_token` has 4,088 bytes for the value. The worked-example ML-DSA-44 token is already 3,454; ML-DSA-65 is 4,639 and does not fit. [§3.1](sizes-and-limits.md#31-cookies-and-the-cookie-header), [§4.3](sizes-and-limits.md#43-which-listed-limits-this-small-token-crosses)
- [ ] Count `Path`, `Domain`, `Expires`, `Secure`, `HttpOnly`, and `SameSite` separately: RFC 6265 §6.1’s 4,096-byte *minimum* includes name+value+**attributes**; attribute values are also capped at **1,024** bytes in Chrome and Firefox. [§3.1](sizes-and-limits.md#31-cookies-and-the-cookie-header)
- [ ] Safari / WebKit numeric cookie caps are **UNVERIFIED** — do not assume 4,096 without testing. [§7](sizes-and-limits.md#7-unverified--open-questions)
- [ ] Splitting one JWT across several cookies can dodge the per-cookie cap but still has to fit the total `Cookie` request header through every proxy (nginx 8K *per field*, ALB 16 K *per header* / 64 K total, API Gateway 20,480 combined, and so on). Not a standard. [§5](sizes-and-limits.md#5-mitigations-brief), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)–[§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)

## Redirects and URLs (OIDC / OAuth)

- [ ] Stop putting PQ tokens in query or fragment redirects if you can: RFC 6750 already says bearer tokens SHOULD NOT go in page URLs; OIDC implicit/hybrid default to the fragment; JARM can also appear in query or fragment. Prefer `response_mode=form_post` or the code flow. [§3.5](sizes-and-limits.md#35-where-oauth--oidc-tokens-appear), [RFC 6750 §5](https://www.rfc-editor.org/rfc/rfc6750)
- [ ] Azure Front Door query string max is **4,096 bytes** — a worked-example ML-DSA-65 `id_token=` query is 4,640 and exceeds it. [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways), [§4.3](sizes-and-limits.md#43-which-listed-limits-this-small-token-crosses)
- [ ] Check redirect URLs against **8,192-byte** caps (CloudFront, Azure Front Door URL, API Gateway edge/private) and Apache `LimitRequestLine` **8,190** / nginx request-line (one large header buffer, default **8K**). The worked-example SLH-DSA-128s redirect is 10,746 characters. [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)–[§3.4](sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment)
- [ ] Browser address-bar / navigation URL maxima are **UNVERIFIED**; use server and CDN caps plus tests. [§7](sizes-and-limits.md#7-unverified--open-questions)

## Edge, CDN, and WAF

- [ ] CloudFront: URL **8,192 bytes**; request or origin response including headers and query (not body) **32,768 bytes**. [CloudFront quotas](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html), [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Cloudflare (proxied): URL **16 KB**; request and response headers **128 KB total** (raised from a previously documented 32 KB in October 2025 — do not rely on old runbooks). [Connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/), [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Azure Front Door Standard/Premium: total request headers **64 KB** ( **32 KB** if the origin is Private Link); URL **8,192 bytes**; query string **4,096 bytes**. Classic wording is **64 KB per header** — confirm which tier you run. [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Azure CDN (classic CDN table, not Front Door): **32 KB per header**. [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] **WAF (check):** confirm WAF/request-inspection size and header allow-lists still pass `Authorization` and `Cookie` after tokens grow; product-specific inspection caps were not used as hard numbers here.

## Load balancers and reverse proxies

- [ ] nginx: default `large_client_header_buffers 4 8k` — a request line or **single header field** cannot exceed one **8K** buffer (414/400). Worked-example SLH-DSA-128s `Authorization` field is 10,726 bytes. [nginx core](https://nginx.org/en/docs/http/ngx_http_core_module.html), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] Apache 2.4: `LimitRequestFieldSize` and `LimitRequestLine` default **8,190** bytes. [Apache core](https://httpd.apache.org/docs/2.4/mod/core.html), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] AWS ALB: **16 K per request line**, **16 K per single header**, **64 K entire request header** (HTTP 400); target response headers **32 K**. [ALB troubleshooting](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-troubleshooting.html), [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Envoy: `max_request_headers_kb` default **60 KiB** (oversize → 431). [Envoy HCM](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto.html), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] Google Cloud global external Application LB: combined request URL + headers **60 KiB** (up to **6 KiB** used internally); classic: **64 KiB** combined. Cannot be raised. [GCP quotas](https://cloud.google.com/load-balancing/docs/quotas), [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Azure Application Gateway: header **32 KB**, URL **32 KB**; HTTP/2 field **8 KB**, HTTP/2 total **16 KB**. [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] Measure the *path*, not one hop: a 16 KiB-friendly app still fails if nginx or a CDN in front is at 8K.

## App servers, frameworks, and HTTP libraries

- [ ] Node.js: `--max-http-header-size` default **16 KiB** (was 8 KiB before v13.13.0). [Node.js CLI](https://nodejs.org/api/cli.html#--max-http-header-sizesize), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] Apache Tomcat 11: `maxHttpHeaderSize` default **8,192 (8 KiB)** for request line plus headers (includes line terminators and whitespace). [Tomcat HTTP Connector](https://tomcat.apache.org/tomcat-11.0-doc/config/http.html), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] IIS / HTTP.sys: `MaxFieldLength` and `MaxRequestBytes` default **16,384** bytes (raising them is documented as dangerous). [KB 820129](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/httpsys-registry-windows), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] Go `net/http`: `DefaultMaxHeaderBytes` is **1 MB** — generous, but irrelevant if a proxy in front is tighter. [pkg.go.dev/net/http](https://pkg.go.dev/net/http#DefaultMaxHeaderBytes), [§3.2](sizes-and-limits.md#32-http-servers-language-runtimes-and-proxies)
- [ ] **Other runtimes and frameworks (check):** confirm default header caps in Python, Java/Jakarta (non-Tomcat), .NET Kestrel, Ruby, PHP, and any HTTP client used to *send* tokens, not just servers.

## API gateways

- [ ] AWS API Gateway REST: all headers combined (names, values, line terminators, whitespace) **20,480 bytes**, not increasable; **8,000 bytes** for private APIs. URL **8,192** characters (edge or private) or **10,240** (Regional). [API Gateway quotas](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html), [§3.3](sizes-and-limits.md#33-cloud-load-balancers-cdns-and-api-gateways)
- [ ] **JWT authorizers and custom authorizers (check):** confirm they accept the new `alg` values and will not truncate or reject tokens near the gateway header cap. No authorizer-specific size limit is sourced here.
- [ ] Re-check any non-AWS gateway in the path (Kong, Apigee, Azure APIM, etc.) — **check**, no default numbers sourced in the research.

## Identity providers and JOSE / JWKS libraries

- [ ] Confirm JOSE libraries and IdPs speak RFC 9964 names **`ML-DSA-44`**, **`ML-DSA-65`**, **`ML-DSA-87`**, key type **`AKP`**, and COSE identifiers **−48 / −49 / −50**. This is a published standard (May 2026), not a draft. [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), [§1.2](sizes-and-limits.md#12-ml-dsa-fips-204--josecose-are-standardized)
- [ ] SLH-DSA JOSE is still a draft and currently registers only **`SLH-DSA-SHA2-128s`** and **`SLH-DSA-SHAKE-128s`** (not the `f` or 192/256-bit sets). Signature segment for those is 10,475 characters. [draft-ietf-cose-sphincs-plus-11](https://datatracker.ietf.org/doc/html/draft-ietf-cose-sphincs-plus-11), [§1.3](sizes-and-limits.md#13-slh-dsa-fips-205)
- [ ] RFC 9864 deprecates polymorphic `EdDSA` in favor of **`Ed25519`** / **`Ed448`** — library upgrades may be needed even on the classic side. [§1.1](sizes-and-limits.md#11-classic-algorithms-used-in-jose)
- [ ] Budget JWKS body size: base64url of the raw public key is **1,750** characters (ML-DSA-44), **2,603** (ML-DSA-65), **3,456** (ML-DSA-87); SLH-DSA-128 public keys stay at **43** characters. Fine for an HTTP body; painful if stuffed into a token header. [§2.3](sizes-and-limits.md#23-where-public-keys-and-certificate-chains-travel)
- [ ] **JWKS cache and key rollover (check):** allow larger JWKS documents, keep `kid` routing working during dual-stack (classic + PQ) publication, and do not assume old max-entry sizes.

## Key management (HSM / KMS)

- [ ] **HSM, KMS, and signing-service support (check, no vendor matrix sourced):** whether the module can generate, store, and sign with ML-DSA (and SLH-DSA if you need it); Do not assume “PQC on the roadmap” means token signing works today.
- [ ] Decide seed vs expanded private-key form: FIPS 204 allows a **32-byte seed**; expanded private keys are **2,560 / 4,032 / 4,896** bytes (ML-DSA-44/65/87). RFC 9964 **requires the 32-byte seed** for JOSE/COSE `priv`. [§1.2](sizes-and-limits.md#12-ml-dsa-fips-204--josecose-are-standardized)
- [ ] **Backup, escrow, and cross-vendor export (check):** confirm you can recover or move those key forms, not only ECDSA/RSA blobs.

## PKI, certificates, and mTLS

- [ ] Ban `x5c` (and embedded `jwk`) on PQ-signed JWTs; a cert must carry at least the public key and a PQ signature (ML-DSA-44 raw lower bound on the order of 1,312 + 2,420 bytes) plus ASN.1/SAN/chain, then base64, then the whole header is base64url-encoded again. Exact cert sizes are variable and were not invented. [§2.3](sizes-and-limits.md#23-where-public-keys-and-certificate-chains-travel)
- [ ] If you issue ML-DSA in X.509, use RFC 9881 conventions (public key OCTET STRING 1,312 / 1,952 / 2,592 octets). [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), [§1.2](sizes-and-limits.md#12-ml-dsa-fips-204--josecose-are-standardized)
- [ ] **TLS / mTLS certificate chains (check):** leaf and intermediates signed with ML-DSA or SLH-DSA make handshakes much larger (same raw key+sig growth). This is adjacent to tokens, not a JWT limit; test handshake failure, fragmentation, and first-flight size. No handshake-byte budget was sourced.
- [ ] **Trust stores and validators (check):** CA, service-mesh, and mTLS libraries must accept the new signature OIDs, not only JOSE `alg` names.

## Logging, observability, and storage

- [ ] **Access logs, APM, and SIEM (check):** full `Authorization` or `Cookie` fields may be truncated, dropped, or rejected as the token grows (a worked-example ML-DSA-44 Bearer field is already 3,468 bytes; SLH-DSA-128s is 10,726). Prefer logging a hash or `kid` + subject, not the token. No product-specific log-field cap was sourced.
- [ ] **Databases, queues, and caches (check):** columns, message attributes, and cache entries that store JWTs (often `VARCHAR(4096)`, `TEXT`, or a 4–16 KB cap in older schemas) need to fit ML-DSA compact tokens (worked-example 3,446–6,389 characters; SLH-DSA-128s 10,704; production claims add more). Do not assume a 4,096-byte column default — **measure your schema**.
- [ ] Avoid storing or re-logging the same large JWT in multiple places (IdP audit, API gateway, app session store, warehouse).

## Mobile and embedded clients

- [ ] **HTTP stacks and WebViews (check, client caps UNVERIFIED):** confirm header and cookie-jar limits on iOS, Android, and in-app browsers; do not assume desktop Chrome/Firefox 4,096-byte cookie behavior. [§7](sizes-and-limits.md#7-unverified--open-questions)
- [ ] Prefer authorization-code + backend-for-frontend or short opaque tokens on device; do not park PQ ID tokens in mobile cookie jars or custom URL schemes (URL caps in [§3.4](sizes-and-limits.md#34-url-length-tokens-in-redirects-query-or-fragment)).
- [ ] SLH-DSA is a poor default for tokens (smallest standardized signature already 7,856 bytes). The JOSE draft frames it as a diversity/firmware-signing choice, not a general JWT algorithm. [§1.3](sizes-and-limits.md#13-slh-dsa-fips-205), [§4.3](sizes-and-limits.md#43-which-listed-limits-this-small-token-crosses)

## Compliance and timelines

- [ ] Track NIST IR 8547: RSA, ECDSA, and EdDSA **deprecated after 2030**, **disallowed after 2035**. [§6.2](sizes-and-limits.md#62-nist-deprecation-timeline-sourced), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- [ ] Federal high-value / high-impact systems also have earlier obligations cited in IR 8547 (key establishment by **31 December 2030**, signatures by **31 December 2031**; NSM-10 still targets **2035** for completing federal PQC migration). [§6.2](sizes-and-limits.md#62-nist-deprecation-timeline-sourced)
- [ ] Plan TLS/key-exchange migration on the HNDL clock; plan token and PKI *signature* migration as an infrastructure and vendor-support problem on the 2030–2035 clock. [§6.1](sizes-and-limits.md#61-why-key-exchange-is-the-urgent-problem)
- [ ] CNSA 2.0 (National Security Systems) has its own, historically earlier, signing timelines. The primary documents were not retrieved for this research, so the dates are **UNVERIFIED** here; take them from the current NSA documents, not from blogs. [§6.3](sizes-and-limits.md#63-cnsa-20), [§7](sizes-and-limits.md#7-unverified--open-questions)
- [ ] Keep FN-DSA / FIPS 206 off the compliance-critical path until the standard is published. [§1.4](sizes-and-limits.md#14-fn-dsa--falcon-fips-206-is-not-published)

---

## Mitigation patterns

Use these when a checkbox above fails; details and sources are in [sizes-and-limits.md §5](sizes-and-limits.md#5-mitigations-brief).

1. **Keep large signed JWTs off the browser and the edge.** Opaque access tokens + [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) introspection, server-side sessions with a small random cookie, or [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange to a short resource-specific token.
2. **Change placement before raising every proxy limit.** `Authorization` headers and `form_post` are more forgiving than cookies (4,096) or query strings (Front Door 4,096; several URLs 8,192). Still measure nginx 8K and Tomcat 8 KiB if SLH-DSA or fat claims are in play.
3. **Ship keys out of band.** `kid` + JWKS (or a trust store), never `x5c`/`jwk` in the compact token.
4. **Do not expect hybrids or cookie-splitting to save you.** Composites are larger than ML-DSA alone. Sharding cookies is a last-resort, non-standard tactic and still hits total-header caps.
5. **KEMTLS-style ideas are research for TLS, not a smaller JWT.** They do not change JWS signature size.

---

*Research date: 5 December 2026 (America/New_York). Re-check vendor defaults before treating a cap as current.*
