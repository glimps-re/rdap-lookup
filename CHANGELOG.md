# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v0.4.0]

### Upgrade notes

- **Update clients that read every 404 as "not found"**: a 404 now carries `NOT_FOUND` only when the registry says the domain is unregistered, and `NO_SOURCE` when no registry could be asked; in `pkg/rdaplookup`, `IsNotFoundError` follows the same split.
- **Check the size variables**: `RDAP_BODY_LIMIT`, `RDAP_CACHE_RAM_MAX_SIZE` and `RDAP_WHOIS_MAX_RESPONSE_SIZE` take bytes or a binary `KB`, `MB` or `GB` suffix. Any other form, such as `2M`, `1MiB`, `1.5MB` or `1 MB`, stops the service at startup, where an invalid cache or WHOIS size used to fall back to its default; so does `RDAP_BODY_LIMIT=0`. `RDAP_BODY_LIMIT=1MB` now means 1048576 bytes instead of 1000000.
- **`pkg/rdaplookup` needs Go 1.27**: the module now declares `go 1.27.0`.

### Added

- **`DomainResponse` in `pkg/rdaplookup` carries `data_source`, `whois_server` and `confidence`**, the fields the server already returns for WHOIS answers.
- **`no_source` outcome** in `rdap_lookup_outcomes_total`.

### Changed

- **No source and not found are told apart (BREAKING)**: when the IANA bootstrap lists no RDAP server for the TLD and no WHOIS server can be asked, or the WHOIS fallback is off, a lookup answers `404 NO_SOURCE` instead of `404 NOT_FOUND`, and is not cached. In `/batch`, such an item's `error` reads `no registry source found` instead of `no RDAP server found`.
- **`IsNotFound` and `IsNotFoundError` match `NOT_FOUND` only (BREAKING)**: a `404 NO_SOURCE` or a 404 without code is no longer a not-found; `ErrCodeNoSource` names the new code.
- **A WHOIS answer without registration data is an upstream error (BREAKING)**: an answer giving no registry domain ID, date, nameserver, registrar or contact returns `502 UPSTREAM_ERROR`, not cached, instead of `200` with an almost empty domain.
- **`StandaloneClient.Close` returns the error of closing its cache**, which it used to drop. Failures to close a connection or to write the cache are logged at debug level, and `rdap-client` prints a warning when closing fails.
- **Go 1.27 and echo v5.**

### Fixed

- **WHOIS "not found" answers return `404 NOT_FOUND`**, negative-cached for `RDAP_CACHE_NEGATIVE_TTL`, instead of `200` with an empty domain. An answer counts as not found when one of its lines starts with the registry's phrase, such as `No match`, `Status: free` or `%ERROR:101: no entries found`, and it holds no registration data; the same phrase inside a sentence, such as an error banner, does not count.

## [v0.3.2]

### Fixed

- **Crash under load when lookups time out**: the timeout middleware answered `503` while the lookup kept running, which could crash the service with `concurrent map writes`; a lookup now stops at its own deadline, `RDAP_WRITE_TIMEOUT`.
- **A caller leaving no longer cancels a shared lookup**: concurrent requests for the same key share one upstream fetch, which now runs under its own 30 s timeout instead of the first caller's context.

## [v0.3.1]

### Added

- **Docker image pushed to the Harbor registry** by the image workflow.

## [v0.3.0]

### Added

- **WHOIS fallback** for TLDs without an RDAP server in the IANA bootstrap, off by default (`RDAP_WHOIS_ENABLED`): the WHOIS server comes from the IANA referral, `.de`, `.cn`, `.ru`, `.au`, `.eu`, `.it`, `.es` and `.jp` have their own parser and other TLDs a generic one, and WHOIS answers carry `data_source`, `whois_server` and `confidence`.

## [v0.2.0]

### Added

- **RDAP lookup service**: domain, IP, ASN and entity lookups and batch queries over a REST API, with every TLD resolved through the IANA bootstrap, a RAM cache with optional Redis behind it, Prometheus metrics and an OpenAPI specification.
