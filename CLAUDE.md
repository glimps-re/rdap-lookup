# Project: rdap-lookup

RDAP lookup REST API with a WHOIS fallback and a two-tier cache (RAM LRU, optional Redis).
Consumed by gliphish through the Go client `pkg/rdaplookup` (`gliphish/pkg/eml/rdap.go`) and as
the `glimpsre/rdap-lookup` image in its docker-compose and the ges-stacks shared base.

## Build & Test
- Go test: `go test -race ./...`
- Go lint: `golangci-lint run` (gofumpt runs as its formatter)
- Benchmarks: `go test -bench=. -benchmem ./...`

## Layout
- `cmd/rdap-lookup` - the server; `cmd/rdap-client` - CLI; `cmd/phishstats-analyzer` - debug tool writing its report under `tmp/` (gitignored)
- `pkg/rdaplookup` - public Go client, imported by gliphish
- `internal/whois/parsers` - one parser per registry format; other TLDs go through the generic low-confidence parser

## Contracts
- The HTTP API and `pkg/rdaplookup` are consumed by gliphish: a change to either updates `doc/api/rdap-lookup-api.yaml` and `README.md`; a breaking one takes `!` in the commit (`feat(api)!:`)
- 404 `NOT_FOUND` (the registry says unregistered) is negative-cached; 404 `NO_SOURCE` and 502 `UPSTREAM_ERROR` are never cached (README "Lookup Outcomes")
- Upstream calls go only to servers from the IANA bootstrap or the WHOIS server IANA designates, TLS verified, each under a timeout
- Target from the original spec: 10k req/s with a warm cache, sub-millisecond cache hits

## Commits
- Conventional Commits `type(scope): subject`, English, imperative, lowercase; scope is a functional domain (`api`, `whois`, `cache`, `deps`)
