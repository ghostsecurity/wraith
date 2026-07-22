# Wraith

Dependency vulnerability scanner that wraps [osv-scanner](https://github.com/google/osv-scanner) behind a friendlier CLI and a Go library. Module path is `github.com/ghostsecurity/wraith`. No third-party Go dependencies, and it must stay that way, since a scanner that pulls in a large dependency tree undercuts its own point.

## Layout

- `pkg/wraith.go` mirrors the osv-scanner JSON schema as Go structs.
- `pkg/scanner.go` resolves and shells out to the osv-scanner binary, parses its JSON, and defines the functional `ScanOption` API.
- `pkg/convert.go` reduces the raw result into simplified findings, counts, and severity or license filters.
- `cmd/wraith/main.go` is the CLI with `scan`, `download-db`, and `version` subcommands, plus the text, JSON, and markdown renderers.
- `cmd/example/main.go` shows library usage.

## Binary resolution

`NewScanner` looks for osv-scanner in three places in order: an explicit path argument, a binary sitting next to the wraith executable, then `$PATH`. Releases ship the bundled binary alongside wraith, which is why the second case exists. The pinned version lives in three places that have to move together on a bump: `OSV_VERSION` in `scripts/download-osv-scanner.sh`, `.goreleaser.yaml`, and `.github/workflows/test.go.yml`.

## Working on it

Run `make test` for unit tests, which is what CI runs and which needs no osv-scanner binary. Anything covering the real scanner belongs behind `-short` so that stays true. `make test-integration` and `make test-demo` exercise the live binary and require osv-scanner on `$PATH`. Run `make lint` before opening a PR. Use `make release-snapshot` to check a goreleaser change without tagging.

Scanner behavior is verified against the fixtures in `pkg/testdata`, where `lockfiles/` holds real lockfiles and `output/` holds recorded osv-scanner JSON. Prefer extending those fixtures over mocking the binary.

## Conventions

Run `make fmt` after touching any Go file. CI runs `make fmt-check` on every pull request and fails the build when a file is not gofmt-formatted, so an unformatted edit blocks the merge rather than getting cleaned up later.

Commits and PR titles carry the Jira key, as in `GHO-11706: bump bundled osv-scanner to v2.3.8`. Errors wrap with `%w` and read as lowercase phrases. The CLI writes results to stdout and diagnostics to stderr, so keep that split intact for the agents and pipelines consuming this tool.
