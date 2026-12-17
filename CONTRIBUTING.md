# Contributing to Airlock

For a security concern, follow [SECURITY.md](SECURITY.md). For other bugs, include the command, expected result, actual result, and a small synthetic example.

## Before opening a pull request

1. Create a branch from the current main branch.
2. Keep the change focused. Add a regression test for a bug fix.
3. Format changed Go files with `gofmt` and run the checks below from the project root.
4. Update the CLI documentation for changes to flags, output, or exit codes.

```sh
go vet ./...
go test -count=1 ./...
```

On a supported host with cgo and a C compiler, also run `go test -race -count=1 ./...`.

Summarize the behavior change and list the platforms you tested. Use synthetic fixtures and exclude local paths, credentials, coverage reports, and compiled binaries from submissions.

Airlock is distributed under the [MIT license](LICENSE).
