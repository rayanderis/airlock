# Build and run Airlock

Use a local checkout of Airlock and Go 1.22 or later. Run these commands from the directory containing `go.mod`. The compiled CLI can run without Go installed.

## Linux and macOS

```sh
mkdir -p bin
go build -trimpath -o bin/airlock ./cmd/airlock
./bin/airlock version
./bin/airlock help
```

## Windows PowerShell

```powershell
New-Item -ItemType Directory -Force -Path bin | Out-Null
go build -trimpath -o bin/airlock.exe ./cmd/airlock
.\bin\airlock.exe version
.\bin\airlock.exe help
```

An unstamped build reports `airlock dev`. You can invoke the binary by path or place it in a directory on your PATH.

## Verify a directory

From the project root in a POSIX shell, replace `bundle` with a directory of trusted files. Choose a new manifest filename to avoid replacing an existing baseline.

```sh
./bin/airlock checksum -dir bundle -out bundle.sums
./bin/airlock verify -manifest bundle.sums -root bundle -strict
```

Protect the original manifest and use it again after transferring the files. Generating a fresh baseline from a suspect copy cannot establish its authenticity.

## Platform status

The CLI has been exercised on Linux amd64. The build matrix also targets Linux arm64, macOS amd64 and arm64, and Windows amd64. Those four targets have been cross-compiled. Native runtime verification is still pending for them.

See the [quick start](../README.md) for a complete example.
