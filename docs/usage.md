# Usage Documentation

## Overview

Airlock is a command-line tool for offline software supply chain verification. It provides deterministic, cryptographic verification of software artifacts without network dependencies.

## Basic Operations

### Checksum Generation

Create a manifest of file digests:

```bash
# Single file
./bin/airlock checksum app.bin

# Multiple files
./bin/airlock checksum app.bin docs/readme.txt

# Directory snapshot
./bin/airlock checksum -dir release/ -out SHA256SUMS

# With exclusions
./bin/airlock checksum -dir release/ -exclude '*.sig' -exclude 'tmp/*'

# SHA-512 algorithm
./bin/airlock checksum -algo sha512 app.bin
```

**Output Format:**
```
98eb45f5081...  app.bin
0c3ac0f335f...  docs/readme.txt
```

### Manifest Verification

Verify files against a manifest:

```bash
# Basic verification
./bin/airlock verify -manifest SHA256SUMS app.bin

# With root directory
./bin/airlock verify -manifest SHA256SUMS -root . app.bin

# JSON output format
./bin/airlock verify -manifest SHA256SUMS -format json app.bin

# Strict mode (fails on unexpected files)
./bin/airlock verify -manifest SHA256SUMS -strict -root .

# Quiet output (summary only)
./bin/airlock verify -manifest SHA256SUMS -quiet app.bin

# Verbose output (per-file details)
./bin/airlock verify -manifest SHA256SUMS -verbose app.bin
```

**Sample Output:**
```
OK       app.bin (sha256:98eb45f5081...)
OK       docs/readme.txt (sha256:0c3ac0f335f...)
2 of 2 artifacts verified
VERIFICATION PASSED
```

### Manifest Comparison

Compare two manifests to identify changes:

```bash
./bin/airlock compare before.sums after.sums
```

**Output:**
```
Added:     newfile.txt
Removed:   oldfile.txt
Changed:   modified.txt (expected: abc...)
```

### Help and Information

```bash
# Global help
./bin/airlock help

# Command-specific help
./bin/airlock help checksum
./bin/airlock help verify
./bin/airlock help compare

# Version information
./bin/airlock version
```

## Configuration and Options

### Checksum Command Options

| Flag | Description | Example |
|------|-------------|---------|
| `-out <file>` | Write manifest to file | `-out SHA256SUMS` |
| `-algo <name>` | Algorithm (sha256/sha512) | `-algo sha512` |
| `-dir <dir>` | Recursively scan directory | `-dir release/` |
| `-exclude <pat>` | Exclusion pattern | `-exclude '*.sig'` |
| `-jobs <n>` | Concurrent workers | `-jobs 4` |

### Verify Command Options

| Flag | Description | Example |
|------|-------------|---------|
| `-manifest <file>` | Manifest file (required) | `-manifest SHA256SUMS` |
| `-root <dir>` | Base directory | `-root .` |
| `-format <fmt>` | Output format (text/json) | `-format json` |
| `-strict` | Fail on unexpected files | `-strict` |
| `-quiet` | Suppress per-file output | `-quiet` |
| `-verbose` | Show per-file details | `-verbose` |
| `-jobs <n>` | Concurrent workers | `-jobs 4` |

## Examples

### Real-World Workflows

#### 1. Verifying Downloaded Software

```bash
# Download software
# (replace with actual download command)
curl -L https://example.com/software.tar.gz -o software.tar.gz

# Create manifest
./bin/airlock checksum -out SHA256SUMS software.tar.gz

# Verify download
./bin/airlock verify -manifest SHA256SUMS software.tar.gz
```

#### 2. Checking Backup Integrity

```bash
# Create directory manifest
./bin/airlock checksum -dir backup/ -out backup.sums

# After restoration, verify
./bin/airlock verify -manifest backup.sums -strict -root restored/
```

#### 3. Comparing Directory Snapshots

```bash
# Create baseline manifest
./bin/airlock checksum -dir release/ -out before.sums

# Make changes to files
# (edit files, add new ones, delete others)

# Create updated manifest
./bin/airlock checksum -dir release/ -out after.sums

# Compare manifests
./bin/airlock compare before.sums after.sums
```

#### 4. Automated CI Verification

```bash
#!/bin/bash
# airlock-ci.sh

MANIFEST="${1:-SHA256SUMS}"
FILES="${2:-.}"

if [ ! -f "$MANIFEST" ]; then
    echo "Manifest file not found: $MANIFEST" >&2
    exit 2
fi

./bin/airlock verify -manifest "$MANIFEST" -root "$FILES" -quiet
if [ $? -eq 0 ]; then
    echo "Verification passed"
else
    echo "Verification failed" >&2
    exit 1
fi
```

## Output Formats

### JSON Schema

For machine-readable output, use `-format json`:

```bash
./bin/airlock verify -manifest SHA256SUMS -format json app.bin
```

**Sample JSON Output:**
```json
{
  "manifest": "SHA256SUMS",
  "verified_files": 1,
  "total_files": 1,
  "results": [
    {
      "file": "app.bin",
      "status": "OK",
      "algorithm": "sha256",
      "expected": "98eb45f5081...",
      "actual": "98eb45f5081...",
      "error": null
    }
  ],
  "summary": "VERIFICATION_PASSED"
}
```

## Error Handling

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Verification failed (mismatch, missing, unexpected) |
| `2` | Usage error (bad flags, missing arguments) |

### Error Output

Errors are written to stderr:

```bash
./bin/airlock verify -manifest missing.sums app.bin
# Error: cannot read manifest: no such file or directory
```

## Performance Considerations

### Large Directory Processing

For directories with many files:

```bash
# Use multiple workers for faster processing
./bin/airlock checksum -dir large-dir/ -jobs 8 -out large.sums

# Use exclusions to reduce workload
./bin/airlock checksum -dir large-dir/ -exclude '*.tmp' -exclude 'logs/*'
```

### Memory Usage

Airlock streams file content for hashing, so it handles large files efficiently:

- **Sequential mode** (default): Most memory efficient
- **Concurrent mode**: Faster but uses more memory

## Integration with Other Tools

### Using with Standard Coreutils

Airlock output is compatible with `sha256sum` and `sha512sum`:

```bash
# Create Airlock manifest
./bin/airlock checksum app.bin > airlock.sums

# Verify with coreutils
./bin/airlock verify -manifest <(sha256sum app.bin) app.bin
```

### Using with Git

Track manifests in version control:

```bash
# Add to .gitignore if using SHA256SUMS format
git add SHA256SUMS
git commit -m "Add checksum manifest"
```

## Troubleshooting

### Common Issues

#### Manifest Verification Fails

Check:
- Manifest file exists and is readable
- Files being verified exist
- Root directory is correct
- Algorithm matches manifest

#### Performance Issues

Check:
- Use `-jobs` flag for concurrent processing
- Ensure sufficient system resources
- Use exclusion patterns to reduce workload

#### Output Not Deterministic

Check:
- Files are sorted by path
- No duplicate entries
- Same working directory
- Same environment variables

### Debugging

Enable verbose output:

```bash
./bin/airlock verify -manifest SHA256SUMS -verbose -root . app.bin
```

## Advanced Usage

### Working with JSON Output

Parse JSON reports programmatically:

```bash
#!/bin/bash
REPORT=$(./bin/airlock verify -manifest SHA256SUMS -format json app.bin)
VERIFIED=$(echo "$REPORT" | jq '.verified_files')
if [ "$VERIFIED" -eq 1 ]; then
    echo "All files verified successfully"
else
    echo "Verification failed" >&2
    exit 1
fi
```

### Custom Scripts

Create custom verification scripts for specific workflows:

```bash
#!/bin/bash
# verify-all.sh

MANIFEST="SHA256SUMS"
FAILURES=()

for file in $(ls -1); do
    if [ -f "$file" ]; then
        if ! ./bin/airlock verify -manifest "$MANIFEST" "$file" >/dev/null 2>&1; then
            FAILURES+=("$file")
        fi
    fi
done

if [ ${#FAILURES[@]} -gt 0 ]; then
    echo "Failed files:"
    for f in "${FAILURES[@]}"; do
        echo "  $f"
    done
    exit 1
fi

echo "All files verified successfully"
```

## Next Steps

- Explore more complex verification scenarios
- Integrate with your CI/CD pipeline
- Customize output formats for your needs
- Contribute to the project documentation

For additional information, see:
- [Architecture Documentation](architecture.md)
- [Testing Procedures](testing.md)
- [Performance Benchmarks](benchmarks.md)
