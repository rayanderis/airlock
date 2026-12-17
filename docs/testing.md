# Testing Procedures

## Overview

Airlock follows a comprehensive testing strategy with multiple verification layers to ensure correctness, reliability, and security.

## Testing Strategy

### Multiple Testing Layers

1. **Unit Tests**: Test individual functions and components
2. **Integration Tests**: Test component interactions
3. **End-to-End Tests**: Test complete workflows
4. **Security Tests**: Test security properties and threat model
5. **Performance Tests**: Test performance characteristics
6. **Compatibility Tests**: Test interoperability with standard tools

### Coverage Targets

- **95% statement coverage** for core packages where practical
- **90% overall statement coverage**
- **Comprehensive fuzz testing** for security-sensitive functions
- **Performance baseline and optimization validation**

## Running Tests

### Unit Tests

```bash
# Run all unit tests
./bin/airlock-test-unit

# Or using go test directly
go test ./...

# Run with race detector
# go test -race ./...

# Run with coverage profile
go test -coverprofile=coverage.out ./...

# Generate coverage HTML
# go tool cover -html=coverage.out
```

### Integration Tests

```bash
# Run integration tests (if tagged)
go test -tags=integration ./...

# Run specific integration test packages
# go test ./integration/...
```

### End-to-End Tests

```bash
# Run e2e tests (if tagged)
go test -tags=e2e ./...

# Run smoke tests
# go test -tags=smoke ./...
```

### Performance Tests

```bash
# Run benchmarks
go test -bench=. ./...

# Run specific benchmark
# go test -bench=BenchmarkChecksum ./...

# Run performance tests (if tagged)
# go test -tags=performance ./...
```

### Compatibility Tests

```bash
# Run compatibility tests
./bin/airlock-test-interop

# Or using go test with specific tags
# go test -tags=interop ./...
```

## Test Structure

### Test Files

Test files follow these conventions:

- **Unit tests**: `*_test.go` in package directories
- **Integration tests**: `*_integration_test.go`
- **E2E tests**: `*_e2e_test.go`
- **Benchmarks**: `*_benchmark.go`

### Test Data

Test data is stored in:

- `test-data/`: Synthetic test fixtures
- `testdata/`: Test data for specific packages
- Generated during test execution

## Test Categories

### 1. Functional Tests

Test core functionality:

- **Checksum generation**: SHA-256, SHA-512 algorithms
- **Manifest verification**: Correctness of verification logic
- **Manifest comparison**: Accurate change detection
- **Directory scanning**: Recursive file discovery
- **Exclusion patterns**: Correct pattern matching

### 2. Security Tests

Test security properties:

- **Input validation**: Malformed inputs, edge cases
- **Resource limits**: Memory, CPU, file descriptor limits
- **Error handling**: Proper error reporting without information leakage
- **Constant-time operations**: Cryptographic comparisons
- **Directory confinement**: No path traversal
- **Symlink handling**: Safe symlink processing

### 3. Reliability Tests

Test reliability:

- **Determinism**: Byte-identical output across runs
- **Error recovery**: Handling interrupted operations
- **Resource management**: Proper cleanup
- **Concurrency**: Safe concurrent execution

### 4. Performance Tests

Test performance characteristics:

- **Small file hashing**: Many small files
- **Large file hashing**: Single large files
- **Directory traversal**: Many files in directories
- **Memory usage**: Efficient memory consumption
- **CPU utilization**: Optimized processing

### 5. Compatibility Tests

Test interoperability:

- **Coreutils compatibility**: Compatible with sha256sum/sha512sum
- **JSON schema**: Valid JSON output
- **Exit codes**: Stable contract compliance
- **Output format**: Deterministic formatting

## Test Execution

### Test Commands

Create a `Makefile` with common test targets:

```makefile
.PHONY: test unit integration e2e benchmark coverage lint

test: unit integration e2e benchmark coverage

unit:
	go test ./...

integration:
	go test -tags=integration ./...

e2e:
	go test -tags=e2e ./...

benchmark:
	go test -bench=. ./...

coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out

lint:
	gofmt -d .
	golint ./...
```

### Test Reports

Generate comprehensive test reports:

```bash
# Generate JUnit XML for CI
./bin/airlock-test-junit --output=test-results.xml

# Generate HTML coverage report
./bin/airlock-test-coverage --html

# Generate text summary
./bin/airlock-test-summary
```

### Continuous Integration

Example GitHub Actions workflow:

```yaml
name: Tests

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v2
    - name: Set up Go
      uses: actions/setup-go@v2
      with:
        go-version: '1.22'
    - name: Run unit tests
      run: go test ./...
    - name: Run integration tests
      run: go test -tags=integration ./...
    - name: Run benchmarks
      run: go test -bench=. ./...
    - name: Generate coverage
      run: |
        go test -coverprofile=coverage.out ./...
        go tool cover -html=coverage.out -o coverage.html
    - name: Upload coverage
      uses: actions/upload-artifact@v2
      with:
        name: coverage
        path: coverage.html
```

## Test Quality

### Test Guidelines

1. **Deterministic**: Tests should produce consistent results
2. **Isolated**: Tests should not interfere with each other
3. **Reproducible**: Tests should run in any environment
4. **Efficient**: Tests should not take excessive time
5. **Comprehensive**: Tests should cover edge cases

### Test Anti-Patterns

Avoid:

- **Flaky tests**: Tests that sometimes pass, sometimes fail
- **Slow tests**: Tests that take too long to run
- **Tight coupling**: Tests that depend on external services
- **Side effects**: Tests that modify shared state
- **Hard-coded values**: Tests with hard-coded expected results

### Test Best Practices

1. **Use table-driven tests**: For parameterized testing
2. **Test edge cases**: Boundary conditions, error cases
3. **Mock external dependencies**: For unit tests
4. **Use temporary directories**: For file system tests
5. **Clean up resources**: Ensure proper cleanup

## Test Automation

### Test Scripts

Create test automation scripts:

```bash
#!/bin/bash
# run-tests.sh

# Set up test environment
export GOROOT=$HOME/.local/airlock-go/usr/lib/go-1.22
export PATH=$HOME/.local/airlock-go/usr/lib/go-1.22/bin:$PATH
export GOPROXY=off

# Run all tests
./bin/airlock-test-unit
./bin/airlock-test-integration
./bin/airlock-test-e2e
./bin/airlock-test-benchmark

# Generate reports
./bin/airlock-test-coverage --html
./bin/airlock-test-summary
```

### Test Monitoring

Monitor test execution:

```bash
# Monitor test progress
./bin/airlock-test-monitor

# Get test statistics
./bin/airlock-test-stats

# Track test failures
./bin/airlock-test-trends
```

## Test Evidence

Store test evidence for verification:

```bash
# Store test output
./bin/airlock-test-store --output=test-output.tar.gz

# Store coverage report
./bin/airlock-test-store --coverage=coverage.out

# Store benchmark results
./bin/airlock-test-store --benchmark=benchmark.out
```

## Test Documentation

Document test procedures:

- **Test plans**: Document testing approach
- **Test cases**: Document individual test scenarios
- **Test results**: Document test outcomes
- **Test improvements**: Document test enhancements

### Test Documentation Template

```markdown
# Test Case: [Test Name]

## Purpose

## Preconditions

## Procedure

## Expected Results

## Actual Results

## Status

## Notes
```

## Next Steps

1. **Improve test coverage**: Add tests for uncovered code
2. **Fix flaky tests**: Make tests more reliable
3. **Add performance tests**: Test performance characteristics
4. **Enhance compatibility tests**: Test interoperability
5. **Document test procedures**: Document testing approach

For more information, see:
- [Architecture Documentation](architecture.md)
- [Performance Benchmarks](benchmarks.md)
- [Known Limitations](limitations.md)
