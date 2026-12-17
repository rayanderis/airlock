# Airlock Architecture

## Scope

Airlock is a production-quality, open-source cybersecurity application for offline software supply chain verification and security policy assessment. The application operates in isolated or restricted networks and provides cryptographic verification of software artifacts without network dependencies.

**Core Capabilities:**
- Cryptographic artifact integrity verification
- Publisher signature verification using independently configured trust material
- Software Bill of Materials (SBOM) analysis
- Imported vulnerability intelligence and offline assessment
- Software provenance and attestation verification
- Declarative software acceptance policies
- Portable artifact and evidence bundles
- Evidence freshness and expiration checks
- Explainable assessment results
- Machine-readable and human-readable reports
- Deterministic command-line operation
- Explicit reporting of missing, invalid, outdated or unverifiable evidence

**Security Properties:**
- Never execute untrusted software during verification
- Treat all imported files, archives, manifests, and metadata as potentially hostile input
- Prevent unsafe archive extraction, command injection, resource exhaustion, and unintended network access
- Use established cryptographic libraries and verification standards
- Maintain clear separation between artifact handling, verification, policy evaluation, and reporting

## Threat Model

### Primary Threats
1. **Malicious Artifacts**: Attackers may submit malicious software packages that appear benign through signature manipulation or integrity violations
2. **Compromised Trust Material**: Private keys, certificate authorities, and trusted repositories may be compromised
3. **Supply Chain Compromise**: Trusted publishers may be compromised or may introduce malicious dependencies
4. **Resource Exhaustion**: Attackers may attempt to exhaust system resources through oversized or complex artifacts
5. **Information Disclosure**: Verification results may reveal sensitive information about artifacts or analysis methods
6. **Side-Channel Attacks**: Timing or memory access patterns may leak verification details

### Assumptions
- The underlying operating system and runtime environment are trusted
- Cryptographic primitives (hash functions, signatures, encryption) remain secure
- Hardware security modules (HSMs) and secure storage are available where needed
- Network connectivity is not required for core functionality
- The user has physical access to the verification environment

### Mitigations
- **Input Validation**: Comprehensive validation of all input artifacts before processing
- **Resource Limits**: Hard limits on memory, CPU, disk usage, and archive extraction depth
- **Secure Bootstrapping**: Secure initialization of verification components
- **Defense in Depth**: Multiple verification layers with independent checks
- **Constant-Time Operations**: Where applicable, use constant-time algorithms to prevent timing attacks
- **Minimal Information Disclosure**: Verification results only reveal assessment outcomes, not internal processing details

## CLI Contract

### Core Commands

#### `airlock verify <artifact-path> [policy-file]`
**Purpose**: Verify a software artifact against security policies

**Parameters**:
- `<artifact-path>`: Path to the software artifact to verify
- `[policy-file]`: Optional path to custom policy file (defaults to built-in policies)

**Options**:
- `--trust-material <path>`: Path to trust material configuration
- `--output <format>`: Output format (json, xml, text)
- `--verbose`: Enable verbose output
- `--quiet`: Suppress non-essential output
- `--timeout <seconds>`: Maximum verification time
- `--max-memory <bytes>`: Maximum memory usage
- `--max-cpu <percent>`: Maximum CPU usage

**Exit Codes**:
- `0`: Verification successful
- `1`: Verification failed
- `2`: Invalid arguments or configuration
- `3`: System error (I/O, memory, etc.)

#### `airlock policy <command> [options]`
**Purpose**: Manage security policies

**Subcommands**:
- `list`: List available policies
- `show <name>`: Show policy details
- `create <name> <file>`: Create new policy
- `validate <file>`: Validate policy syntax

#### `airlock trust <command> [options]`
**Purpose**: Manage trust material

**Subcommands**:
- `import <source> <format>`: Import trust material
- `export <format> <output>`: Export trust material
- `validate <path>`: Validate trust material

#### `airlock sbom [options]`
**Purpose**: Generate or analyze Software Bill of Materials

**Options**:
- `--input <path>`: Input artifact or manifest
- `--format <format>`: Output format (json, xml, spdx)
- `--verify`: Verify SBOM integrity

#### `airlock report <path>`
**Purpose**: Generate human-readable report from verification results

**Options**:
- `--template <file>`: Custom report template
- `--include-evidence`: Include detailed evidence in report

### API Contract

#### Configuration
- Configuration files use TOML format
- Paths are relative to configuration file location unless absolute
- Environment variables can override configuration values

#### Data Formats
- **Verification Results**: JSON with structured assessment data
- **Policies**: TOML with declarative rules
- **Trust Material**: PEM/ASN.1 for certificates, binary for private keys
- **SBOM**: SPDX 2.2 or CycloneDX 1.4 formats

#### Error Handling
- All errors include human-readable messages and machine-readable error codes
- Errors are logged with structured context for debugging
- No sensitive information is leaked in error messages

## Test Gates

### Unit Tests
- **Coverage Target**: Minimum 80% line coverage
- **Test Categories**:
  - Cryptographic verification (hash functions, signatures)
  - Input validation (malformed artifacts, boundary conditions)
  - Policy evaluation (rule matching, policy composition)
  - Trust material handling (import/export, validation)
  - Resource limits (memory, CPU, I/O)
  - Error handling (invalid inputs, system failures)

### Integration Tests
- **Environment Isolation**: Tests run in disconnected environments
- **Test Artifacts**: Synthetic test artifacts with known properties
- **Trust Material Setup**: Pre-configured trust material for reproducible tests
- **Policy Scenarios**: Comprehensive policy evaluation scenarios
- **Resource Constraint Testing**: Tests for resource exhaustion scenarios

### Security Tests
- **Fuzz Testing**: Random input generation for security-sensitive parsers
- **Corruption Testing**: Deliberately corrupted artifacts and signatures
- **Timing Attack Resistance**: Constant-time algorithm verification
- **Resource Exhaustion**: Testing for buffer overflow, memory exhaustion
- **Input Validation**: Boundary conditions and edge cases

### End-to-End Tests
- **Real-world Scenarios**: Complete verification workflows with realistic artifacts
- **Policy Compliance**: Full policy evaluation and enforcement
- **Trust Chain Verification**: Complete trust material validation
- **Report Generation**: End-to-end report generation and formatting

### Test Automation
- **GitHub Actions**: Automated test execution on pull requests
- **Test Isolation**: Each test run operates in a clean environment
- **Test Artifacts**: Synthetic artifacts stored in the repository
- **Test Reports**: Automated generation of test reports
- **Test Coverage**: Continuous monitoring of test coverage

### Acceptance Criteria
- All unit tests pass with minimum 80% coverage
- Integration tests pass in isolated environments
- Security tests demonstrate no exploitable vulnerabilities
- End-to-end tests pass with realistic scenarios
- Test automation is fully integrated and operational
- Documentation includes test results and coverage reports

## Architecture Decisions

### Technology Stack
- **Primary Language**: Go (Golang) for performance, concurrency, and security
- **Cryptography**: Use established libraries (cryptography, go-crypto)
- **Configuration**: TOML for human-readable configuration
- **Output Formats**: JSON, XML, and domain-specific formats
- **Testing**: Go's built-in testing framework with coverage tools

### Security Architecture
- **Defense in Depth**: Multiple verification layers
- **Principle of Least Privilege**: Minimal necessary permissions
- **Secure Defaults**: Secure configuration out of the box
- **Audit Trail**: Complete logging of all verification activities
- **Immutable Verification**: Results cannot be tampered with after generation

### Operational Architecture
- **Offline Capability**: Full functionality without network connectivity
- **Deterministic Operation**: Same inputs always produce same outputs
- **Portable Artifacts**: Verification results can be transferred between systems
- **Configurable Trust**: Trust material can be configured per verification scenario

## Conclusion

Airlock provides a robust, security-focused platform for offline software supply chain verification. The architecture balances security, usability, and performance while maintaining strict security properties. The defined CLI contract, threat model, and test gates ensure the application meets its security requirements while remaining practical for real-world use.
