# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - 2026-12-10

### Added
- `--systemdir=PATH` selects the directory containing the fixed main configuration filename `MilterAgent.conf`, allowing layouts such as `/usr/local/etc/` on FreeBSD without OS-specific directory detection.
- `--help` prints a brief English usage guide and repository URL, then exits successfully without loading configuration, starting the server, or creating log files.
- Startup argument and path validation with explicit error reasons, plus unit and real-process regression tests covering help, invalid input, and SIGHUP reloads on Unix.

### Compatibility
- The Unix default remains `/etc/MilterAgent.conf`; existing non-Unix lookup is unchanged.
- The existing `-f PATH` option is retained; combining it with `--systemdir` is an error. SIGHUP uses the same configuration path selected at startup.
- `include` directories are not relocated automatically; administrators must match them to the deployment layout. Other configuration paths and filter behavior remain unchanged.
- Startup and reload tests passed on Linux; FreeBSD and Windows runtime validation remain separate steps.

## [0.5.0] - 2026-12-07

### Added
- Optional OpenAI/Gemini Chat Completions classification through the reserved `ai_said` condition (`safe`, `spam`, `virus`, `warn`), without AI-selected Milter actions.
- Three-stage parallel evaluation: non-AI filters first, AI filter prechecks without HTTP, then one shared success/failure result and continuation at saved rule positions.
- Eight AI settings, unmodified administrator prompt files, env/file credential references, strict AI definition validation and configuration-time cost warnings.
- Process-wide dynamic 0/1/N communication admission and one total deadline covering admission, HTTP and validation; no retries, provider fallback, rate accounting or cross-mail error cache.
- Compact MIME evidence JSON containing held headers, plain/HTML source, text attachments, parsed nested messages and binary metadata only, with five bounded capacities and truncation notices.
- Synthetic HTTP, MIME-budget, gate/cancellation and Milter regressions; AI remains disabled by default.

### Changed
- AI-enabled paths isolate CPU evaluation from asynchronous HTTP while retaining the legacy path for configurations without AI filters.
- Documented external transmission, administrator-controlled prompts, queue-memory and billing boundaries; live AI testing and publication remain separate approval steps.

## [0.4.1] - 2026-12-02

### Fixed
- Corrected Milter v6 command identification, including MAIL, MACRO, DATA, EOH, and BODYEOB; empty-body and completely empty messages now reach normal end-of-message evaluation.
- Preserved existing OPTNEG calculations and event omissions while honoring negotiated no-reply flags and sending the correct CONTINUE response when required.
- Corrected CHGHDRS (`0x10`) and QUARANTINE (`0x20`) interpretation and prevented header operations without negotiated permission.
- Removed the extra REJECT response after the final SMTP 550 reply; response write failures now terminate the affected connection instead of continuing out of sync.
- Discarded aborted/completed message data and message macros while retaining connection macros, including when MAIL is omitted or its macros arrive first.
- Distinguished out-of-target messages from parser failures and sent one uninspected ACCEPT for either outcome, without adding strict parsing or changing filter semantics.

### Added
- Reproducible loopback TCP and unit regressions for negotiation, replies, message lifecycle, headers, existing compound/BiDi filters, and Spamhaus reporting conditions using only a local synthetic HTTP endpoint.

### Changed
- Documented Postfix / Milter v6 as the development and validation target, Sendmail / v6 as intended but unverified, and v2–5 as outside scope.
- Validated ten SMTP cases against isolated Postfix 3.8.6 with networking disabled and `milter_default_action = tempfail`: unchanged negotiation, delivery/filter actions, WARN headers, empty DATA/body, split BODY bytes, ABORT, and consecutive messages. Wire replies, seven local deliveries, error logs, and an empty queue were checked; existing services were not modified.

## [0.4.0] - 2026-11-25

### Added
- Added the spoof-protected `from_has_bidi` and `subject_has_bidi` filter keys for detecting directional controls in MIME-decoded From and Subject before sanitization, with existing compound-condition support.

## [0.3.4] - 2026-08-19

### Added
- Added header-prefixed filter keys for Reply-To, and Message-ID
- Improved header field coverage so filters can reference header_reply-to, and header_message-id consistently

## [0.3.3] - 2025-10-02

### Changed
- Optimized loopback address connection handling to avoid unnecessary processing
- Loopback connections (127.0.0.1, ::1) are now silently dropped without logging or spawning client threads
- Enhanced invisible character filtering with comprehensive Unicode coverage
- Removed language-specific restrictions for universal protection against invisible character attacks
- Consolidated filtering logic between parse.rs and filter.rs for consistency
- `RemoteIP_Target` configuration option for granular remote IP filtering control

## [0.3.2] - 2025-09-18

### Added
- Japanese text sanitization and From header spoofing countermeasures
- Removal of invisible and bidirectional control characters in Japanese text
- Mitigation of address spoofing via From name manipulation

## [0.3.1] - 2025-08-20

### Fixed
- Mitigation of recursion depth limitations
- Modified processing to avoid recursion depth issues in fancy-regex

## [0.3.0] - 2025-08-17 - Semantic Filtering Reinforced

### Added
- Unicode normalization (NFKC) and invisible character stripping to Subject/From headers
- Improved spoofing resistance against obfuscated Unicode and bidirectional control characters
- Enhanced semantic matching accuracy and operational reproducibility

## [0.2.0] - 2025-08-08

### Added
- **Rust 2024 Edition Support**: Upgraded from Rust 2021 to 2024 edition for improved performance and latest language features
- **Advanced Regex Engine**: Migrated to `fancy-regex` 0.16 with support for:
  - Negative lookahead (`(?!...)`) and positive lookahead (`(?=...`)
  - Negative lookbehind (`(?<!...)`) and positive lookbehind (`(?<=...`)
  - Sophisticated phishing detection patterns
- **Spamhaus API Integration**: 
  - Automatic detection and reporting of phishing email source IPs
  - Configurable API authentication (`Spamhaus_api_token`)
  - Configurable API endpoint (`Spamhaus_api_url`)
  - Enable/disable reporting (`Spamhaus_report`)
  - Threat intelligence sharing for flagged emails
- Enhanced filter examples demonstrating negative lookahead patterns
- Comprehensive code documentation and comments
- Better error messages for invalid filter configurations

### Changed
- **Dependency Optimization**: 
  - Replaced `once_cell` with standard library `std::sync::OnceLock`
  - Removed unused `lazy_static` dependency
  - Updated all dependencies to latest compatible versions
- **Code Quality Improvements**:
  - Applied consistent formatting with `cargo fmt`
  - Resolved all `cargo clippy` warnings
  - Enhanced error handling in regex matching
  - Improved code readability and maintainability
- **Configuration System**: Enhanced regex compilation error reporting and configuration file parsing robustness

### Deprecated
- Support for Rust versions below 1.80 (required for Rust 2024 edition)

### Removed
- `lazy_static` dependency (unused)
- `once_cell` dependency (replaced with standard library)

### Added
- Enhanced phishing detection filters for major Japanese organizations:
  - Banking and financial services (MUFG, Mizuho, SMBC, etc.)
  - Transportation (JR companies, airlines, private railways)
  - Shipping companies (Japan Post, Yamato Transport, Sagawa Express, DHL)
  - E-commerce and online services
- Modular configuration system with include directory support
- Configurable log levels (info, trace, debug) with JST timestamps
- Signal handling for graceful shutdown and configuration reload
- Cross-platform support (Unix and Windows)
- GitHub Actions CI/CD pipeline
- Comprehensive documentation in English and Japanese

### Changed
- Simplified response packet building with standardized parameters
- Improved error handling and protocol compliance
- Enhanced logging system with level-based filtering

## [0.1.0] - 2025-07-23

### Added
- Initial release of MilterAgent
- Full Milter protocol implementation compatible with Postfix/Sendmail
- Asynchronous TCP server using Tokio runtime
- MIME email parsing with mail-parser crate
- Comprehensive email analysis and output:
  - From/To/Subject extraction
  - Content-Type and encoding detection
  - Multi-part email support
  - Attachment detection with filename extraction
  - Text/non-text part classification
- JST timestamp logging with chrono-tz
- Configuration file support (`MilterAgent.conf`)
- Signal handling:
  - SIGHUP for configuration reload
  - SIGTERM for graceful shutdown
- Debug features:
  - NUL byte visualization
  - Hex dump output for unknown commands
  - Detailed protocol logging
- Error handling and timeout management
- IPv4/IPv6 dual-stack support

### Technical Features
- Modular architecture with clear separation of concerns:
  - `main.rs`: Server startup and management
  - `client.rs`: Per-client Milter protocol handling
  - `milter.rs`: Milter command processing
  - `milter_command.rs`: Protocol definitions
  - `parse.rs`: Email parsing and analysis
  - `init.rs`: Configuration management
  - `logging.rs`: Timestamp logging utilities
- Comprehensive documentation and comments
- Rust 2021 edition compatibility
- MIT license

### Dependencies
- tokio 1.38 (async runtime)
- mail-parser 0.11 (MIME parsing)
- chrono 0.4 (date/time handling)
- chrono-tz 0.8 (timezone support)
- lazy_static 1.5.0 (global variables)
