# MilterAgent

A high-performance email filtering server implementing the Milter protocol, designed to protect against phishing emails from spoofed legitimate companies and organizations.

## Overview

MilterAgent is a comprehensive email security solution that implements the Milter protocol for real-time email filtering. Built with Rust and Tokio for maximum performance, it provides advanced phishing detection capabilities while maintaining low latency and high throughput.

## Features

- **Advanced Phishing Detection**: Comprehensive filters for detecting phishing emails impersonating:
  - Banks and financial institutions (MUFG, Mizuho, SMBC, etc.)
  - Delivery and logistics companies (Japan Post, Yamato, Sagawa, DHL, etc.)
  - Transportation companies (JR, airlines, private railways, etc.)
  - E-commerce platforms and online services
- **Spamhaus API Integration**: Automated spam sender reporting:
  - Automatic detection and reporting of phishing email source IPs
  - Integration with Spamhaus API for threat intelligence sharing
  - Configurable API authentication and endpoints
  - IP whitelist support with CIDR notation for trusted networks
- **Advanced Regex Support**: Powered by fancy-regex with support for:
  - Negative lookahead (`(?!...)`) and positive lookahead (`(?=...)`)
  - Negative lookbehind (`(?<!...)`) and positive lookbehind (`(?<=...)`)
  - Complex pattern matching for sophisticated email filtering
- **Unicode Security**: Comprehensive invisible character filtering and normalization:
  - Removal of invisible characters, BiDi controls, and combining diacritics
  - Protection against Unicode-based spoofing attacks in all languages
  - NFKC normalization for consistent text processing
- **Milter Protocol Support**: Postfix / Milter protocol v6 is the development and validation target; see the integration scope below
- **Real-time Processing**: Asynchronous Rust implementation for handling thousands of concurrent connections
- **High-Speed Parallel Filtering**: Multi-threaded filter evaluation with parallel execution for maximum performance
- **Flexible Configuration**: Modular configuration system with include support
- **Signal Handling**: Graceful shutdown and live configuration reload via SIGHUP/SIGTERM
- **Cross-platform**: Supports both Unix and Windows environments
- **Comprehensive Logging**: Configurable log levels with JST timestamp support

## Architecture

- **Asynchronous Runtime**: Built with Tokio for handling multiple concurrent connections
- **Modular Design**: Separate modules for parsing, filtering, and protocol handling
- **Memory Safe**: Written in Rust for guaranteed memory safety and performance
- **Parallel Filter Engine**: Configurable rule-based filtering system with regex support and multi-threaded parallel processing for high throughput

## Installation

### Prerequisites

- Rust 1.80 or later (with Rust 2024 edition support)
- Cargo package manager
- Mail server using Milter protocol v6 (Postfix; Sendmail is intended but unverified)

### Building from Source

```bash
cd /usr/src/
git clone https://github.com/disco-v8/MilterAgent.git
mv MilterAgent "MilterAgent-$(date +%Y%m%d)"
cd /usr/src/"MilterAgent-$(date +%Y%m%d)"

cargo build --release

/bin/cp -af ./target/release/milter_agent /usr/sbin/
rsync -av ./logrotate.d/milter_agent /etc/logrotate.d/
rsync -av ./systemd/milter_agent.service /usr/lib/systemd/system/
rsync -av ./etc/ /etc/
```

## Configuration

The server uses a modular configuration system:

### Main Configuration File

Create `MilterAgent.conf`:

```
Listen 127.0.0.1:8898
Client_timeout 30
Log_file /var/log/milteragent.log
Log_level info
Add_Subject_Prefix 0
WARN_Subject_Prefix [WARN]
REJECT_Subject_Prefix [REJECT]

include MilterAgent.d
```

### Filter Configuration

Place filter files in the `MilterAgent.d/` directory:

- `filter_bank.conf` - Banking and financial services filters
- `filter_transport.conf` - Transportation and logistics filters
- Additional filter files as needed

If you want to start with WARN (adding only a header) instead of REJECT, please perform the following batch replacement.

```
chmod 700 /etc/MilterAgent.d/reject2warn.sh
cd /etc/MilterAgent.d/
./reject2warn.sh
```

### Filter Syntax

```
filter[filter_name] = 
    "decode_from:(?i)(Pattern):AND",
    "decode_from:!@(.*\.)?legitimate-domain\.com:REJECT"
```

The new reserved filter keys `from_has_bidi` and `subject_has_bidi` are `true` when the respective MIME-decoded From or Subject contains U+202A-U+202E or U+2066-U+2069, detected before sanitization; otherwise they are `false`. Incoming headers cannot override these values. Existing normalization is unchanged. Reject on either flag alone with `"from_has_bidi:^true$:REJECT"` or `"subject_has_bidi:^true$:REJECT"`, or require both flags and an additional condition:

```conf
filter[phish_reversal_from] =
    "from_has_bidi:^true$:AND",
    "subject_has_bidi:^true$:AND",
    "decode_from:(?i)Amazon:REJECT"
```

### Configuration Options

- `Listen`: Server bind address and port
  - Format: `IP:PORT` or just `PORT`
  - Example: `127.0.0.1:8898` or `8898`
- `Client_timeout`: Client inactivity timeout in seconds
- `Log_file`: Path to log file (optional, defaults to stdout)
- `Log_level`: Logging verbosity (`info`, `trace`, `debug`)
- `Add_Subject_Prefix`: Subject-prefix mode switch (`0`: disabled, `1`: WARN only, `2`: REJECT only, `3`: WARN and REJECT). Subject rewriting for WARN/REJECT is applied only when header replacement has been negotiated with the MTA.
- `WARN_Subject_Prefix`: Subject prefix text for WARN results (defaults to `"[WARN] "`; one trailing space is automatically appended when values such as `[WARN]` are configured)
- `REJECT_Subject_Prefix`: Subject prefix text for REJECT results (defaults to `"[REJECT] "`; one trailing space is automatically appended when values such as `[REJECT]` are configured)
- `Spamhaus_report`: Enable Spamhaus API reporting (`yes`/`no`, default: `no`)
- `Spamhaus_api_token`: Spamhaus API authentication token (optional)
- `Spamhaus_api_url`: Spamhaus API endpoint URL (optional)
- `Spamhaus_safe_address`: IP addresses or CIDR networks to exclude from Spamhaus reporting (optional, can be specified multiple times)
- `include`: Include additional configuration directories

## Usage

### Starting the Server

```bash
systemctl daemon-reload
systemctl --no-pager status milter_agent

systemctl enable milter_agent
systemctl --no-pager status milter_agent

systemctl start milter_agent
systemctl --no-pager status milter_agent
```

### Mail Server Integration

| MTA / protocol | Scope |
|---|---|
| Postfix / Milter v6 | Formal development and validation target. v0.4.1 passed unit/isolated TCP tests and isolated Postfix 3.8.6 integration. |
| Sendmail / Milter v6 | Intended for use, but unverified. No Sendmail-specific implementation or test environment is added. |
| Milter v2–5 | Outside the development and validation scope. |

v0.4.1 keeps the existing OPTNEG calculation: actions are echoed and only NOBODY/NOHDRS are cleared from the offered protocol flags. For actions `0x1ff` and protocol `0x1fffff`, the reply remains `0x1ff` / `0x1fffcf`. Received events follow the negotiated NR flags; MAIL/CONNECT/HELO omissions are not lifted.

Messages excluded by `RemoteIP_Target` or not parsed by mail-parser receive one uninspected ACCEPT, with distinct reasons logged. Successfully parsed empty messages still use the existing filters. WARN headers, Subject prefixes, REJECT reasons, and Spamhaus reporting conditions are preserved.

#### Postfix Integration

Add to `/etc/postfix/main.cf`:

```
smtpd_milters = inet:127.0.0.1:8898
milter_default_action = accept
milter_protocol = 6
```

`milter_default_action = accept` can hide Milter communication failures. Delivery alone is not proof of correct filtering; validation must inspect negotiation, events, reply counts, and errors. Change a running Postfix configuration only with the operator's approval.

Restart Postfix:

```bash
sudo systemctl restart postfix
```

#### Sendmail Integration

This example is for intended Milter v6 use and has not been validated with Sendmail.

Add to `/etc/mail/sendmail.mc`:

```
INPUT_MAIL_FILTER(`milteragent', `S=inet:8898@127.0.0.1')
```

### Signal Handling

- **SIGHUP**: Reload configuration files
- **SIGTERM**: Graceful shutdown
- **Ctrl+C** (Windows): Graceful shutdown

```bash
# Reload configuration
systemctl reload milter_agent
systemctl --no-pager status milter_agent

# Graceful shutdown
systemctl stop milter_agent
systemctl --no-pager status milter_agent
```

## Logging

The server supports configurable log levels:

- `info` (0): Basic operational messages
- `trace` (2): Detailed tracing information  
- `debug` (8): Comprehensive debugging output

Logs include JST timestamps and are output to either a file or stdout based on configuration.

## Filter Examples

### Banking Filter

```
filter[phish_mufg] = 
    "decode_from:(?i)(三菱UFJ|MUFG):AND",
    "decode_from:!@(.*\.)?mufg\.jp:REJECT"
```

### Transportation Filter

```
filter[phish_jreast] = 
    "decode_from:(?i)(JR東日本|East Japan Railway):AND",
    "decode_from:!(@(.*\.)?jreast\.co\.jp|@(.*\.)?jre-vts\.com):REJECT"
```

### Advanced Negative Lookahead Filter

```
filter[phish_monex_html] = 
    "body:(?i)monex.*(?!.*\.?(monex\.co\.jp|monex\.com|on-compass\.com)\b):REJECT"
```

This filter detects emails containing "monex" but not from legitimate Monex domains, preventing phishing attempts that impersonate the financial service while allowing legitimate communications.

### Caveat: Negative Lookahead Recursion Depth in `fancy-regex`

When using `fancy-regex` for semantic filtering, be aware that negative lookaheads `(?!...)` containing more than 3–4 `|` branches may exceed internal recursion depth.

This can result in partial matches or incorrect evaluation, especially when filtering URLs with multiple domain exclusions.

**Recommended workaround:**
- Split complex lookaheads into multiple filter rules
- Avoid deeply nested alternations inside `(?!...)`
- Use simpler patterns with fewer branches per lookahead

Example:

```dsl
# Avoid this (may fail):
decode_html:https?://(?!.*\.(a\.com|b\.com|c\.com|d\.com|e\.com)\b).+:REJECT

# Prefer this (stable evaluation):
decode_html:https?://(?!.*\.(a\.com|b\.com|c\.com)\b).+:AND
decode_html:https?://(?!.*\.(d\.com|e\.com)\b).+:REJECT
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

**Notice:**
- This project uses third-party crates, some of which are licensed under Apache-2.0.
- In particular, the [mail-parser](https://crates.io/crates/mail-parser) crate is licensed under Apache-2.0. Please review its license if you redistribute or modify this software.

## Security Notice

This software is designed to help protect against phishing emails but should be used as part of a comprehensive email security strategy. Regular updates to filter rules are recommended to address new phishing campaigns.

## Support

For issues, questions, or contributions, please use the GitHub issue tracker.

### Multi-part Email with Attachments

```
[2025/07/23 15:31:20] このメールはマルチパートです
[2025/07/23 15:31:20] [mail-parser] テキストパート数: 1
[2025/07/23 15:31:20] [mail-parser] 非テキストパート数: 1
[2025/07/23 15:31:20] 本文(1): Email body content
[2025/07/23 15:31:20] 非テキストパート(1): content_type="application/pdf", encoding=Base64, filename=document.pdf, size=1024 bytes
```

## Architecture

### Module Structure

- **main.rs**: Server startup, configuration management, signal handling
- **client.rs**: Per-client Milter protocol handling
- **milter.rs**: Milter command decoding and response generation
- **milter_command.rs**: Milter protocol command definitions
- **parse.rs**: MIME email parsing and output formatting
- **init.rs**: Configuration file management
- **logging.rs**: JST timestamp logging macros

### Milter Protocol Flow

1. **OPTNEG**: Protocol negotiation
2. **CONNECT**: Client connection information
3. **HELO/EHLO**: SMTP greeting
4. **DATA**: Macro information
5. **HEADER**: Email headers (multiple)
6. **BODY**: Email body content (multiple chunks)
7. **BODYEOB**: End of body - triggers email parsing and output

## Dependencies

- [tokio](https://tokio.rs/): Asynchronous runtime
- [mail-parser](https://crates.io/crates/mail-parser): MIME email parsing
- [fancy-regex](https://crates.io/crates/fancy-regex): Advanced regex engine with lookahead/lookbehind support
- [chrono](https://crates.io/crates/chrono): Date and time handling
- [chrono-tz](https://crates.io/crates/chrono-tz): Timezone support
- [reqwest](https://crates.io/crates/reqwest): HTTP client for API integration
- [serde](https://crates.io/crates/serde): Serialization framework

## Development

### Running in Development Mode

```bash
cargo run
```

### Testing with Sample Email

You can test the server by sending emails through a configured Postfix instance or using telnet to send raw SMTP commands.

### Protocol Regression Tests (v0.4.1)

```bash
cargo fmt --all -- --check
cargo check --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
```

The tests in [src/client_tests.rs](src/client_tests.rs) run the real handler on ephemeral loopback TCP ports. They cover unchanged OPTNEG replies, each NR flag, empty messages, split/arbitrary BODY bytes, ABORT and repeated messages, REJECT synchronization, macro lifetimes, header permissions/prefixes, and existing compound/BiDi filters. Synthetic Spamhaus requests go only to a private local HTTP server, also verifying that the Milter final reply precedes reporting; no real API credentials are needed.

Parser tests distinguish a zero-byte raw parse failure from the CRLF assembled for an empty Milter message. The failure-result response path is tested separately over TCP, not claimed as a parser failure reproduced through SMTP.

Isolated Postfix 3.8.6 integration passed ten SMTP cases using Docker `--network none`, loopback connections, synthetic mail, local pipe delivery, and `milter_default_action = tempfail`. The tests checked unchanged OPTNEG, ACCEPT/WARN/REJECT/DROP, WARN headers/Subject, empty body/DATA, three BODY chunks with retained bytes, ABORT, and subsequent messages on the same Milter connection. Each completed message had one final reply, seven expected messages were delivered locally, the queue was empty, and Postfix/proxy error checks passed. Existing services were not modified.

Postfix inserts headers into empty SMTP DATA; genuinely header-free/body-free Milter messages are covered by the isolated TCP tests instead. Sendmail and production-environment matching remain unverified.

### Debug Features

- NUL byte visualization: `\0` bytes are displayed as `<NUL>`
- Unknown Milter command logging before connection termination
- Detailed protocol command logging
- Error handling with descriptive messages

## Changelog

### v0.4.1 (2026-12-02) Milter v6 Protocol Corrections
- Preserved OPTNEG/event omissions while fixing NR handling, header permissions, command identification, empty messages, ABORT state, and single final replies.
- Added uninspected ACCEPT for excluded/unparseable mail and isolated regressions; filter syntax, parallel evaluation, normalization, and Spamhaus conditions remain unchanged.
- Passed isolated Postfix 3.8.6 integration without changing existing services; see [CHANGELOG.md](CHANGELOG.md).

### v0.4.0（2026-11-25）BiDi Control Detection for From and Subject
- Added `from_has_bidi` and `subject_has_bidi` to detect directional controls in MIME-decoded From and Subject before sanitization.
- Supports existing compound filter conditions and prevents incoming headers from overriding these internal flags.

### v0.3.4（2026-08-19）Additional Header Filter Keys
- Added `header_reply-to` and `header_message-id` for consistent filtering of Reply-To and Message-ID headers.

### v0.3.3（2025-10-02）Loopback Address Connection Optimization
- Optimized loopback address connection handling to avoid unnecessary processing
- Loopback connections (127.0.0.1, ::1) are now silently dropped without logging or spawning client threads
- Enhanced invisible character filtering with comprehensive Unicode coverage
- Removed language-specific restrictions for universal protection against invisible character attacks
- Consolidated filtering logic between parse.rs and filter.rs for consistency
- Added `RemoteIP_Target` configuration option for granular remote IP filtering control

### v0.3.2（2025-09-18）Japanese text sanitization and From header spoofing countermeasures.
- Removal of invisible and bidirectional control characters in Japanese text, and mitigation of address spoofing via From name manipulation.

### v0.3.1（2025-08-20）Mitigation of recursion depth limitations
- Modified processing to avoid recursion depth issues in fancy-regex.

## v0.3.0 - Semantic Filtering Reinforced (2025-08-17)
- Added Unicode normalization (NFKC) and invisible character stripping to Subject/From headers
- Improved spoofing resistance against obfuscated Unicode and bidirectional control characters
- Enhanced semantic matching accuracy and operational reproducibility

### v0.2.1 (2025-08-13)
- Refactored filter rule parsing logic for more robust and flexible configuration
- Improved handling of colons (:) in filter rules, especially for URLs—no escaping required

### v0.2.0 (2025-08-08)
- **Major Update: Rust 2024 Edition Support**
  - Upgraded from Rust 2021 to Rust 2024 edition
  - Improved performance and latest language features
  - Enhanced standard library integration

- **Advanced Regex Engine Upgrade**
  - Migrated from standard `regex` to `fancy-regex` 0.16
  - Added support for negative lookahead (`(?!...)`) and positive lookahead (`(?=...)`)
  - Added support for negative lookbehind (`(?<!...)`) and positive lookbehind (`(?<=...)`)
  - Enables sophisticated phishing detection patterns

- **Spamhaus API Integration**
  - Automatic detection and reporting of phishing email source IPs
  - Configurable Spamhaus API authentication and endpoints
  - Threat intelligence sharing for spam-flagged emails
  - Added `Spamhaus_report`, `Spamhaus_api_token`, and `Spamhaus_api_url` configuration options
  - Added `Spamhaus_safe_address` for IP whitelist configuration
  - Supports CIDR notation for network range exclusions

- **Filter Engine Improvements**
  - Fixed fancy-regex recursion depth issue with complex negative lookaheads
  - Split complex OR patterns to avoid recursion limits (>3-4 branches)
  - Improved semantic accuracy for w3.org and domain exclusion filters
  - Enhanced filter reliability and pattern matching stability

- **Dependency Optimization**
  - Removed `lazy_static` dependency (unused)
  - Replaced `once_cell` with standard library `std::sync::OnceLock`
  - Reduced external dependencies and improved compilation time
  - Updated to latest compatible versions of all dependencies

- **Code Quality Improvements**
  - Comprehensive code documentation and comments
  - Improved error handling in regex matching
  - Enhanced code readability and maintainability
  - Applied consistent formatting with `cargo fmt`
  - Resolved all `cargo clippy` warnings

- **Configuration System Enhancements**
  - Better error messages for invalid filter configurations
  - Improved regex compilation error reporting
  - Enhanced configuration file parsing robustness

### v0.1.0
- Initial release
- Basic Milter protocol implementation
- MIME email parsing and output
- Configuration file support
- Signal handling
- JST timestamp logging
