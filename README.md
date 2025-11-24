# Reflected XSS Scanner

A Python tool for detecting reflected XSS vulnerabilities by injecting context-aware payloads and analyzing HTTP responses.

## Features

- Context-specific payload generation (attribute names, values, text nodes)
- JSON body support for API testing
- Custom headers, cookies, and basic auth
- Parallel scanning with configurable threads
- Auto-detection of injection context
- Terminal-based reporting

## Installation

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

Basic scan:
```bash
python scanner.py https://example.com/search -p q=test
```

POST with JSON:
```bash
python scanner.py https://api.example.com/endpoint -p user=test -m POST --json
```

With custom headers and auth:
```bash
python scanner.py https://example.com/api -p query=test --header "X-API-Key:secret" --auth admin:pass
```

Parallel scanning:
```bash
python scanner.py https://example.com/search -p q=test --threads 8
```

## Options

- `-p/--params` - Parameters to inject (format: key=value)
- `-m/--method` - HTTP method (GET or POST)
- `-c/--contexts` - Contexts to test (attribute_name, attribute_value, text_node)
- `--json` - Send POST data as JSON
- `--header` - Custom header (Key:Value)
- `--cookie` - Cookie (Key=Value)
- `--auth` - Basic auth (user:pass)
- `--threads` - Number of parallel workers (default: 4)
- `--no-random` - Disable payload randomization

## How It Works

### Payload Generation

The `PayloadGenerator` class creates context-specific payloads:

- **attribute_name**: `onerror=alert(1)` - for injection into attribute names
- **attribute_value**: `"><script>alert(1)</script>` - breaks out of attribute values
- **text_node**: `<script>alert(1)</script>` - basic script injection

Each payload gets a random 6-character suffix by default to avoid caching and improve detection.

### Detection

The scanner:
1. Injects payloads into specified parameters
2. Sends HTTP requests (GET/POST, with optional JSON, headers, auth)
3. Checks if the payload appears in the response (simple substring match)
4. Uses BeautifulSoup to auto-detect the injection context
5. Reports findings to terminal

### Context Auto-Detection

After finding a reflection, the scanner inspects the HTML to determine where the payload ended up:
- Checks tag names and attribute names
- Checks attribute values
- Checks text content
- Falls back to "unknown" if context can't be determined

## Assumptions

- Target reflects input without heavy encoding
- JSON endpoints accept simple key-value objects
- Network connectivity with 10s timeout
- Python 3.7+
- No JavaScript execution (only analyzes HTTP responses)

## Design Choices

**Modular structure**: Separate classes for payload generation and scanning logic makes it easy to extend.

**Parallel execution**: Using ThreadPoolExecutor speeds up multi-context scans significantly.

**Error handling**: Network errors are caught per-request so one failure doesn't stop the whole scan.

**Minimal dependencies**: Only requests and beautifulsoup4 needed.

## Limitations

- Basic context detection (complex DOM structures may confuse it)
- No specialized payloads for JavaScript contexts
- Only supports URL-encoded and JSON bodies
- Each context triggers a separate request

## Testing

Test with httpbin (echoes all inputs):
```bash
python scanner.py https://httpbin.org/anything -p test=value --json
```

Test with OWASP XSS Game:
```bash
python scanner.py "https://xss-game.appspot.com/level1" -p query=test
```

## Time Spent

- Planning: 1h
- Core implementation: 2h
- Advanced features: 2h
- Testing: 1h
- Documentation: 1h

Total: ~7 hours
