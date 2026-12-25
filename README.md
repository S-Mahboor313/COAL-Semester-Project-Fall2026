# Security Analyst Toolkit

A menu-driven console program written in x86 Assembly (MASM with Irvine32). It checks URLs, text input and files for common warning signs, scores the risk, explains each finding and summarizes the session.

## Features

### Phishing URL scanner

Flags traits such as:

- `@` symbols
- Plain `http://`
- URLs longer than 75 characters
- More than 4 dots, or 2 or more hyphens
- A raw IP address as the host
- Suspicious keywords (e.g. `login`, `verify`, `bank`)
- Suspicious domain patterns (e.g. `.xyz`, `.top`, `xn--`)

### Injection scanner

Matches input against weighted SQL injection and cross-site scripting (XSS) patterns, such as `union select`, `drop table`, `<script` and `onerror=`, and reports the attack category.

### File spoofing detector

Reads a file's first bytes (magic bytes) and compares the detected type with its extension. It recognizes 12 signatures: Windows EXE (MZ), ELF, PDF, ZIP-based (including Office files and JAR), PNG, JPEG, GIF, BMP, RAR, 7-Zip, GZIP and legacy Office (OLE). An executable disguised with a non-executable extension gets the highest penalty.

### Session report

Shows the number of inputs checked, how many were flagged (with percentage) and the highest-risk item.

## Risk levels

| Score | Verdict |
|---|---|
| 0–2 | Low |
| 3–5 | Medium |
| 6 or more | High |

Medium and High results count as flagged.

## How it works

All three scanners follow the same pipeline:

```
Input -> Normalize -> Scan -> Score -> Output
```

Normalization lowercases text, collapses repeated spaces and tabs, and trims both ends. Patterns are stored in packed tables, each entry holding a string and its weight. File signatures are stored in parallel arrays.

## Requirements

- Windows
- Visual Studio 2022 with MASM (install the "Desktop development with C++" workload)
- [Irvine32 library](https://asmirvine.com), installed to `C:\Irvine`

## Build and run

1. Install the Irvine32 library.
2. Open the solution file in Visual Studio.
3. Select the **x86** platform and build.
4. Run with **Ctrl+F5**.

## Usage

```
(1) Scan a URL
(2) Scan an input string (XSS / SQL injection)
(3) Scan a file for spoofing
(4) Get current report
(5) Get final report and exit
```

## Examples

| Check | Input | Result |
|---|---|---|
| URL | `https://www.google.com/` | Low (0) |
| URL | `http://192.168.100.1/login` | High (6) |
| Injection | `<script>alert("XSS")</script>` | High (10), XSS |
| File | `samples/photo.jpg` (has an MZ header) | High (8), disguised executable |

## Limitations

- Detection is pattern-based, so false positives and missed attacks are possible.
- Encoded payloads (e.g. URL encoding or Base64) are not decoded.
- Input is limited to 255 characters.
- A matching file signature does not prove that a file is safe.

## Future work

- Decoding of encoded payloads
- File hashing to detect modified files
- Log analysis
- Saving reports to disk
