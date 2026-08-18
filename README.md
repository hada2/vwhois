# vwhois

`vwhois` is a Python library and CLI for WHOIS lookup and parsing. It performs
WHOIS queries with referral chasing on TCP port 43, then parses the response
through TLD-specific modules into a normalized result. For TLDs that have no
WHOIS server, it falls back to RDAP and normalizes the response into the same
result shape.

## Evaluation

[**How it reads the root zone**](https://hada2.github.io/vwhois/) — what
`vwhois` gets out of each registry's format, per TLD and key by key, measured
over a corpus of captured WHOIS responses and scored beside other open-source
WHOIS parsers. Every value on those pages is masked, so what they publish is a
description of the formats rather than anybody's registration. The site carries
the corpus it was measured over, and when it was collected.

## Status

The project is in early development (`0.x`). The public API surface
(`vwhois.whois`, `vwhois.VWhois`) and the result-dict shape are intended to be
stable, but breaking changes may still land within minor bumps until `1.0.0`.

## Installation

PyPI distribution is not available yet. Install from the repository root with
`uv`:

```bash
uv pip install .
```

## Usage

### Command line

Run as a module via `uv` from any directory:

```bash
uv run python -m vwhois example.com
```

If you installed the package into a local virtual environment, the entry
point is also available directly:

```bash
./.venv/bin/vwhois example.com
```

### Python library

```python
import vwhois

result = vwhois.whois("example.com")
print(result)
```

Or use the class form when you want to share configuration across queries:

```python
from vwhois import VWhois

client = VWhois()
result = client.whois("example.com")
print(result)
```

The library is silent — it does not print or log to stdout/stderr; you receive
the result as a return value.

## Return value

`vwhois.whois()` returns a dictionary with parsed fields and the raw responses.
Shape (abbreviated):

```python
{
    "tld_info": {
        "tld": "com",
        "tld_type": "generic",
        "server": {
            "whois": "whois.verisign-grs.com",
            "rdap": "https://rdap.verisign.com/com/v1/",
        },
    },
    "source": "whois",             # "whois", "rdap", or None
    "data": {
        "domain_name": ["EXAMPLE.COM"],
        "registrar_name": ["..."],
        # ...other parsed fields, omitted when empty
    },
    "raw": {
        "whois": [...],            # raw responses in chase order
        "whois_index": -1,         # which response was parsed
        "whois_servers": [...],   # servers visited
        "rdap": {"url": None, "body": None},  # the RDAP response, when source is "rdap"
        "errors": [...],           # network/server errors, if any
    },
    "datetime": "2026-04-30T12:34:56.000000",
}
```

## License

This project is licensed under the [MIT License](LICENSE).
