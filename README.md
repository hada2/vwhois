# vwhois

`vwhois` is a Python library and CLI for WHOIS lookup and parsing. It performs
WHOIS queries with referral chasing on TCP port 43, then parses the response
through TLD-specific modules into a normalized result. For TLDs that have no
WHOIS server, it falls back to RDAP and normalizes the response into the same
result shape.

## Why another WHOIS parser?

WHOIS responses are meant for humans, not for programs. No format was ever
agreed on, so every registry prints its own. Here are five domains of one
company, answered by five registries:

![WHOIS responses for .com, .br, .ru, .it and .jp](docs/img/whois-formats.png)

The same kind of information in each, but almost nothing in common: key names,
separators, date formats and indentation all differ. To cover every TLD, a
parser has to handle 873 of these — which is why existing parsers cover only
some of them.

`vwhois` takes on this problem. We collected a dataset of WHOIS responses from
all of them, and found that the TLDs sort into eight patterns:

1. Standard gTLD keys, one record per line — 571 TLDs
2. gTLD-style, with the registry's own keys added — 110
3. One record per line, entirely its own keys — 34
4. Multi-line sections — 42
5. Handles that have to be resolved within the response — 41
6. Handles that need a second query — 1 (`.jp`)
7. A response, but no registration data in it — 57
8. No response at all — 17

One parser per TLD, grouped by pattern, every line landing in one schema. One
result shape for every TLD that answers, whatever the registry printed.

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
