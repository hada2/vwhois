import json
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "data" / "tld_metadata.json"
_METADATA = None


def load():
    global _METADATA
    if _METADATA is None:
        _METADATA = json.loads(_PATH.read_text())
    return _METADATA


def has(tld):
    return tld in load()


def get(tld):
    return load().get(tld)
