"""Country values to their ISO 3166-1 alpha-2 code.

Registries write the same country as ``JP``, ``JPN`` or ``Japan``, and a few
write it lower case. All three are in ISO 3166-1, so mapping between them is
a lookup rather than a judgement, and the bundled table (``data/iso3166.json``)
is the only thing this module will believe.

That deliberately leaves values behind. ``Hong Kong (HK)``, ``Polska/Poland``
and ``UA (UA)`` each contain a country and a decoration, and pulling the
country out means guessing which part is which; ``Узбекистан`` is a country
name in a language the table does not carry. They stay as printed, which is
the same answer this module gives for the privacy strings that reach country
fields.
"""

import json
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "data" / "iso3166.json"
_CODES = None


def _codes():
    """The bundled lookup: lower-cased alpha-2 / alpha-3 / name -> alpha-2."""
    global _CODES
    if _CODES is None:
        _CODES = json.loads(_PATH.read_text(encoding="utf-8"))["codes"]
    return _CODES


def normalize(value):
    """The alpha-2 code for ``value``, or ``value`` when it names no country."""
    return _codes().get(value.strip().lower(), value)
