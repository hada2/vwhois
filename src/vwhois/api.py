from vwhois._core import normalize as normalizers
from vwhois._core import placeholders, tld_metadata
from vwhois._core.resolver import Resolver
from vwhois._core.utils import get_tld


def _validate_domain(domain):
    if not isinstance(domain, str):
        raise TypeError(f"domain must be str, got {type(domain).__name__}")
    if not domain or not domain.strip():
        raise ValueError("domain must not be empty or whitespace-only")
    if any(c.isspace() for c in domain):
        raise ValueError(f"domain must not contain whitespace: {domain!r}")
    if "://" in domain:
        raise ValueError(f"domain must not contain a URL scheme: {domain!r}")
    tld = get_tld(domain)
    if not tld_metadata.has(tld):
        raise ValueError(f"unknown TLD: .{tld}")


class VWhois:
    """WHOIS client.

    ``exclude_placeholders`` drops fields whose value only says "withheld"
    (``REDACTED FOR PRIVACY``, ``Data Protected``, ...). It is off by default:
    those strings are the registry's actual answer, so removing them by
    default would erase the difference between a registry that withholds a
    field and one that never had it. Parsing is unaffected either way — the
    filter runs on the finished result.

    ``normalize`` rewrites values into one spelling per concept — dates as ISO
    8601, countries as ISO 3166-1 alpha-2, host names lower-cased — so results
    from different registries can be compared. It is off by default for the
    same reason: the raw value is what the registry said. ``True`` enables
    every normaliser; a set of names (``{"date", "country"}``) enables those
    only. A value no normaliser can read for certain is left as it came, so no
    field is dropped or guessed at, and ``raw`` is never touched.
    """

    def __init__(self, exclude_placeholders=False, normalize=False):
        self.exclude_placeholders = exclude_placeholders
        self.normalize = normalize

    def whois(self, domain, exclude_placeholders=None, normalize=None):
        _validate_domain(domain)
        # Resolved before the lookup so a misspelled kind fails immediately
        # rather than after a network round trip.
        kinds = normalizers.resolve(self.normalize if normalize is None else normalize)

        result = Resolver().resolve(domain)

        exclude = self.exclude_placeholders if exclude_placeholders is None else exclude_placeholders
        if result.get("data"):
            # Normalise first: the placeholder test is whole-value, and no
            # normaliser rewrites a placeholder, so the order only decides
            # whether the filter reads canonical or raw spellings of the
            # values it keeps.
            if kinds:
                result["data"] = normalizers.apply(result["data"], kinds, tld=result["tld_info"]["tld"])
            if exclude:
                result["data"] = placeholders.strip_placeholders(result["data"])
        return result


def whois(domain, exclude_placeholders=False, normalize=False):
    return VWhois().whois(domain, exclude_placeholders=exclude_placeholders, normalize=normalize)
