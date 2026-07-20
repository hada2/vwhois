from vwhois._core import tld_metadata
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
    def whois(self, domain):
        _validate_domain(domain)
        return Resolver().resolve(domain)


def whois(domain):
    return VWhois().whois(domain)
