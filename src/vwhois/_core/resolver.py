from vwhois._core import tld_metadata
from vwhois._core.rdap_client import RdapClient
from vwhois._core.utils import get_tld
from vwhois._core.whois_client import WhoisClient


class Resolver:
    """Route a domain to the WHOIS or RDAP path based on TLD metadata.

    A TLD with a configured WHOIS server uses WHOIS. A TLD with no WHOIS server
    but a configured RDAP base falls back to RDAP. TLDs with neither return the
    standard empty result via the WHOIS path. Server-specific overrides (e.g.
    ``.ac.uk``) only apply to TLDs that already have a WHOIS server, so they are
    resolved inside ``WhoisClient`` rather than affecting this routing.
    """

    def resolve(self, domain):
        meta = tld_metadata.load()[get_tld(domain)]
        if not meta["whois_server"] and meta.get("rdap_server"):
            return RdapClient().lookup(domain)
        return WhoisClient().whois(domain)
