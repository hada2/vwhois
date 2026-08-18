import datetime


def new_result(tld, tld_type, whois_server, rdap_server):
    """Build the base result dict shared by the WHOIS and RDAP paths.

    Single source of truth for the result schema documented in
    docs/design.md §2. Both ``WhoisClient`` and ``RdapClient`` start from this
    skeleton and fill in ``data``, ``source``, and the relevant ``raw``
    section. ``source`` records which protocol produced a response
    (``"whois"``, ``"rdap"``, or ``None`` when no response was obtained).
    """
    return {
        "tld_info": {
            "tld": tld,
            "tld_type": tld_type,
            "server": {
                "whois": whois_server,
                "rdap": rdap_server,
            },
        },
        "source": None,
        "data": None,
        "raw": {
            "whois": [],
            "whois_index": None,
            "whois_servers": [],
            # Queries a pattern 6 module asked for beyond the referral chain,
            # in the order it asked. Kept out of ``whois`` because that list is
            # the chain and ``whois_index`` indexes into it.
            "lookups": [],
            "rdap": {"url": None, "body": None},
            "errors": [],
        },
        "datetime": datetime.datetime.now().isoformat(),
    }
