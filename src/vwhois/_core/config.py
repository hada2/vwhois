class Config:
    """Runtime WHOIS rules.

    Hosts the static lookup tables consulted by `WhoisClient` to handle
    registry-specific quirks (server overrides, query prefix/suffix
    conventions, multi-arg templates) and the regex set used to detect
    redirect chains. No instance state — accessed as `Config.X`.
    """

    WHOIS_SERVER_OVERRIDES = {
        ".ac.uk": "whois.ja.net",
    }

    WHOIS_QUERY_SUFFIX_BY_SERVER = {
        "whois.jprs.jp": "/e",
    }

    WHOIS_QUERY_PREFIX_BY_SERVER = {
        "whois.verisign-grs.com": "=",  # Avoid partial matches
    }

    WHOIS_QUERY_SPECIAL_CASES = {
        "de": {
            "servers": {"whois.denic.de", "de.whois-servers.net"},
            "template": "-T dn,ace {domain}",  # regional specific format
        },
        "dk": {
            "servers": {"whois.punktum.dk"},
            "template": "--show-handles {domain}",
        },
    }

    WHOIS_REDIRECT_PATTERNS = [
        r"(?im)^\s*Registrar\s+WHOIS\s+Server:\s*(\S+)\s*$",  # "Registrar WHOIS Server: whois.gmo.jp"
        r"(?im)^\s*Whois\s+Server:\s*(\S+)\s*$",  # "Whois Server: whois.markmonitor.com"
        r"(?im)^\s*ReferralServer:\s*whois://([^\s:/]+)(?::\d+)?\s*$",  # "ReferralServer: whois://whois.name.com:43"
    ]
