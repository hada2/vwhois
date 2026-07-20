import json
import logging
import urllib.error
import urllib.request
from urllib.parse import urlparse

from vwhois._core import rdap_parser, tld_metadata
from vwhois._core.result import new_result
from vwhois._core.utils import get_tld

logger = logging.getLogger("vwhois.rdap")

# Mirror the WHOIS socket timeout (docs/design.md §3).
RDAP_HTTP_TIMEOUT = 10  # seconds
_ACCEPT = "application/rdap+json"
_USER_AGENT = "vwhois"


class RdapClient:
    def lookup(self, domain):
        tld = get_tld(domain)
        meta = tld_metadata.load()[tld]
        rdap_server = meta.get("rdap_server")

        result = new_result(tld, meta["type"], meta["whois_server"], rdap_server)

        if not rdap_server:
            result["data"] = {}
            return result

        # RFC 9082: a domain lookup is GET <base>/domain/<fqdn>.
        url = rdap_server.rstrip("/") + "/domain/" + domain
        result["raw"]["rdap"]["url"] = url

        response = self._fetch(url)
        if response["error"]:
            result["raw"]["errors"].append(response["error"])
            result["data"] = {}
            return result

        result["raw"]["rdap"]["body"] = response["body"]

        if response["not_found"]:
            # A definitive "no such domain" (HTTP 404), analogous to a WHOIS
            # "no match": a response was obtained, but there is no data.
            result["data"] = {}
            result["source"] = "rdap"
            return result

        try:
            payload = json.loads(response["body"])
        except json.JSONDecodeError as exc:
            result["raw"]["errors"].append(
                {
                    "server": urlparse(url).netloc,
                    "kind": "parse_error",
                    "message": f"invalid RDAP JSON: {exc}",
                }
            )
            result["data"] = {}
            return result

        result["data"] = rdap_parser.parse(payload).dump()
        result["source"] = "rdap"
        return result

    def _fetch(self, url):
        request = urllib.request.Request(
            url,
            headers={"Accept": _ACCEPT, "User-Agent": _USER_AGENT},
        )
        host = urlparse(url).netloc
        logger.debug("querying RDAP %s", url)

        try:
            with urllib.request.urlopen(request, timeout=RDAP_HTTP_TIMEOUT) as response:
                body = response.read().decode("utf-8", errors="replace")
            return {"body": body, "not_found": False, "error": None}

        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                body = exc.read().decode("utf-8", errors="replace")
                return {"body": body, "not_found": True, "error": None}
            logger.warning("RDAP query to %s failed: HTTP %s", host, exc.code)
            return {
                "body": None,
                "not_found": False,
                "error": {"server": host, "kind": "http_error", "message": f"HTTP {exc.code}: {exc.reason}"},
            }

        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning("RDAP query to %s failed: %s", host, exc)
            return {
                "body": None,
                "not_found": False,
                "error": {"server": host, "kind": "network_error", "message": f"{exc.__class__.__name__}: {exc}"},
            }
