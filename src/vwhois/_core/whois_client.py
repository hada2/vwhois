import logging
import re
import socket

from vwhois._core import tld_metadata
from vwhois._core.config import Config
from vwhois._core.result import new_result
from vwhois._core.utils import get_tld
from vwhois._core.whois_parser import WhoisParser

logger = logging.getLogger("vwhois.client")

# Network limits documented in docs/design.md.
MAX_WHOIS_REDIRECTS = 5  # five-hop redirect limit
WHOIS_SOCKET_TIMEOUT = 10  # seconds


def _apply_whois_exception(domain, whois_server):
    lower_domain = domain.lower()
    for suffix, override_server in Config.WHOIS_SERVER_OVERRIDES.items():
        if lower_domain.endswith(suffix):
            return override_server
    return whois_server


def _apply_domain_exception(domain, whois_server):
    if whois_server in Config.WHOIS_QUERY_SUFFIX_BY_SERVER:
        return f"{domain}{Config.WHOIS_QUERY_SUFFIX_BY_SERVER[whois_server]}"

    if whois_server in Config.WHOIS_QUERY_PREFIX_BY_SERVER:
        return f"{Config.WHOIS_QUERY_PREFIX_BY_SERVER[whois_server]}{domain}"

    tld = get_tld(domain)
    special = Config.WHOIS_QUERY_SPECIAL_CASES.get(tld)
    if special and whois_server in special["servers"]:
        return special["template"].format(domain=domain)

    return domain


class WhoisClient:
    def __init__(self):
        self.parser = WhoisParser()
        self.redirect_patterns = [re.compile(p) for p in Config.WHOIS_REDIRECT_PATTERNS]

    def _recv_all(self, sock, bufsize=4096):
        chunks = []
        sock.settimeout(WHOIS_SOCKET_TIMEOUT)

        while True:
            try:
                chunk = sock.recv(bufsize)
            except TimeoutError:
                break

            if not chunk:
                break
            chunks.append(chunk)

        return b"".join(chunks)

    def _decode_best_effort(self, data):
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            logger.debug("utf-8 decode failed; falling back to latin-1")
            return data.decode("latin-1", errors="replace")

    def _extract_redirect_server(self, whois_text):
        for pattern in self.redirect_patterns:
            match = pattern.search(whois_text)
            if match:
                host = match.group(1).strip()
                host = host.replace("whois://", "").strip().strip(".")
                return host or None
        return None

    def _resolve_whois_once(self, server, domain, use_domain_prefix=False):
        prefix = "domain " if use_domain_prefix else ""
        query = f"{prefix}{domain}\r\n"
        logger.debug("querying %s for %r", server, domain)

        try:
            with socket.create_connection((server, 43), timeout=WHOIS_SOCKET_TIMEOUT) as s:
                s.sendall(query.encode("utf-8", errors="ignore"))
                data = self._recv_all(s)

            raw = self._decode_best_effort(data)
            return {
                "server": server,
                "query": query.strip(),
                "raw": raw,
                "redirect_to": self._extract_redirect_server(raw),
                "error": None,
            }

        except TimeoutError as e:
            logger.warning("WHOIS query to %s timed out", server)
            return {
                "server": server,
                "query": query.strip(),
                "raw": "",
                "redirect_to": "",
                "error": {
                    "server": server,
                    "kind": "timeout",
                    "message": str(e),
                },
            }

        except (ConnectionRefusedError, socket.gaierror, OSError) as e:
            logger.warning("WHOIS query to %s failed: %s", server, e)
            return {
                "server": server,
                "query": query.strip(),
                "raw": "",
                "redirect_to": "",
                "error": {
                    "server": server,
                    "kind": "network_error",
                    "message": f"{e.__class__.__name__}: {e}",
                },
            }

    def _resolve_whois_chain(self, whois_server, domain):
        whois_raw = []
        whois_servers = []
        errors = []

        current_server = whois_server
        query_domain = _apply_domain_exception(domain, current_server)
        result = self._resolve_whois_once(current_server, query_domain)

        if result["error"]:
            errors.append(result["error"])
            return whois_raw, whois_servers, errors

        whois_raw.append(result["raw"])
        whois_servers.append(current_server)
        prev_server = current_server
        redirect_count = 0

        while (
            result["redirect_to"]
            and result["redirect_to"] != prev_server
            and not result["redirect_to"].startswith("http://")
        ):
            if redirect_count >= MAX_WHOIS_REDIRECTS:
                logger.warning("WHOIS redirect cap (%d hops) reached; stopping", MAX_WHOIS_REDIRECTS)
                break

            prev_server = result["redirect_to"]
            current_server = result["redirect_to"]
            query_domain = _apply_domain_exception(domain, current_server)
            result = self._resolve_whois_once(current_server, query_domain)

            if result["error"]:
                errors.append(result["error"])
                break

            whois_raw.append(result["raw"])
            whois_servers.append(current_server)
            redirect_count += 1

        return whois_raw, whois_servers, errors

    def whois(self, domain):
        tld = get_tld(domain)

        tld_info = tld_metadata.load()[tld]
        tld_type = tld_info["type"]
        whois_server = tld_info["whois_server"]
        rdap_server = tld_info.get("rdap_server")

        whois_server = _apply_whois_exception(domain, whois_server)

        result = new_result(tld, tld_type, whois_server, rdap_server)

        if not whois_server:
            result["data"] = {}
            return result

        whois_raw, whois_servers, errors = self._resolve_whois_chain(whois_server, domain)
        result["raw"]["whois"] = whois_raw
        result["raw"]["whois_servers"] = whois_servers
        result["raw"]["errors"] = errors

        final_server = whois_servers[-1] if whois_servers else None
        contact_cache = {}

        def contact_lookup(term, apply_conventions=True):
            """Run one further query against the server that answered.

            ``apply_conventions=False`` sends the term verbatim instead of
            through the server's prefix/suffix table. A registry can hold back
            part of its record behind that convention -- JPRS answers a `/e`
            query in English alone and the same query without it bilingually --
            so the module asks for both and merges them.
            """
            if not final_server or not term:
                return ""
            key = (term, apply_conventions)
            if key in contact_cache:
                return contact_cache[key]

            query_domain = _apply_domain_exception(term, final_server) if apply_conventions else term
            response = self._resolve_whois_once(final_server, query_domain)
            raw = response["raw"] or ""
            contact_cache[key] = raw
            # Recorded so a caller can keep what the module asked for. Without
            # this the second half of a .jp record exists only inside the parse:
            # the response is read once and dropped, so no store of the raw can
            # ever reparse into the same fields.
            result["raw"]["lookups"].append(
                {
                    "term": term,
                    "conventions": apply_conventions,
                    "server": final_server,
                    "raw": raw,
                }
            )
            return raw

        if not whois_raw:
            result["data"] = {}
            return result

        parsed, whois_index = self.parser.parse(
            tld,
            whois_raw,
            contact_lookup=contact_lookup,
        )

        result["data"] = parsed.dump()
        result["raw"]["whois_index"] = whois_index
        result["source"] = "whois"

        return result
