import importlib
import inspect
import logging
import pkgutil
import re

from vwhois._core.tld_modules._shared import gtld_keys
from vwhois._core.whois_data import WhoisDataExt

logger = logging.getLogger("vwhois.parser")

_MODULES_PKG = "vwhois._core.tld_modules"

# The eight structural patterns a TLD's response can take, one directory each.
# Several patterns share an extraction mechanism -- what separates 1 from 2
# from 3 is which vocabulary a module declares, not how the parser reads the
# response -- so the pattern is the finer axis and the strategy is derived
# from it. Each package's docstring states what its pattern means.
_PATTERNS = tuple(f"pattern{n}" for n in range(1, 9))

_STRATEGY_BY_PATTERN = {
    "pattern1": "line_records",
    "pattern2": "line_records",
    "pattern3": "line_records",
    "pattern4": "regex_records",
    "pattern5": "procedural",
    "pattern6": "procedural",
    "pattern7": "unsupported",
    "pattern8": "unsupported",
}


def _build_pattern_map():
    mapping = {}
    for pattern in _PATTERNS:
        try:
            pkg = importlib.import_module(f"{_MODULES_PKG}.{pattern}")
        except ModuleNotFoundError:
            continue
        for info in pkgutil.iter_modules(pkg.__path__):
            if info.name.startswith("_"):
                continue  # shared manifests, not TLD leaves
            mapping[info.name] = pattern
    return mapping


# Built once from the tld_modules package layout (the single source of truth
# for which TLD uses which pattern).
_PATTERN_BY_TLD = _build_pattern_map()
_STRATEGY_BY_TLD = {tld: _STRATEGY_BY_PATTERN[pattern] for tld, pattern in _PATTERN_BY_TLD.items()}


def module_for(tld):
    """The TLD's parser module, or None when it has none.

    Module-level so that readers other than the dispatcher -- the value
    normalisers, the dev generators -- can consult a module's declarations
    without rebuilding the pattern scan.
    """
    pattern = _PATTERN_BY_TLD.get(tld)
    if pattern is None:
        return None
    return importlib.import_module(f"{_MODULES_PKG}.{pattern}.{tld}")


def _split_record(line):
    """Split a ``Key: Value`` line, ignoring the colon inside a ``scheme://``.

    Module-level so the dev generators can judge record keys exactly the way
    the parser does; a bare URL inside a sentence is not a record separator.
    """
    key, value = line.replace("://", "___ESCAPE_SCHEMA___").split(":", 1)
    return (
        key.replace("___ESCAPE_SCHEMA___", "://").strip(),
        value.replace("___ESCAPE_SCHEMA___", "://").strip(),
    )


class WhoisParser:
    def pattern_for_tld(self, tld):
        """The TLD's structural pattern, or None when it has no module.

        A TLD with no module is not pattern 1: pattern 1 means the shared
        vocabulary was checked and found sufficient, whereas these have not
        been examined. They are parsed as if they were, which is what the
        ``strategy_for_tld`` default records.
        """
        return _PATTERN_BY_TLD.get(tld)

    def strategy_for_tld(self, tld):
        return _STRATEGY_BY_TLD.get(tld, "line_records")

    def _split_record(self, line):
        return _split_record(line)

    def _extract_line_records(self, whois_text, multiline_keys=None):
        raw_lines = [line.rstrip() for line in whois_text.replace("\r", "").split("\n")]
        multiline_key_set = set(multiline_keys or [])
        records = []

        i = 0
        while i < len(raw_lines):
            line = raw_lines[i].strip()
            if not line:
                i += 1
                continue
            if line.replace("://", "").find(":") < 0:
                i += 1
                continue

            record_key, record_value = self._split_record(line)

            if record_key in multiline_key_set:
                parts = [record_value] if record_value else []
                j = i + 1
                while j < len(raw_lines):
                    continuation = raw_lines[j].strip()
                    if not continuation:
                        k = j + 1
                        while k < len(raw_lines) and not raw_lines[k].strip():
                            k += 1
                        if k >= len(raw_lines):
                            break
                        if raw_lines[k].strip().replace("://", "").find(":") >= 0:
                            break
                        j += 1
                        continue
                    if continuation.replace("://", "").find(":") >= 0:
                        break
                    parts.append(continuation)
                    j += 1
                record_value = ", ".join(parts)
                i = j - 1

            records.append((record_key, record_value))
            i += 1

        return records

    def _parse_line_records(self, whois_text, field_matchers, multiline_keys=None):
        whois_data = WhoisDataExt()
        records = self._extract_line_records(whois_text, multiline_keys=multiline_keys)

        for record_key, record_value in records:
            for field_name, raw_keys in field_matchers:
                if record_key in raw_keys:
                    if record_value and record_value not in getattr(whois_data, field_name):
                        getattr(whois_data, field_name).append(record_value)

        return whois_data

    def _with_fallback(self, parse_fn, whois_raw):
        """Parse the last response, walking back up the chain while it yields nothing.

        A referral chain normally ends at the authoritative answer, so the last
        response is the one to read. Where it does not, the answer can sit
        further back than one hop: .jp answers first and then appends "No whois
        server is known for this kind of object." once per contact handle, which
        left 37 captures parsing to nothing when only index -2 was tried. Walking
        the rest of the chain only revisits responses that yield nothing today --
        the first two indexes keep the result they have always returned.
        """
        parsed = parse_fn(whois_raw[-1])
        if parsed.size() > 1 or len(whois_raw) < 2:
            return parsed, -1

        logger.debug("last response yielded <=1 field; retrying with previous response (index -2)")
        fallback = parse_fn(whois_raw[-2])
        if fallback.size() > 1:
            return fallback, -2

        for index in range(-3, -len(whois_raw) - 1, -1):
            earlier = parse_fn(whois_raw[index])
            if earlier.size() > 1:
                logger.debug("response at index %d yielded %d fields; using it", index, earlier.size())
                return earlier, index

        return fallback, -2

    def _parse_regex_records(self, whois_text, field_matchers, tuple_modes):
        whois_data = WhoisDataExt()
        text = whois_text.replace("\r", "")

        for field_name, regex_list in field_matchers:
            for regex in regex_list:
                matches = re.findall(regex, text)
                if not matches:
                    continue

                normalized = []
                for match in matches:
                    if isinstance(match, tuple):
                        if tuple_modes.get(field_name) == "extend":
                            for part in match:
                                part = str(part).strip()
                                if part:
                                    normalized.append(part)
                        else:
                            normalized.append(match[0])
                    else:
                        normalized.append(match)

                value = [line.strip() for item in normalized for line in str(item).split("\n") if line.strip()]

                if value:
                    setattr(whois_data, field_name, value)
                    break

        return whois_data

    def parse(self, tld, whois_raw, contact_lookup=None):
        strategy = self.strategy_for_tld(tld)
        if strategy == "line_records":
            return self._parse_line_strategy(tld, whois_raw)
        if strategy == "regex_records":
            return self._parse_regex_strategy(tld, whois_raw)
        if strategy == "procedural":
            return self._parse_procedural_strategy(tld, whois_raw, contact_lookup)
        # unsupported: no meaningful data
        return WhoisDataExt(), None

    def _module_for(self, tld):
        """Import a TLD's module from whichever pattern directory holds it."""
        pattern = _PATTERN_BY_TLD[tld]
        return importlib.import_module(f"{_MODULES_PKG}.{pattern}.{tld}")

    def _parse_line_strategy(self, tld, whois_raw):
        try:
            module = self._module_for(tld)
            field_matchers = module.field_matchers
            multiline_keys = set(getattr(module, "multiline_keys", ()))
        except KeyError:
            # gTLD default vocabulary for TLDs without a dedicated module.
            logger.debug("no dedicated module for .%s; using gtld_keys default", tld)
            field_matchers = gtld_keys.field_matchers
            multiline_keys = set()
        return self._with_fallback(
            lambda text: self._parse_line_records(text, field_matchers, multiline_keys=multiline_keys),
            whois_raw,
        )

    def _parse_regex_strategy(self, tld, whois_raw):
        module = self._module_for(tld)
        field_matchers = module.field_matchers
        tuple_modes = getattr(module, "tuple_modes", {})
        return self._with_fallback(
            lambda text: self._parse_regex_records(text, field_matchers, tuple_modes),
            whois_raw,
        )

    def _parse_procedural_strategy(self, tld, whois_raw, contact_lookup):
        module = self._module_for(tld)
        if "contact_lookup" in inspect.signature(module.parse).parameters:
            return self._with_fallback(
                lambda text: module.parse(text, contact_lookup=contact_lookup),
                whois_raw,
            )
        return module.parse(whois_raw[-1]), -1
