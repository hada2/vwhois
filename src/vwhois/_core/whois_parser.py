import importlib
import inspect
import logging
import pkgutil
import re

from vwhois._core.tld_modules._shared import gtld_keys
from vwhois._core.whois_data import WhoisDataExt

logger = logging.getLogger("vwhois.parser")

_MODULES_PKG = "vwhois._core.tld_modules"
_STRATEGIES = ("line_records", "regex_records", "procedural", "unsupported")


def _build_strategy_map():
    mapping = {}
    for strategy in _STRATEGIES:
        try:
            pkg = importlib.import_module(f"{_MODULES_PKG}.{strategy}")
        except ModuleNotFoundError:
            continue
        for info in pkgutil.iter_modules(pkg.__path__):
            if info.name.startswith("_"):
                continue  # shared manifests (e.g. _verified_default), not TLD leaves
            mapping[info.name] = strategy
    return mapping


# Built once from the tld_modules package layout (the single source of truth
# for which TLD uses which parsing strategy).
_STRATEGY_BY_TLD = _build_strategy_map()


class WhoisParser:
    def strategy_for_tld(self, tld):
        return _STRATEGY_BY_TLD.get(tld, "line_records")

    def _split_record(self, line):
        key, value = line.replace("://", "___ESCAPE_SCHEMA___").split(":", 1)
        return (
            key.replace("___ESCAPE_SCHEMA___", "://").strip(),
            value.replace("___ESCAPE_SCHEMA___", "://").strip(),
        )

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
        parsed = parse_fn(whois_raw[-1])
        if parsed.size() <= 1 and len(whois_raw) >= 2:
            logger.debug("last response yielded <=1 field; retrying with previous response (index -2)")
            return parse_fn(whois_raw[-2]), -2
        return parsed, -1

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

    def _parse_line_strategy(self, tld, whois_raw):
        try:
            module = importlib.import_module(f"{_MODULES_PKG}.line_records.{tld}")
            field_matchers = module.field_matchers
            multiline_keys = set(getattr(module, "multiline_keys", ()))
        except ModuleNotFoundError:
            # gTLD default vocabulary for TLDs without a dedicated module.
            logger.debug("no dedicated line_records module for .%s; using gtld_keys default", tld)
            field_matchers = gtld_keys.field_matchers
            multiline_keys = set()
        return self._with_fallback(
            lambda text: self._parse_line_records(text, field_matchers, multiline_keys=multiline_keys),
            whois_raw,
        )

    def _parse_regex_strategy(self, tld, whois_raw):
        module = importlib.import_module(f"{_MODULES_PKG}.regex_records.{tld}")
        field_matchers = module.field_matchers
        tuple_modes = getattr(module, "tuple_modes", {})
        return self._with_fallback(
            lambda text: self._parse_regex_records(text, field_matchers, tuple_modes),
            whois_raw,
        )

    def _parse_procedural_strategy(self, tld, whois_raw, contact_lookup):
        module = importlib.import_module(f"{_MODULES_PKG}.procedural.{tld}")
        if "contact_lookup" in inspect.signature(module.parse).parameters:
            return self._with_fallback(
                lambda text: module.parse(text, contact_lookup=contact_lookup),
                whois_raw,
            )
        return module.parse(whois_raw[-1]), -1
