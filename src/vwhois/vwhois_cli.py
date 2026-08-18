import argparse
import json
import logging
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vwhois import VWhois
from vwhois._core.normalize import KINDS
from vwhois._core.reporter import Reporter


def _normalize_option(all_kinds, named_kinds):
    """Turn the two normalize flags into the library's ``normalize`` value.

    They are two rather than one optional-argument flag because ``domain`` is
    positional: an ``--normalize`` that may or may not take a value swallows
    the domain in ``vwhois --normalize example.com``, which is the form most
    callers will reach for first.

    Unknown kind names are not rejected here. The library raises for them, and
    leaving that in one place keeps the CLI from drifting from the API it
    wraps.
    """
    if named_kinds is not None:
        return {kind.strip() for kind in named_kinds.split(",") if kind.strip()}
    return bool(all_kinds)


def _render(reporter, domain, result):
    tld_info = result["tld_info"]
    source = result["source"] or "none"
    reporter.info(f"Whois result to `{domain}` (tld:.{tld_info['tld']}, type:{tld_info['tld_type']}, source:{source})")
    reporter.info(f"Execution time: {result['datetime']}")

    reporter.info("Whois parsed result")
    filtered = {k: v for k, v in result["data"].items() if v}
    reporter.formatted_info(filtered)

    raw = result["raw"]
    reporter.debug("Whois raw data")
    if result["source"] == "rdap" and raw["rdap"]["body"]:
        reporter.formatted_debug(raw["rdap"]["body"])
    elif raw["whois_index"] is not None and raw["whois"]:
        reporter.formatted_debug(raw["whois"][raw["whois_index"]])
    else:
        reporter.formatted_debug("None")


def _configure_logging(verbose, quiet):
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.ERROR
    else:
        level = logging.WARNING

    handler = logging.StreamHandler()  # stderr
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))

    lib_logger = logging.getLogger("vwhois")
    lib_logger.handlers = [handler]  # replace the NullHandler / any prior run's handler
    lib_logger.setLevel(level)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="vwhois - WHOIS lookup CLI",
        epilog=(
            "exit status:\n"
            "  0  response obtained via WHOIS or RDAP (including a 'no match' answer)\n"
            "  1  no response (network failure, or no WHOIS/RDAP server for the TLD)\n"
            "  2  usage error (invalid domain or unknown TLD)\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show raw response")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress informational output")
    parser.add_argument("--json", action="store_true", help="emit the result as JSON on stdout (pipe to jq to format)")
    parser.add_argument(
        "--exclude-placeholders",
        action="store_true",
        help="drop fields whose value only says withheld (REDACTED FOR PRIVACY, Data Protected, ...)",
    )
    normalize_group = parser.add_mutually_exclusive_group()
    normalize_group.add_argument(
        "--normalize",
        action="store_true",
        help=(
            "rewrite values into one spelling per concept: dates as ISO 8601, countries as "
            "ISO 3166-1 alpha-2, host names lower-cased, EPP status without its ICANN URL, "
            "DNSSEC as signed/unsigned. A value that cannot be read for certain is left as "
            "the registry wrote it"
        ),
    )
    normalize_group.add_argument(
        "--normalize-kinds",
        metavar="KINDS",
        help=f"as --normalize, but only the named kinds (comma-separated, from: {', '.join(sorted(KINDS))})",
    )
    parser.add_argument("domain", help="Domain name to query (e.g., example.com)")

    args = parser.parse_args(argv)

    reporter = Reporter(verbose=args.verbose, quiet=args.quiet)
    _configure_logging(args.verbose, args.quiet)

    try:
        result = VWhois().whois(
            args.domain,
            exclude_placeholders=args.exclude_placeholders,
            normalize=_normalize_option(args.normalize, args.normalize_kinds),
        )
    except (TypeError, ValueError) as exc:
        reporter.error(str(exc))
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        _render(reporter, args.domain, result)

    return 0 if result["source"] else 1


if __name__ == "__main__":
    sys.exit(main())
