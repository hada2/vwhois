import pprint
import textwrap

from rich.console import Console

# stdout carries result data; stderr carries diagnostics (progress, warnings).
# Redirecting stdout therefore yields clean result data with no diagnostic noise.
console = Console()
err_console = Console(stderr=True)


class Reporter:
    def __init__(self, verbose=False, quiet=False):
        self.verbose = verbose
        self.quiet = quiet

    def debug(self, message):
        if self.verbose:
            err_console.print(
                "{}[DEBUG]{} {}".format("[bold sea_green1]", "[/bold sea_green1]", message), highlight=False
            )

    def info(self, message):
        if not self.quiet:
            err_console.print("{}[INFO]{} {}".format("[bold blue]", "[/bold blue]", message), highlight=False)

    def important(self, message):
        if not self.quiet:
            err_console.print("{}[IMPORTANT]{} {}".format("[bold green]", "[/bold green]", message), highlight=False)

    def warning(self, message):
        if not self.quiet:
            err_console.print("{}[WARN]{} {}".format("[bold orange3]", "[/bold orange3]", message), highlight=False)

    def error(self, message):
        if not self.quiet:
            err_console.print("{}[ERROR]{} {}".format("[bold red]", "[/bold red]", message), highlight=False)

    def _formatted(self, message, maxnum, prefix, gate):
        if not gate:
            return
        if maxnum > 0 and isinstance(message, list) and len(message) > maxnum:
            message = message[:maxnum] + ["..."]
        text = textwrap.indent(pprint.pformat(message, indent=2, width=80), prefix)
        console.print(text, markup=False, highlight=False)

    def formatted_debug(self, message, maxnum=0, prefix=" + "):
        self._formatted(message, maxnum, prefix, gate=self.verbose)

    def formatted_info(self, message, maxnum=0, prefix=" + "):
        self._formatted(message, maxnum, prefix, gate=not self.quiet)

    def formatted_important(self, message, maxnum=0, prefix=" + "):
        self._formatted(message, maxnum, prefix, gate=not self.quiet)

    def formatted_warning(self, message, maxnum=0, prefix=" + "):
        self._formatted(message, maxnum, prefix, gate=not self.quiet)

    def formatted_error(self, message, maxnum=0, prefix=" + "):
        self._formatted(message, maxnum, prefix, gate=not self.quiet)
