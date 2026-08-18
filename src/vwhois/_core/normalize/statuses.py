"""EPP domain status without the ICANN URL that follows it.

The gTLD RDDS profile has registries print each status as the code and a link
explaining it -- ``clientTransferProhibited
https://icann.org/epp#clientTransferProhibited``. The link says nothing the
code does not, and registries disagree about how to write it (``icann.org``,
``www.icann.org``, ``http`` or ``https``), so a caller matching on status has
to strip it before comparing. 78% of the corpus values carry one.

Only the URL goes. The code itself is left exactly as printed, including its
case: ``ACTIVE``, ``Active`` and ``active`` stay three values, because
folding them would mean deciding that a registry's own vocabulary is the EPP
one under a different spelling, and that is a judgement this module does not
make.
"""

import re

# The trailing link, and only when a code precedes it: a value that is *only*
# a URL is not a status with a link, and dropping it would empty the field.
_TRAILING_URL = re.compile(r"^(?P<code>\S+)\s+https?://\S+$")


def normalize(value):
    """The status code without its explanatory URL, or the value unchanged."""
    match = _TRAILING_URL.match(value.strip())
    return match.group("code") if match else value
