import logging

from vwhois.api import VWhois, whois

# Diagnostics travel through the standard logging module. A NullHandler keeps
# the library silent until the caller attaches a handler (it also stops the
# logging lastResort from emitting WARNING+ records to stderr on its own).
logging.getLogger("vwhois").addHandler(logging.NullHandler())

__all__ = ["VWhois", "whois"]
