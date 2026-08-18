from vwhois._core.tld_modules.pattern5.hk import parse


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "26-09-2026", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


