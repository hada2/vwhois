from vwhois._core.tld_modules.pattern5.il import parse


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "22-11-2022", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


