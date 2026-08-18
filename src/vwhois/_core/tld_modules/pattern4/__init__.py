"""Pattern 4 — multi-line sections.

The response groups fields into blocks or tables rather than one record per
line, so line splitting cannot address them. Each module exports regex-based
``field_matchers`` over the whole response, optionally with ``tuple_modes`` to
control how multi-group matches are flattened.
"""
