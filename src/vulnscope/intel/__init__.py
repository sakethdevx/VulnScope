"""Advisory intelligence (Phase 2): a normalised ``Advisory`` model, source normalisers (OSV, GHSA,
NVD, CWE catalogue), alias-based de-duplication and a polite HTTP client.

Collectors talk to public advisory APIs only, never to scan targets; the HTTP client enforces a
fixed host allowlist. Persistence goes through ``vulnscope.storage`` (see ``intel.store``).
"""
