"""Cross-repository pattern discovery (Phase 6): "does this known weakness appear elsewhere?"

* Targets come **only** from human-written scope manifests, through a ScopeGuard ``allow``. There
  is no internet-wide hunting, and this package cannot import ``organisations``, so a recognition
  score has no path into target selection.
* Only **curated** patterns are compiled into detectors.
* The output is ``candidate`` findings with a location and a pattern link. A candidate is a lead,
  never a verified vulnerability: evidence and a human verdict come later.
* The scanner (for example the Semgrep adapter from ``vulnscope.analysis``) is injected, because
  modules in the same layer do not import each other. Wire it at a higher layer.
"""
