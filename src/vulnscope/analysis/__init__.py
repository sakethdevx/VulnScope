"""Static-analysis integration (Phase 5a): a common finding model and adapters for Semgrep,
OSV-Scanner, Gitleaks and Trivy.

Every run is checked by ScopeGuard (a required constructor argument) and audited. Analysers read
files of an already-cloned, authorised repository; nothing is built or executed. The external
tools are not Python dependencies: install them with Homebrew when you first run them
(``brew install semgrep osv-scanner gitleaks trivy``). Their output parsers are tested against
fixtures in each tool's documented JSON format.
"""
