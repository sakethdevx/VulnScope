"""Domain errors. Every refusal in the safety core is one of these, never a bare ``Exception``."""


class VulnScopeError(Exception):
    """Base class for all VulnScope domain errors."""


class ConfigurationError(VulnScopeError):
    """Settings or a configuration file are invalid."""


class ManifestError(VulnScopeError):
    """A scope manifest (or other YAML input) is malformed or internally inconsistent."""


class ScopeViolation(VulnScopeError):
    """An operation was refused because the target or action is outside an authorisation."""


class AuthorisationExpired(ScopeViolation):
    """The manifest or the policy verification it relies on is past its limit."""


class EvidenceRequired(VulnScopeError):
    """A state change needs evidence that was not supplied."""


class HumanApprovalRequired(VulnScopeError):
    """A state change needs a human actor; an automated or AI actor attempted it."""


class InvalidTransition(VulnScopeError):
    """A finding was asked to move along an edge the lifecycle does not have."""


class FetchError(VulnScopeError):
    """A public-API fetch failed (after retries) or returned something unusable."""


class HostNotAllowed(ScopeViolation):
    """The HTTP client refused a host that is not on its fixed allowlist of advisory sources."""
