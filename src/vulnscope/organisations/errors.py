"""Errors raised while loading or validating organisation records."""

from vulnscope.core.errors import VulnScopeError


class RecordError(VulnScopeError):
    """An organisation record is malformed or breaks a schema rule. Carries every problem found."""

    def __init__(self, source: str, problems: list[str]) -> None:
        self.source = source
        self.problems = problems
        super().__init__(f"{source}: " + "; ".join(problems))
