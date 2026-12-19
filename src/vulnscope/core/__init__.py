"""Cross-cutting foundation: configuration, errors, ScopeGuard (target authorisation),
audit logging and the finding state machine.

Phase 1a. Every other module may import from core; core imports from none of them.
"""
