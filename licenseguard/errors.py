class LicenseGuardError(Exception):
    """Raised for user-facing errors: bad context.yaml, malformed rules, scanner failures."""
