"""The one exception type every CLI command catches to print a clean error
and exit 2, instead of a raw traceback."""


class LicenseGuardError(Exception):
    """Raised for user-facing errors: bad context.yaml, malformed rules, scanner failures."""
