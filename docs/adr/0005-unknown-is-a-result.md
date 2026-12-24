# 5. Not knowing is a result of its own

**Context.** A lookup can end in a licence, in "this package declares none", or in "could not
ask". Up to 0.5 the last two were the same, and both were cached for ever: one rate-limited scan
made every later scan report those packages as unlicensed.

**Decision.** Keep them apart. `None` means the registry answered and names no licence.
`LookupFailed` is an exception, produces a scan warning and is never cached. Text nobody can map
to a licence is `UNRECOGNIZED-LICENSE`, severity `unknown`, with the original text in the report.
A report says "clean" only if there are no findings and no warnings.

Silence is not treated as "all rights reserved" either, because the licence may be in a file or
repository Obligo did not see. Only a package that says it is unlicensed gets that finding.

**Consequences.** More rows to look at, on purpose. `--strict` turns any incompleteness into a
failing build. In an OR, an unknown option is never chosen as the mild one.
