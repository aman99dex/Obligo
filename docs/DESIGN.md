# Design

```text
 scanner/            core/license_normalize     core/evaluator            reporter/
 files, syft, ssh -> raw text to SPDX-style ids -> rules x context x      -> terminal, html, json,
 to an SBOM          in OR-of-ANDs form            licence history           cyclonedx, sarif
```

Every scan command builds an `SBOM` (packages plus warnings) and hands it to the same code in
`cli.py`. Only the first step differs.

| Path | Job |
|---|---|
| `scanner/codebase.py` | finds lockfiles, decides which project each belongs to, collects warnings |
| `scanner/lockfiles.py` | one small parser per format: `Path -> list[LockedPackage]` |
| `scanner/maven.py` | effective POM: parents, properties, `dependencyManagement`, BOMs, transitive mediation |
| `scanner/registry.py` | licence lookups, retries, cache, and the only XML parser (refuses DTDs) |
| `scanner/docker_image.py`, `sbom_file.py`, `remote.py`, `process_list.py` | the other inputs |
| `core/license_normalize.py` | free text to canonical ids |
| `license_db/history.py` + `license_history.yaml` | which licence a given release of a relicensed product carries |
| `license_db/loader.py` + `rules/*.yaml` | rules and the condition language |
| `core/evaluator.py` | findings |
| `limitations.py` | the list behind `docs/LIMITATIONS.md` and every report footer |

## Decisions worth knowing before changing something

- [Static lockfile parsing instead of package managers](adr/0002-static-lockfiles.md)
- [Licence history comes from release tags](adr/0003-licence-history-from-tags.md)
- [Libraries and standalone programs are judged differently](adr/0004-library-or-program.md)
- [Not knowing is a result of its own](adr/0005-unknown-is-a-result.md)
- [Context as data, rules as YAML](adr/0001-context-and-rules-as-data.md)

## How one package is judged

1. If the product and version are in the licence history, that answer replaces both the declared
   licence and any name-based rule. A BSL release past its change date becomes the open source
   licence it converts to.
2. Otherwise the declared text is normalized to an OR of ANDs: `(MIT OR GPL-3.0) AND Zlib` is
   `MIT AND Zlib` or `GPL-3.0 AND Zlib`.
3. Each AND branch is as bad as its worst part, a part nobody knows counting as critical. The
   mildest branch is chosen, because the user may choose. Findings from the others stay visible
   as `info`.
4. A rule's conditions are matched against the context, adjusted per package: development
   dependencies are judged as internal use, and `modified_packages` decides what is modified.

## Severities

`critical`: not allowed as deployed. `warning`: an obligation to meet or a question to settle.
`unknown`: the licence could not be determined. `info`: worth knowing. A package that states it
is unlicensed (npm's `UNLICENSED`, for one) is not "unknown": nobody gave permission to use it, so
it has its own rule.

## Adding an ecosystem

Add the name to `Package.ecosystem`, a parser to `LOCKFILES`, a lookup to `registry._LOOKUPS` or
`_DEPS_DEV_SYSTEMS`, and a purl type. Then compare the package list with what the real tool
prints for a real project. Every parser here that was written from documentation alone was wrong
somewhere (see [WHAT_BROKE.md](WHAT_BROKE.md)).
