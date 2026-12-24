# 2. Parse lockfiles, never run a package manager

**Context.** Up to 0.5 Obligo called seven tools (license-checker, pip-licenses, go-licenses,
cargo-license, license_finder, dotnet-project-licenses, composer) and fell back to lockfiles when
one was missing.

**Problems.** The result depended on which tools a machine had. Several run project code, which
is unacceptable for a scanner pointed at a repository someone else wrote. pip-licenses reported
whatever interpreter was active. Two of the seven were never verified against real output. An
ecosystem whose tool was missing could produce an empty, clean-looking report.

**Decision.** Read lockfiles, or installed metadata lying next to them (`node_modules`, `.venv`,
`obj/project.assets.json`), as plain files. Take missing licences from registries. Delete the
tool wrappers.

**Consequences.** Same answer on every machine, no code from the repository runs, and a scan is
mostly registry lookups that can run in parallel. The price: unlocked ranges are not resolved,
only reported, and Maven needed its own implementation of POM inheritance and mediation. That
was checked against `mvn dependency:list` on spring-petclinic: 158 of 158 artifacts, with equal
versions and test scope.
