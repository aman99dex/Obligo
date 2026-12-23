# Obligo from zero

Each part starts in plain words and ends at the depth an interviewer may ask for. File names are
given so you can read the code next to it.

## 1. What a licence is

Code you did not write belongs to someone else. By default you may not copy it, change it or ship
it. An open source licence is the author saying "you may, if...". The "if" is what this project is
about.

There are three rough groups.

**Permissive** (MIT, Apache-2.0, BSD): keep the notice, do what you like.

**Copyleft** (GPL, LGPL, AGPL, MPL): if you pass the software on, you must pass on source code too.
They differ in how much source.

- MPL: the files you changed.
- LGPL: the library, not your program.
- GPL: the whole program the library is part of.
- AGPL: as GPL, and people who use your modified version over a network count as well.

**Source-available** (BSL, SSPL, RSALv2, SUL, Elastic): the source is public but some business uses
are forbidden, usually "do not sell our product as your own cloud service". Not open source by the
OSI's definition.

## 2. The problem

A usual scanner lists packages and licences and paints GPL red. But take one library under GPL-3.0:

- used on an internal server: nothing is owed. GPL obligations start when a copy leaves you.
- behind your website: still nothing. GPL-3.0 section 0 says that interaction over a network with no
  transfer of a copy is not conveying.
- inside a desktop app you sell with closed source: not allowed.

Same package, same licence, three answers. The missing input is the deployment. Obligo asks for it
once, in `context.yaml`, and evaluates licence, version and deployment together.

**Interview question: why not let the tool detect the deployment?** Because the facts that matter
(who pays, whether you compete with the vendor, whether you sell the database as a service) are
business facts. A Dockerfile does not contain them. Guessing would produce confident wrong answers.

## 3. The path of one scan

`obligo scan codebase .` does four things.

1. **Find packages** (`scanner/`). A lockfile is the file where a package manager writes down exactly
   which versions it chose. Obligo reads it as text.
2. **Find licences** (`scanner/registry.py`). Some lockfiles contain them. For the rest Obligo asks
   the registry, then deps.dev.
3. **Clean up the names** (`core/license_normalize.py`). "Apache 2", "ASL 2.0" and "The Apache
   Software License, Version 2.0" become `Apache-2.0`.
4. **Judge** (`core/evaluator.py`) and **report** (`reporter/`).

Images, servers and SBOM files change only step 1. An SBOM, software bill of materials, is just a
list of components in a standard format; CycloneDX and SPDX are the two formats.

## 4. Why no package manager is run

The easy way to list npm dependencies is to run npm. But `npm install` runs scripts from the packages
it installs, a `setup.py` is a program, and a `Gemfile` is Ruby code. A scanner pointed at an
unknown repository would execute that repository. Also, the answer would depend on what is
installed on the machine. So Obligo only parses files.

That is simple for most formats and hard for Maven. A `pom.xml` may take versions from a parent
POM, from that parent's parent, from `${properties}`, and from BOMs, which are POMs that contain
nothing but version tables. Then transitive dependencies are added, and if two versions of an
artifact meet, the one closer to the root wins ("nearest wins", not "newest wins").
`scanner/maven.py` implements that. The check that it is right was a comparison with Maven's own
output for a Spring Boot application: 158 artifacts, no differences.

**Interview question: what is an entity bomb?** XML lets a document define abbreviations, and an
abbreviation can contain ten copies of another. A few lines expand to gigabytes. Definitions need a
DTD, and no POM needs a DTD, so `parse_xml` refuses any document that has one, before building the
tree. That also stops external entities, which read local files.

## 5. Dev-only packages

A GPL linter that checks your code is not in your product. npm's lockfile marks such packages. Yarn's,
Cargo's and Bundler's do not, but they record who depends on whom. So Obligo starts at the runtime
dependencies named in the manifest, walks the graph, and marks what it did not reach
(`mark_dev_only`). If a runtime dependency cannot be found in the lockfile, it marks nothing: wrongly
calling something "dev" would hide a violation, wrongly calling it "shipped" only costs a look.

That asymmetry decides many details in this code base. A false alarm is annoying. A missed violation
is the failure of the whole tool.

## 6. Expressions: AND, OR, WITH

`MIT OR GPL-3.0` means you choose. `MIT AND Zlib` means both apply. `GPL-2.0 WITH
Classpath-exception-2.0` is GPL with one extra permission, here: linking is fine.

Expressions nest, so Obligo turns them into one fixed shape, an OR of ANDs (disjunctive normal
form). `(MIT OR Apache-2.0) AND BSD-3-Clause` becomes `MIT AND BSD-3-Clause` or `Apache-2.0 AND
BSD-3-Clause`. Judging is then two loops: a branch is as bad as its worst part, the package is as
bad as its best branch.

**Interview question: what can go wrong with normal forms?** They can explode: n ORs joined by AND
give 2^n branches. The parser limits depth and size and gives up with "unrecognised", which is
visible, not with a wrong answer.

**What about an unknown licence inside an OR?** If unknown counted as harmless, `GPL-3.0 OR <typo>`
would be clean. It counts as the worst case. That was a real bug.

## 7. Versions matter

Redis 7.2 is BSD. 7.4 is RSALv2 or SSPL. 8.0 adds AGPL as a third choice. Metadata in a Docker image
usually says nothing, since the program was compiled and copied in.

`license_history.yaml` has the answer for 17 products, produced by a script that reads the licence
file in every release tag. The tempting shortcut, one cut-over version per product, is wrong:
projects maintain several branches and relicensed them on the same day. Vault 1.13.13 is BSL and
1.14.8, a higher number, is MPL.

BSL adds time. Each release names a change date, about four years after release, on which it turns
into open source. So the right answer for the same version changes by calendar. The evaluator
takes `today` as a parameter, which keeps it testable.

## 8. Four kinds of "no answer"

- The package says it is unlicensed. Then nobody gave you permission. Serious.
- The registry answers but names no licence. It may be in a file. Obligo looks into npm and NuGet
  packages, and otherwise reports "unknown".
- The registry did not respond. Then we know nothing. Try again.
- There is a text nobody recognises. A person should read it.

An earlier version stored most of these as `None`, and cached it. The lesson is general: a cache of
failures turns a short outage into permanent wrong data. See
[ADR 5](docs/adr/0005-unknown-is-a-result.md).

## 9. Speed

A scan is mostly waiting for HTTP. 24 threads do the waiting in parallel; threads are enough, since
Python releases its global lock during network waits. Answers are cached for 90 days, because the
licence of a published version practically never changes. The cache file is written to a temporary
name and renamed, so two scans at once never read half a file.

## 10. Output formats

SARIF is what GitHub code scanning reads. The first version validated against the schema and GitHub
displayed nothing, because a result without a file location has nowhere to appear. CycloneDX has a
fixed list of accepted licence ids per version, so a licence newer than the format must be written as
a free name. Both were found by checking real output with real consumers, not by unit tests.

## 11. How we know it is right

`benchmark/` has 201 packages with licences assigned by reading the licence files. 120 are a random
draw and 81 were picked because they are difficult. Two numbers matter:

- **precision**: when the tool names a licence, how often is it right?
- **recall**: for how many packages does it name the right one?

A tool that answers only when certain has high precision and low recall. For compliance, "I do
not know" is acceptable and a wrong name is not, so the two are always shown together.

**Interview question: what is weak about this benchmark?** The person who wrote the rules also wrote
the verdict labels, so that part shows consistency with the licence texts as one person reads
them. The set is small: with 120 packages, a measured 97% could be 93% or 99%. And syft and Trivy
are built for installed trees and images; a lockfile-only comparison favours Obligo. The benchmark's README
says so.

## 12. Questions to be ready for

**Is dynamic linking to a GPL library really a violation?** The FSF says the combination is one work.
Others disagree and few courts have decided. Obligo follows the FSF, says so in the finding, and lets
a custom rule override it.

**Why is LGPL only informational?** Unmodified and replaceable, it is allowed in closed products. You
owe the library's source and notices, and with static linking a way to relink.

**Why MIT for Obligo itself?** It should be usable in any pipeline without anyone needing Obligo to
check it.

**What would you do with more time?** Read licence files in more kinds of packages. That is where most of
the remaining misses are. See [ROADMAP.md](ROADMAP.md).
