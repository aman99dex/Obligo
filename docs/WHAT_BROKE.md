# What broke

Bugs found by running 0.5.1 on 17 real repositories and several real images, and by checking its
output against the real tools. The unit tests were green through all of them. All are fixed in
0.6.0, each with a regression test unless noted.

## Wrong answers

**A rate limit became "no licence", for ever.** The registry client returned `None` both for "this
package declares nothing" and for a timeout or HTTP 429, and the caller cached it with no expiry.
One bad minute on a network marked packages as unlicensed on every later scan. Now a failure is an
exception, is reported, is not cached, and cached answers expire.

**Every image with a missing licence field reported critical "no licence".** syft leaves the field
empty for most compiled binaries. "The scanner did not see one" was treated like "the author
granted none". The first is now `unknown`. Only a package that says it is unlicensed is the second.

**SSPL fired on everyone using MongoDB.** The rule triggered on any network use. SSPL section 13 is
about offering the program itself as a service, and MongoDB's FAQ says so. The rule had been written
from the licence's reputation rather than its text.

**AGPL fired on unmodified servers.** Section 13 starts with "if you modify the Program". Running
stock Grafana next to a closed product triggered a critical. See [ADR 4](adr/0004-library-or-program.md).

**A GPL library in a closed, distributed product was only a warning**, the same as bash in a base
image. See the same ADR. The Classpath exception was dropped during normalization at the same time,
so making GPL critical without fixing that would have flagged half of Jakarta EE.

**Name globs caught other people's packages.** `n8n-*` matched community packages and
`*/hashicorp/consul/*` matched the MPL-licensed API client. Names are now exact, and versions decide.

**`MIT OR GPL-3.0` could choose the wrong side.** With an unknown licence in one branch, the
unknown branch was considered harmless and chosen. Unknown now ranks as the worst case.

**PEP 639 was ignored.** Packages that moved to `License-Expression` looked unlicensed: 32 of 79
in Flask's lockfile and 46 of 77 in Poetry's.

**`MIT/Apache-2.0`, the old Cargo spelling, was not recognised**, nor were most compound expressions.

**The Business Source License was called `BSL-1.1`.** SPDX's id is `BUSL-1.1`; `BSL-1.0` is the harmless
Boost licence. The wrong id went into every CycloneDX file. Found by scanning Terraform's image and
comparing with a label.

**Running Grafana unmodified was critical.** Its binary contains AGPL Go modules, and every module
found in an image counted as a library of *your* product. The benchmark's image check missed it because
it only compared the short name `grafana`. Go records the main module in each binary, so modules inside
a published program are now treated as part of that program.

## Silence that looked like success

**spring-petclinic scanned clean.** There was no Java support and nothing said so. The same held for
.NET and Go projects when the helper tool was not installed. A manifest with nothing resolvable next
to it is now a warning.

**The HTML report said CLEAN while listing scan warnings.**

**SARIF results had no location**, so GitHub code scanning accepted the upload and displayed
nothing. Valid against the schema, useless in practice. Each result now points at a lockfile.

## Crashes

**UnicodeEncodeError on Windows** for axios, babel, yarn and n8n: files were written in the console's
code page. Continuous integration only ran on Linux and macOS. Windows is in the matrix now.

**pnpm lockfiles with two YAML documents** (Vue core) and **Berry's yarn.lock** (parsed as v1).

**One malformed test fixture aborted the scan of the whole repository** (Babel keeps broken
`package.json` files on purpose).

## Security

**Internal package names were sent to public registries.** Workspace and private-registry packages
went through the same lookup as public ones. They are now recognised from the lockfile and skipped.

**The GitHub Action pasted inputs into a shell script** with `${{ }}`, so an input value could run
commands. They are passed as environment variables.

**Package names could inject terminal markup** into the report.

## Bugs in the new code, before release

**An MPL file was classified as AGPL** by the history generator, because MPL 2.0 names the AGPL in
its list of secondary licences and the check for AGPL ran first. Found because Terraform 1.5 came
out as AGPL.

**A MongoDB branch called `r3.6.8` shadowed the tag `r3.6.8`** on GitHub's raw file server, giving
the branch's licence. The generator now asks for `refs/tags/`. (No test: the generator needs the network.)

**CycloneDX output was invalid for new licences.** CycloneDX 1.5 fixes the list of SPDX ids it
accepts, and `Unicode-3.0` is younger. Found by validating real scans against the official schema.
Such ids are now written as a name.

**The benchmark had a wrong label.** Elasticsearch 7.10.2 was labelled Apache-2.0. The licence file
says only the `-oss` builds are; Obligo had it right. The correction is marked in the data.
