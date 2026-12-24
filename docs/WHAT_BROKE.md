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

## Found by a review of the finished code

A second reviewer went through the new code before release and tried to make it say "clean" wrongly.
The suite had 345 tests, all green. Every bug here now has a test that fails on the code as it was.

**A `requirements.txt` could scan clean while hiding most of its packages.** `-r other.txt`, git and
URL requirements, and files saved as UTF-16 by PowerShell were skipped without a word, even with
`--strict`. The parser kept lines matching `name==version` and dropped the rest. *Why the tests missed
it:* they fed the parser lines it was written for, and asserted what it found, never what it left out.
All parsers now report each line they do not understand.

**Shipped GPL packages were filed as development tools.** npm's `devOptional` means "dev *or* optional",
and was read as dev only. `requirements-docker.txt` and `requirements-latest.txt` matched an
unanchored pattern for "doc" and "test". *Why missed:* neither rule had a test.

**Private package names still went to public registries**, after the fix described above, for uv and PDM
git sources, private indexes of pip, Pipenv and uv, and private NuGet feeds. The documentation said
"never". *Why missed:* the end-to-end test covered npm, where the leak had first been seen. It is now
a table over all formats, and the documentation says where Obligo cannot know.

**Pre-releases got the licence of the release they lead to.** Redis 8.0-rc1 came out with the AGPL option
that only 8.0.0 has, and Terraform 1.6.0-alpha20230719 as BUSL although it is MPL. *Why missed:* the
generator ignored pre-release tags, so nothing in the data contradicted the answer.

**Sentry 23.11.1 to 24.2.0 were called FSL-1.1** (they are FSL-1.0), and no FSL release ever became
Apache-2.0, which each does two years after its date. *Why missed:* the generator recognised "Functional
Source License" by title, and the conversion was only modelled for the BSL.

**One registry's outage was cached for 90 days.** With deps.dev down, npm's vague "SEE LICENSE IN ..."
was stored as the final answer. A login page received instead of a POM was stored too. *Why missed:*
the tests let every registry fail at once, never one of two.

**MIT plus "no commercial use" was MIT**, and so was the JSON licence ("Good, not Evil"). Texts were
recognised by their opening words. They are now compared as a whole. *Why missed:* the test texts were
abbreviated, so they could only test the opening.

**`MIT OR AGPL-3.0 OR something unknown` became AGPL-3.0**, a false critical. A shortcut for one real package
matched too much.

**A GPL library from Conan or CocoaPods in an SBOM was only a warning**, because packages of unknown type
were treated as separate programs. *Why missed:* the SBOM fixtures only had supported types.

**Warnings got lost on the way up:** a Maven dependency missing from Central took its own dependencies with
it, `scan k8s` dropped the warnings of each image, and a cluster with no pods passed `--strict`.

**A package name could move the cursor or issue a GitHub Actions command** (`::stop-commands::`). Escaping
the markup of the output library, described above, does not cover this.

### And by a check of those fixes

**A scanned project could make Windows log in to someone else's server.** `-r //host/share/x` was refused
for being outside the directory, but only after `Path.resolve()` had asked the server about it, which sends
the user's NTLM credentials. Maven's `<relativePath>`, a policy's `rules_dir` and symlinks did the same.
*Why missed:* the test asserted that the file was not read, not that nobody had asked for it. The new test
records every path handed to the operating system.

**MIT with a rider in Chinese was still MIT.** The comparison dropped every letter outside a-z before
hashing. *Why missed:* the test for riders only had English ones.

**The exact comparison was too exact**, and refused 12 of 104 real npm licence files for a heading or for
"copyright owner" in place of "copyright holder". Now 3 are refused, 2 of them because they contain more text.

**No BUSL pre-release ever converted**, so CockroachDB 22.1.0-beta.1 stayed restricted while 22.1.0 was
Apache-2.0. Pre-releases now carry the change date from their own licence file.
