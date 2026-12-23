# 3. Licence history comes from release tags

**Context.** Redis, Elasticsearch, MongoDB, Terraform, Vault and others changed licence at some
version. "Redis is RSALv2/SSPL" is wrong for 7.2 and incomplete for 8.0.

**Options.** (a) A cut-over version per product, from the announcement. (b) deps.dev or another
aggregator. (c) The licence file in each release's git tag.

**Decision.** (c). `scripts/license_history.py` lists the tags, fetches each tag's licence file,
classifies it and compresses the result into ranges, each with its source URL.

**Why.** Cut-over versions are wrong wherever a licence was changed on several branches: Vault
1.13.13 is BSL while the higher 1.14.8 is MPL, and MongoDB 3.6.9 is SSPL while the later-numbered
4.0.0 is AGPL. deps.dev reported consul 1.17.0 as MIT; its tag says BSL.

**Details.** BSL change dates are read from the same file, per release. A version newer than the
last one checked gets the latest range's licence but no change date, since none was read. The
table has to be regenerated to learn about a new change.
