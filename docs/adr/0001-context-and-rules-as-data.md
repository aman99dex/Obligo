# 1. Context as data, rules as YAML

**Context.** Whether BSL, SSPL, AGPL or GPL terms bite depends on facts about the deployment: who
runs it, who pays, whether it is modified. No scanner can read those from a repository.

**Decision.** The user states the facts once, in `context.yaml`, with a fixed schema. Rules are
YAML conditions over those fields. Conditions are only equality, membership and numeric
comparison: all keys of one condition must match, any condition of a rule may fire.

**Why not code or a policy language (Rego, CEL)?** The people who have to check a rule against a
licence text are not all programmers, and the rules never needed more than this. The one
addition so far is `applies_to` ([ADR 4](0004-library-or-program.md)).

**Cost.** One context per scan. A company with three products needs three files.
