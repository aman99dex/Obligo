# 4. Judge libraries and standalone programs differently

**Context.** Every Linux image contains GPL programs such as bash. Most companies ship such
images legally. The same licence on an npm dependency of a closed product they ship is a real
problem. Up to 0.5 both were a "warning", and an unmodified AGPL server next to a SaaS product
was a false critical.

**Decision.** A violation can say `applies_to: library` or `standalone`. OS packages and image
binaries are standalone. Everything that comes from a language's package manager is a library.

**Basis.** The FSF's position is that linking, static or dynamic, makes a combined work
([FAQ](https://www.gnu.org/licenses/gpl-faq.html#GPLStaticVsDynamic)), and that separate
programs on one medium do not
([FAQ](https://www.gnu.org/licenses/gpl-faq.html#MereAggregation)). AGPL section 13 binds those
who *modify* the program.

**Cost.** A command-line tool installed from npm and only ever executed is judged too strictly.
That is what waivers are for: a false alarm gets looked at, a missed violation does not. Not
everyone shares the FSF's view of dynamic linking either; a custom rule can override it.
