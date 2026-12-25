# D46. The port runs one walk for each form of a result

Status: Decided. Amends D42.

The maintainers decided on 2026-11-15, with the switch of phase 4, that a
`Result` is built from one walk of the engine for each of its forms: the
description, the MIME type, the charset, the extensions and the Apple code.

D42 chose one walk that records every form, and a walk of its own for a form
where one walk fails to give the answer of libmagic. A walk for each form
gives the answer of libmagic for every form by its construction, because
libmagic itself runs once for each flag:

1. With a MIME, extension or Apple flag, libmagic stops at the first entry
   that carries the annotation. With no such flag, it goes on, and prints the
   descriptions of every continuation.
2. The detectors print another text for each flag: JSON prints
   "JSON text data" or "application/json", and the reader of Compound
   Documents reads other properties for each.
3. The text test runs the rules for text a second time, and the charset comes
   from the encoding that `file_buffer` found.

One walk that records every form would have to copy each of these paths at
once. `TestPortMatchesTheOracle` checks each form against the oracle, so the
walk for each form is proven.

The walks cost time. Measured on 2026-11-15 on linux/amd64, `Detect` took
74 µs for a Word document, 151 µs for a GIF image and 5.4 ms for UTF-8 text,
where one walk for the MIME type took 4 µs, 25 µs and 1.1 ms. A walk for the
extension or the Apple code goes through every rule when no rule names one.
Since 2026-12-25 the walks share what does not depend on the form. The five
walks then took a third of the time or less on the samples.

Each entry of `Matches` holds one line of the description that `WithAll`
prints. libmagic prints a MIME type, an extension or an Apple code only for a
match whose rule has one, so these lines do not always pair with the lines of
the description. A match after the first gets them only when each form has as
many lines as the description.
