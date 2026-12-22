# Two sheets

Two printed patterns that mean nothing apart and reveal a message when lined up. This is visual cryptography, and it is the product: one sheet is the locked file, the other is the key.

## Colour

| Role | Light | Dark | Use |
|---|---|---|---|
| Paper | `#f7f9fc` | `#0a1130` | Ground, sheets |
| Ink | `#0c1433` | `#eef2ff` | Text, main buttons |
| Envelope blue | `#1b3cc4` | `#2446d8` | The locked half; the ground of the tools |
| Vermilion | `#ff4b1f` | `#ff4b1f` | The key, and what needs care: errors, warnings, hover |
| Night | `#0c1433` | `#0a1130` | The "how it works" scene |

Vermilion means "this is the key, look after it". Do not use it as general decoration. Text on vermilion is near-black (`#210700`), never white.

## Type

Familjen Grotesk for everything people read; Martian Mono only for keys and locked text. Both are self-hosted. Headings are bold, tight, and sentence case. No labels above headings.

## Shape

Full-width flat fields. Sheets have square corners and a soft offset shadow; buttons have 3px corners. No cards, glass, glows, or gradients.

## Motion

- `sheet.js` draws every pattern in one shader. Its values: sheet positions, `lock` (noise to message), `burst` (the tear), `rip` (the ring), `rest` (background dots).
- Big movement belongs to three moments: the home scenes, locking, and unlocking. It covers real waiting and never adds to it by more than a second.
- Everything else is 100 to 300 ms. Page changes print in as a growing halftone.
- With reduced motion or paused effects, everything lands on its end state at once.
- Patterns come from random numbers or record ids, never from a key.

## Writing

Plain and short: lock, unlock, key, locked file. Say what happened and what to do next. Never dramatise security.
