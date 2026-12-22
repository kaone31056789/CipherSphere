# CipherSphere

Register: product

## What it is

A public demo that locks text and files and hands back the key. For people deciding whether to trust the idea: they should understand it in one minute and have locked something real in two.

## Journeys

1. **Understand.** The home page shows the idea (two sheets, noise apart, readable together) and lets a visitor lock a sentence without starting a session.
2. **Start.** One click, no account, 30 minutes. An access code can be required.
3. **Lock.** Text or one file. Algorithm and own key are optional and tucked away.
4. **Save the key.** The result leads with the key. Leaving without saving it always asks first.
5. **Unlock.** The locked half and the key. Never ask which algorithm was used.
6. **Vault.** Locked files kept in the visitor's own browser, never with keys.

## Rules

- The server stores no text, files, keys, or visitor records. Do not add storage without revisiting every claim on the home page.
- Say plainly that keys pass through the server while a request runs. Never claim otherwise.
- Never imply that a lost key can be recovered.
- A wrong key and altered data give the same message, and release nothing.
- Never log submitted content, keys, or exception text that might carry them.
- CSPH v1 is the only envelope. Its version and algorithm are validated before decryption.
- No fake status or invented numbers. If the page states a fact, the code makes it true.
- Every limit has a message that says what to do next.
- Core forms work without JavaScript.

## Accessibility

WCAG 2.2 AA. One `h1` per page, labelled controls, visible focus, 44px targets, errors announced and tied to their field, no meaning by colour alone, reduced motion respected, and a visible switch to pause effects.
