# Keyring films

## Product overview

[![Keyring Home with inventory counts and an expiry chart](overview.jpg)](https://films.middler.io/keyring-overview)

[Watch the overview](https://films.middler.io/keyring-overview) (52 seconds, 1080p at 60 fps, music only). Start with the counts on [Home](../guides/01-getting-started.md) and search for `payments`. The merchant key appears in dev and test. [Environments](../guides/17-environments.md) shows it missing in prod. Leave the first two fields blank to set a value in prod alone. The film then shows a password [due to expire in the next seven days](../guides/08-expiry.md) and an [audit entry](../guides/11-audit.md) for a separate change to a database connection string.

[Download the overview](keyring.mp4) for offline viewing. Every screen, including the cover, comes from the local demo at `0cb221d`, captured at three times the display resolution. The filter row, each step of typing, the results and the expanded audit name are real browser states. The camera, pointer, caret, highlights and rotating Keyring mark are animated. No secret value is entered or shown. The form submits no changes. Both films use the same [edited recording of Young Trizzy by Arulo](#music-credit-and-licence).

### Render the overview

On a Mac with Metal, Xcode, Rust, Node.js and FFmpeg with libx264, run these commands from the repository root.

```sh
npx -y playwright@1.65.0 install chromium
scripts/film/render.sh
```

The [render script](../../scripts/film/render.sh) starts the synthetic demo on loopback, captures the console with Playwright, then closes the demo. It renders the [edit](../../scripts/film/main.swift) and [3D mark](../../scripts/film/studio.metal) off-screen and writes the web copy (`keyring.mp4`), the player poster (`cover.png`) and the README image (`overview.jpg`) here. The full-quality `keyring-overview.mp4` stays local. Keep `walkthrough.mp4` as the soundtrack source. Dates in the demo move with the clock. Check the framing after changes to the console layout.

## Original walkthrough

This earlier film shows the previous interface. Use the overview above to see the current layout.

[![Original Keyring walkthrough](walkthrough.png)](walkthrough.mp4)

[Download the original walkthrough](walkthrough.mp4) (52 seconds, music only). It shows searching across vaults, revealing and copying a secret with a 30-second timer to hide it and try to clear the clipboard, comparing `dev`, `test` and `prod` environments and opening the form to set values per environment, changing owners in bulk with a preview and a CSV of what was there before, tracking expiring items and opening one with its **Back to expiry** link, opening the certificate upload form with its name prefilled, viewing a key's details and public PEM, checking vault health, and reviewing Key Vault's audit log and Keyring's own activity with reasons and ticket references.

## What is real in it, and what is made up

| Part | What is real | What is made up |
| --- | --- | --- |
| The console screens | Real pages rendered off-screen from the running Keyring web console (the same local demo server used by `tests/screenshots.rs`), with Keyring's actual HTML, stylesheets and client-side behaviour. The film adds the pointer, camera movement, spotlights and cuts between frames; it is not a recording of a live Azure tenant | Every vault (`kv-payments-dev`, `kv-payments-test`, `kv-payments-prod`, `kv-identity-test`, `kv-platform-dev`), secret, certificate, key, person (such as `Alex Taylor`, `alex.taylor@demo.example`, `alexandra.taylor-whitfield@demo-enterprise.example`), ticket (`INC-20418`) and audit event is synthetic demo data served by local stand-in Azure endpoints. No real credentials, tenants, subscriptions or customers appear anywhere in the film |

## Music credit and licence

Music: [Young Trizzy](https://mixkit.co/free-stock-music/trap/) by Arulo (Mixkit track `#416`), shortened and rearranged to fit the cuts in this film.

**The MIT licence of this repository does not cover the music.** The soundtrack is used under the [Mixkit Stock Music Free License](https://mixkit.co/license/), which allows it to be used as part of this film, but does not allow the music to be redistributed, resold or reused on its own (for example, extracted as a standalone audio track or redistributed in a media library).

Keep this credit with the film if you share it:

```text
Music: Young Trizzy by Arulo (Mixkit #416)
https://mixkit.co/free-stock-music/trap/
Mixkit Stock Music Free License (https://mixkit.co/license/), shortened and rearranged
```

The original walkthrough was assembled off-screen with [Bloodshot](https://github.com/anomalyco/bloodshot).

Keyring is not affiliated with Microsoft. Azure and Key Vault are trademarks of Microsoft.
