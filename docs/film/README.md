# Keyring films

## Product overview

[![Keyring, a self-hosted console for Azure Key Vault](overview.jpg)](https://films.middler.io/keyring-overview)

[Watch the overview](https://films.middler.io/keyring-overview) (52 seconds, 1080p at 60 fps, music only). Follow a merchant key from search to the comparison across dev, test and prod. The console shows where the key is missing and how to target just that environment. The film then shows an upcoming expiry and an audit entry for a secret change.

[Download the overview](keyring.mp4) for offline viewing. The overview uses fresh captures of the local demo at three times the display resolution. The camera, pointer, typing, highlights and rotating Keyring mark are animated. The form stays empty and the film submits no changes. The soundtrack comes directly from the original film. Both cuts share the [music credit and licence](#music-credit-and-licence) below.

### Render the overview

On a Mac with Metal, Xcode, Rust, Node.js and FFmpeg with libx264, run these commands from the repository root.

```sh
npx -y playwright@1.65.0 install chromium
scripts/film/render.sh
```

The [render script](../../scripts/film/render.sh) starts the synthetic demo on loopback, captures the console with Playwright, then closes the demo. It renders the [edit](../../scripts/film/main.swift) and [3D mark](../../scripts/film/studio.metal) off-screen and writes the web copy (`keyring.mp4`), the player poster (`cover.png`) and the README image (`overview.jpg`) here. The full-quality `keyring-overview.mp4` stays local. Keep `walkthrough.mp4` as the soundtrack source. Dates in the demo move with the clock. Check the framing after changes to the console layout.

## Original walkthrough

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
