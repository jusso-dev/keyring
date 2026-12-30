# The film

[![What Azure Key Vault should have been: play the film](cover.png)](https://films.middler.io/keyring)

[Play the film](https://films.middler.io/keyring) (52 seconds, with music and no speech; a copy is also in this repository as [keyring.mp4](keyring.mp4)). It shows searching across vaults, revealing and copying a secret with a 30-second timer to hide it and try to clear the clipboard, comparing `dev`, `test` and `prod` environments and opening the form to set values per environment, changing owners in bulk with a preview and a CSV of what was there before, tracking expiring items and opening one with its **Back to expiry** link, opening the certificate upload form with its name prefilled, viewing a key's details and public PEM, checking vault health, and reviewing Key Vault's audit log and Keyring's own activity with reasons and ticket references.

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

The film was assembled off-screen with [Bloodshot](https://github.com/anomalyco/bloodshot).

Keyring is not affiliated with Microsoft. Azure and Key Vault are trademarks of Microsoft.
