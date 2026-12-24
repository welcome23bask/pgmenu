## Status
SOLVED. 1412 bypassed permanently. Modded build logs in and survives relaunch.

## The fix
Swizzle `-[DCAppAttestService isSupported]` to return NO.
The app then takes the "App Attest unavailable" branch and reports
app_check_status = "unavailable", which the server accepts
(the official app reports the same).
No entitlement, no cert, no captured body needed.

Implementation: hookAttest() in PGMenu.m — dlopens DeviceCheck,
waits for the class, replaces isSupported with a block returning NO.

## Background (what was ruled out)
- App Attest entitlement can't be added by ESign; needs paid dev account.
- Rebuilding the /auth_v2 body -> 403 (identity) or 1403 (id_seed).
- Replaying a captured body -> 1403, id_seed is single-use.
- Token is never transmitted (body 544 bytes, token 966 chars).
- Server checks: device_id/hash/uniq_id triple (403), id_seed (1403),
  app_check_status denied:5 (1412), unavailable (accepted).

## Body format
Fields: u16 key_len(bytes), u16 val_len(bytes), then key+value chars.
Each char is a u16; plain = (low_byte + k8) & 0xFF, k8 varies per capture.

## Repo pipeline
- library.yml (ubuntu-latest, theos SDK): builds PGMenu.dylib
- final.yml (ubuntu-latest, lief + plistlib): builds final-N IPA
- Sign final-N in ESign with cert, NO library injection.

## Links
- Repo: https://github.com/welcome23bask/pgmenu
- Actions: https://github.com/welcome23bask/pgmenu/actions
- Releases: https://github.com/welcome23bask/pgmenu/releases
