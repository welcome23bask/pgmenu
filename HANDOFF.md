## Rule
- Warn at ~320k characters. At 400k, stop and tell the user to start a new chat.
- Keep this file current at every milestone.
- Always send whole files, never fragments or diffs.
- Always give steps as a numbered list, one action each, very simple.
- Always include a clickable link for any file, repo, or navigation step.
- "ok" = nothing done, "k" = step complete.
- One instruction at a time.

## Status
SOLVED. 1412 bypassed. Game reaches main menu on the modded build.

## How it works
Dylib hooks NSURLSession, catches the outbound /auth_v2 request, and replaces the body
with a captured official body. pgbody.hex is fetched from the repo at launch.

## Key finding
Server rejects when app_check_status is "denied:5" and hash/uniq_id are empty.
Official app reports app_check_status "unavailable" (accepted) with hash + uniq_id filled.
Replaying the official report verbatim passes.

## Body format
Sequence of fields: u16 key_byte_len, u16 val_byte_len, then key+value chars.
Each char is a u16 (high byte 0). Chars are shifted by a per-capture additive constant
(plain = low_byte + k; k differs every capture, server tolerates any consistent k).

## Repo pipeline
- library.yml (macos-15): builds PGMenu.dylib from PGMenu.m.
- final.yml (ubuntu-latest): pulls clean IPA + dylib, patches Info.plist with plistlib,
  copies dylib to Frameworks, adds LC_LOAD_DYLIB with LIEF, publishes final-N release.
- Sign final-N in ESign with cert, no library injection.

## Links
- Repo: https://github.com/welcome23bask/pgmenu
- Edit PGMenu.m: https://github.com/welcome23bask/pgmenu/edit/main/PGMenu.m
- Edit HANDOFF.md: https://github.com/welcome23bask/pgmenu/edit/main/HANDOFF.md
- Actions: https://github.com/welcome23bask/pgmenu/actions
- Releases: https://github.com/welcome23bask/pgmenu/releases

## Next
- Verify online match works.
- Optionally hide the green debug label.
- Keep pgbody.hex; recapture if the server ever starts rejecting again.
