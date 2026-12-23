## Rule
- Warn at ~320k characters. At 400k, stop and tell the user to start a new chat.
- Keep this file current at every milestone.
- Always send whole files, never fragments or diffs.
- Always give steps as a numbered list, one action each, very simple.
- Always include a clickable link for any file, repo, or navigation step.
- "ok" = nothing done, "k" = step complete.
- One instruction at a time.

## Status
Dylib stage. NSURLSession hook written, not yet built/tested.

## Links
- Repo: https://github.com/welcome23bask/pgmenu
- Edit PGMenu.m: https://github.com/welcome23bask/pgmenu/edit/main/PGMenu.m
- Edit HANDOFF.md: https://github.com/welcome23bask/pgmenu/edit/main/HANDOFF.md
- Competitor build (26.17.2, VIP, App+ only): https://app.iosgods.com/store/appdetails/9385-pixel-gun-3d-online-shooter-ios-mod-ipa
- Its topic, "does not work with Sideloadly": https://iosgods.com/topic/226286-pixel-gun-3d-online-shooter-9-cheats-aimbot-26172/
- iOSGods custom entitlements feature: https://iosgods.com/topic/91821-the-custom-install-feature-on-the-iosgods-app-app/

## Proven
- 1412 response body decodes to: status fail, error_app_check_invalid, error_code 1412, req_id 0.
- Official response: status ok, token, bundles, app_check_version.
- Token is never transmitted: body is 544 bytes, token is 966 chars. Server trusts the self-reported report.
- Body: UTF-16, per-capture constant shift, '_' fixed 0x47. Structure is length-prefixed fields.
- Modded report: status unavailable, empty hash/uniq_id/apk_sig. Official fills them (hash 72 chars).
- Request is POST https://server-v2.pixelgun3dserver.com/auth_v2/ with Content-Type application/json.
- iOSGods works via App+ because App+ gives a device-specific cert and their installer injects entitlements.

## Ruled out
- App Check header (none sent). ObjC hooks on FIRAppCheck/GACAppCheck. C# manager slots.
- Version/UA spoof. Token replay (never transmitted).
- HTTP Catcher rewrite (never fires). Shadowrocket scripts (MITM works, script rule never applies to the game).
- global-metadata.dat status literal.

## Plan
Replace the outbound /auth_v2 body with the captured official body, verbatim.
Dylib hooks NSURLSession, logs body hex, fetches pgbody.hex from repo, swaps body and Content-Length.

## Next step
Build PGMenu.m, install modded build, launch, tap green label when it shows hex 1, commit the hex to pgbody.hex.
