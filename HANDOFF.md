## Rule
- Warn at ~320k characters. At 400k, stop and tell the user to start a new chat.
- Keep this file current at every milestone.
- Always send whole files, never fragments or diffs.
- Always give steps as a numbered list, one action each, very simple.
- Always include a direct clickable link for any navigation step.
- "ok" = nothing done, "k" = step complete.
- One instruction at a time.

## Status
Diagnostic stage. No active patch. final.yml clean, metadata patch reverted.

## Links
- Repo: https://github.com/welcome23bask/pgmenu
- Edit this file: https://github.com/welcome23bask/pgmenu/edit/main/HANDOFF.md
- Working competitor build (26.17.2, VIP, App+ only): https://app.iosgods.com/store/appdetails/9385-pixel-gun-3d-online-shooter-ios-mod-ipa
- Its release topic, carries the "does not work with Sideloadly" note: https://iosgods.com/topic/226286-pixel-gun-3d-online-shooter-9-cheats-aimbot-26172/
- Older stale topic (23.6.1, "no longer working"): https://iosgods.com/topic/174463-pixel-gun-3d-online-shooter-v2361-16-cheats/

## Proven
- 1412 is app-level; server returns HTTP 200 even on failure.
- App Attest entitlement absent from profile; provider enum None; 0 calls on 7 getters and all C# slots.
- Token replay (966-char, device_check_app_attest) tested and dead. Do not rebuild it.
- No X-Firebase-AppCheck header, no App Check header, no token cookie.
- Body: UTF-16, per-capture constant offset, '_' fixed 0x47. Modded body leaves hash/uniq_id/apk_sig empty, status "unavailable".
- Competitor ships 26.17.2 working via App+ only, bypass separate from signing.

## Ruled out
Header-based App Check. ObjC hooks on FIRAppCheck/GACAppCheck. C# manager slots. Version/UA spoof. HTTP Catcher body rewrite. global-metadata.dat status literal.

## Plan
1. Read modded /auth_v2 response body.
2. Rewrite body via Proxyman script using a captured official body, verbatim, no re-encoding.
3. Only if promising: dylib NSURLSession hook doing the same swap.
Bail to App+ if neither moves 1412.

## Next step
Capture modded /auth_v2 response body.
