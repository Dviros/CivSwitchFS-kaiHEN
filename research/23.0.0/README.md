# Switch 2 23.0.0: one CivSwitchFS acquisition

One owner's Switch 2 displayed firmware **23.0.0** in System Settings. With a
physical Switch 1 Civilization VII **1.0.0** cartridge and the CivSwitch
Remote JS Loader, one FS-only run returned `USER STORAGE ACCESS VERIFIED` and
retained the promoted `fspSrv` session. A later manual kaiHEN run reported
`HEN IS RUNNING`; the owner subsequently opened hbmenu and OunceShell using
Kirby. This is a single-console result, not a claim of general 23.0.0
compatibility.

## Reproduction artifacts

| File | Purpose |
| --- | --- |
| [fs-23.0.0-reservation-first.js](fs-23.0.0-reservation-first.js) | Exact 244,272-byte JS sent on the successful run; SHA-256 `4e38f1ed37084598159396179c5e1b5c730618ae05bbbb93024869edcbe12cc6` |
| [success-source.patch](success-source.patch) | Source diff against `slop` commit `c493222ec9b7cb7f8b02980140ad68b52ece6ecc` |
| [attempt-4-no-candidates.log](logs/attempt-4-no-candidates.log) | Default order: alias and snapshot passed, pointer scan found none |
| [attempt-5-path-rejects.log](logs/attempt-5-path-rejects.log) | Default order: alias step 1 rejected 8 path checks and 2 windows |
| [attempt-6-fs-success.log](logs/attempt-6-fs-success.log) | Reservation-first order: alias, pointer, address and User-content checks passed |
| [kaihen-manual-success.log](logs/kaihen-manual-success.log) | Later manual kaiHEN boot from the retained FS session |
| [ounceshell-ftp-root.txt](logs/ounceshell-ftp-root.txt) | Read-only SD root listing from the owner-opened OunceShell FTP server |

The log copies replace the console's private LAN address with
`<console-ip>`. The **redacted** success log SHA-256 is
`9e63e2b7cd2f3e0cc3cbd20d3c4369edbc95f9ce37548c9a8e1fcdfc80b1c838`.
No keys, firmware binaries, game dumps, or console serial are included.

## What changed

The patch caps the outer loop at **one complete attempt**, chooses the
existing reservation-first candidate allocation order immediately, and
forwards logs to the TCP client. It also prints canary, alias-rejection and
pointer-search summaries after their relevant race stages. It does **not**
alter the worker schedule, FS structure constants, acceptance checks, PID
promotion or cleanup logic.

To reproduce the built file from a disposable clone of this evidence branch
(with the pinned base commit in its history):

```sh
git show HEAD:research/23.0.0/success-source.patch > /tmp/cfs-23.0.0.patch
git checkout --detach c493222ec9b7cb7f8b02980140ad68b52ece6ecc
git apply /tmp/cfs-23.0.0.patch
npm ci
npm run check
npm run build
shasum -a 256 dist/core.js
```

The hash should match the JS file above. With the matching Civ7 loader
already showing `Awaiting payload ...:9026`, `node tools/send.mjs <console-ip>`
sends one attempt from that patched checkout. `tools/send.mjs` has no brick
confirmation prompt. Read [BRICK_RISKS.md](../../BRICK_RISKS.md) and the
final state line before ending the game or powering off.

## Evidence and limit

The successful log records: canary flip; seven alias-copy steps in eight
waves; memory candidates; `MEMORY ADDRESS VERIFIED`; and
`USER STORAGE ACCESS VERIFIED`. In [`src/core.js`](../../src/core.js), the
permission predicate requires PID promotion plus successful User-content
filesystem open and root listing. Temporary handles were closed and the
promoted `fspSrv` and candidate storage were retained.

The firmware version was confirmed by the owner on the console; this log
does not contain a firmware service query or a byte hash of the live `fs`
image. The result proves FS access for this session on the owner-reported
23.0.0 console. The separate kaiHEN log records RO and HEN process startup;
hbmenu and OunceShell on Kirby are owner-reported observations. A
[read-only FTP listing](logs/ounceshell-ftp-root.txt) captures OunceShell's
SD root after the owner opened its server. The owner reported that Mario
Kart World did not redirect in an earlier R-held test. The method does not
establish cold-boot
persistence or general 23.0.0 compatibility: the saved Civ7 loader survives
a reboot, while FS acquisition and HEN startup must run again afterward.

See the [saved-trigger follow-up](saved-trigger-follow-up.md) for the later
three-boot result and the measured candidate-cache readback failure.
