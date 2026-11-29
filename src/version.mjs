// CivSwitchFS-kaihen payload version.
//
// Bump this whenever the chain's SD contract changes (manifest shape,
// file list, staging protocol) or behavior a kaiHEN release must
// distinguish. kaiHEN releases declare which payload versions they
// support in /kaihen/kaihen-civswitch.json, keyed "v" + this number
// ({"latest_version": "v5", "support": {"v5": {...}},
// "skip_version_check": false}) — the chain reads that file at startup,
// refuses to run against a kaiHEN release that does not list its
// version, and prints an update notice after a successful run when
// latest_version is newer.
//
// v5: kaiHEN 20261128.1. The release moved to an sdcard/ tree, added
// /kaihen/lib (libounce, libstdc++, OunceVK + Linux-named GL libraries)
// and /kaihen/system.json, and changed every binary's size. Earlier
// payloads do not know those files and would run the release without
// the libraries hbmenu and OunceShell need.
export const PAYLOAD_VERSION = 5;
