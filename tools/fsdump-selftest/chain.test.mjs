// --chain mode of the FS dump payload (src/fsdump2.js and src/fsdump3.js): the chain's FS process
// handle stays open, the chain's own log reaches the sink, and nothing else
// changes.
//
// The real chain (src/kaihen.js, in the real payload) is carried to its
// handle bookkeeping and into its failure path, which is as far as the fake
// console goes without emulating FS: that shows the close calls the real
// chain makes go through the entry's retainer. For the end of a SUCCESSFUL
// chain, stub-chain.mjs stands in: it does what the real chain does around
// that one handle.
// Nothing here talks to a console.
import assert from "node:assert/strict";
import {runConsole, verifySink, verifyBytes, dumpFrames, sinkLog, STUB_CHAIN, STUB_CHAIN3,
    buildWithChainStub, FS_BASE} from "./fake-console.mjs";
import {createSuite} from "./suite.mjs";

const FS_PROCESS = 0x5151, LEAK_A = 0x4242, LEAK_B = 0x4343;
const TEXT = 0x20000, RODATA = 0x8000, WINDOW = 0x10000;
const fsd = (h) => h.lines.filter((l) => l.startsWith("FSD:"));
const kh = (h) => h.lines.filter((l) => l.startsWith("KH: "));
// Arrays and objects made inside the payload's context have that realm's
// prototypes; compare them by value.
const plain = (value) => value === undefined ? undefined : JSON.parse(JSON.stringify(value));

// What the main CivSwitchFS payload leaves for the chain (createContext's
// four fields). The endpoint snapshot is empty on purpose: the chain's
// first stage checks it before any IPC, and stops there.
const AFTER_MAIN_PAYLOAD = (anchor) => ({
    domainSession: {handle: 0x6161, rootObj: 1}, candidateHandle: 0x6666,
    endpoint: {}, domainLayout: {rootVptr: Number(anchor)}
});

// A boot on which the chain finds handles an earlier run left. There is no
// FS process handle among them: on a boot that has not launched, the chain
// has not exported it yet.
function bootWithLeftovers(options = {}) {
    const prelude = {};
    return runConsole({
        fsdump: {chain: true, ...options.fsdump},
        fsKaihen: AFTER_MAIN_PAYLOAD(FS_BASE + 0x20000n + 0x1d60n),
        tracked: [{handle: LEAK_A, label: "sdcard"}, {handle: LEAK_B, label: "notifier"}],
        extraHandles: [[LEAK_A, "session"], [LEAK_B, "session"], [0x6666, "session"]],
        // memset and whatever else the chain asks of the game: "done".
        callRop: () => 0n,
        extra: options.extra,
        kh: options.kh,
        // When the chain starts: remember what the entry set up for it, drop
        // the manifest so the chain skips its SD precheck (the fake console
        // has no SD card), and put an exported FS process handle on the
        // tracked list, standing in for the chain's fs-process stage, so
        // that its cleanup has one to close.
        onLog: async (message, sandbox) => {
            if (!message.startsWith("KH: === kaiHEN start")) return;
            prelude.mode = sandbox.__KH_MODE;
            prelude.skip = plain(sandbox.__KH_SKIP);
            prelude.manifest = Object.keys(sandbox.__KH_MANIFEST || {});
            sandbox.__KH_MANIFEST = null;
            sandbox.__KH_TRACKED.push({handle: FS_PROCESS, label: "export-FS process"});
        },
        entry: options.entry
    }).then((h) => ({h, prelude}));
}

// Both builds carry the real chain (the first case and the two after the
// control), and both end the same way on a boot that will not launch (the
// last three). The end of a chain that succeeds is a stand-in's: stub-chain.mjs
// stands for the second build (cases 4 and 5, and their lines are pinned
// here), stub-chain3.mjs for the third, in gap.test.mjs.
const BUILDS = ["src/fsdump2.js", "src/fsdump3.js"];
const STUBBED = [["src/fsdump2.js", STUB_CHAIN], ["src/fsdump3.js", STUB_CHAIN3]];

export async function run() {
    const suite = createSuite("--chain mode");
    await buildWithChainStub();
    await buildWithChainStub({entry: "src/fsdump3.js", stub: "stub-chain3.mjs", key: STUB_CHAIN3});

    // 1. The real chain, started by the dump entry. It closes the handles an
    //    earlier run left, in reverse order; the FS process handle is the
    //    one it cannot close. When the chain then fails, the entry puts that
    //    handle back where the chain would have left it: closed.
    for (const entry of BUILDS)
        await suite.test("real chain: its closes go through the retainer; a failed chain gets its cleanup (" + entry + ")", async () => {
            const {h, prelude} = await bootWithLeftovers({entry});
            // what tools/kaihen.mjs sends before the chain, set by the entry
            assert.equal(prelude.mode, "run");
            assert.deepEqual(prelude.skip, ["dx", "probes"], "the launcher's default skip list");
            assert.deepEqual(prelude.manifest,
                ["bootstrap", "ro", "hen", "game", "hbmenu", "programs"], "the built-in file list");
            assert(kh(h).some((l) => l === "KH: reclaimed 3/3 leaked handles from a failed run"),
                h.lines.join("\n"));
            assert(kh(h).some((l) => l.startsWith("KH: FAILED at stage 'endpoint': KH: retained endpoint snapshot is missing")),
                h.lines.join("\n"));
            // The list is walked in reverse: the FS process handle first, and
            // held back; then LEAK_B, LEAK_A. The FS process handle is closed
            // once, by the entry, after the chain.
            assert.deepEqual(h.closed, [LEAK_B, LEAK_A, FS_PROCESS], h.lines.join("\n"));
            assert.equal(h.stats.closes, 3);
            assert(h.lines.includes("FSD: no FS process handle yet; starting kaiHEN and keeping it"));
            assert.equal(fsd(h).filter((l) => l.startsWith("FSD: FAILED: ")).length, 1);
            assert(fsd(h).includes("FSD: FAILED: KH: retained endpoint snapshot is missing from fsKaihen"),
                h.lines.join("\n"));
            assert(!fsd(h).some((l) => /DUMP COMPLETE/.test(l)));
            // no dump was started: nothing asked of RO
            assert.equal(h.stats.roRequests, 0);
            assert.equal(h.socketsOpen, 0);
            assert.equal(h.handles.has(FS_PROCESS), false, "closed after the failed chain");
            // the chain's own bookkeeping ran as usual
            assert.equal(h.after.tracked, null, "a failed chain clears the tracked list");
            assert.equal(h.after.hasCoreApi, false, "the core API object is removed again");
            assert.equal(h.after.kh.stages.launch, undefined);
            // The sink was opened before the chain, and carries the whole log:
            // the entry's lines and the chain's alike, in the loader's order.
            assert.equal(h.sinkPeer, "10.1.2.3:39390");
            assert.deepEqual(sinkLog(h), h.lines, "the sink's log is the loader's log, line for line");
            assert.deepEqual(dumpFrames(h), [], "and no dump frame: the chain failed");
            console.log("     " + h.lines.join("\n     "));
        });

    // 1b. The chain's own lines go through the entry's wrapper on the
    //     runtime's log, which is where the third build's hook sits. With
    //     the real kaihen.js, on a boot whose ledger already says the
    //     bootstrap stage is done, the chain's first line fires the hook.
    //     The hook finds no FS process handle yet, says so, and the chain
    //     goes on to fail where it failed above. The second build has no
    //     hook, and says nothing of the kind.
    for (const entry of BUILDS)
        await suite.test("real chain: its log is the entry's wrapper (" + entry + ")", async () => {
            const {h} = await bootWithLeftovers({entry, kh: {stages: {bootstrap: {proof: {}}}, log: []}});
            const lines = h.lines;
            const first = lines.indexOf("KH: === kaiHEN start for CivSwitchFS (ported by ave) ===");
            assert(first > 0, lines.join("\n"));
            const warnings = lines.filter((l) => l.startsWith("FSD: WARNING: the block RO refuses"));
            if (entry === "src/fsdump2.js") {
                assert.deepEqual(warnings, [], "the second build has no hook");
            } else {
                assert.deepEqual(warnings, ["FSD: WARNING: the block RO refuses was not read through " +
                    "the chain's endpoint: no FS process handle is open on this boot"], lines.join("\n"));
                // said in the wrapper, before the line went on to the log
                assert(lines.indexOf(warnings[0]) < first, lines.join("\n"));
            }
            // the hook stood down after one attempt: the chain's later lines
            // are only logged, and the run ended as in case 1.
            assert(kh(h).some((l) => l.startsWith("KH: FAILED at stage 'endpoint': ")));
            assert.equal(fsd(h).filter((l) => l.startsWith("FSD: FAILED: ")).length, 1);
            assert.equal(h.stats.smRequests + h.stats.pmRequests + h.stats.roRequests, 0,
                "the hook asked nothing of sm, PM or RO: it stopped at its first check");
            assert.equal(h.socketsOpen, 0);
        });

    // 2. The control: the same boot, the plain chain payload (what
    //    tools/kaihen.mjs sends). It closes the FS process handle itself.
    await suite.test("control: the plain chain payload closes the FS process handle", async () => {
        const {h} = await bootWithLeftovers({entry: "src/kaihen.js", extra: {__KH_MODE: "run"}});
        // The list is walked in reverse: FS process handle, LEAK_B, LEAK_A.
        assert.deepEqual(h.closed, [FS_PROCESS, LEAK_B, LEAK_A]);
        assert.equal(h.lines.some((l) => l.startsWith("FSD:")), false, "no dump entry in this payload");
        assert.equal(h.error, null, "a failed chain is the chain's own to report:\n" + h.error);
    });

    // 3. A manifest the launcher already sent is kept, not replaced.
    for (const entry of BUILDS)
        await suite.test("an existing __KH_MANIFEST from the launcher is kept (" + entry + ")", async () => {
            const {h, prelude} = await bootWithLeftovers({entry, extra: {__KH_MANIFEST: {ro: {path: "/kaihen/bin/ro/main", size: 1}}}});
            assert.deepEqual(prelude.manifest, ["ro"]);
        });
    for (const entry of BUILDS)
        await suite.test("an explicit skip list reaches the chain (" + entry + ")", async () => {
            const {h} = await bootWithLeftovers({entry, fsdump: {skip: ["dx"]}});
            assert.deepEqual(plain(h.after.khSkip), ["dx"]);
        });

    // 4. The end of a successful chain (stub-chain.mjs): the handle the
    //    chain closes at its end is still open afterwards, and the dump
    //    runs with it.
    await suite.test("chain succeeds: the FS process handle stays open and the dump runs", async () => {
        const h = await runConsole({entry: STUB_CHAIN, fsdump: {chain: true},
            tracked: [{handle: 0x5252, label: "export-FS sm session"}, {handle: 0x5353, label: "pm:shell"}],
            extra: {__STUB_MODE: "ok"}});
        assert.equal(h.error, null);
        assert.equal(h.sandbox.__STUB.ran, true, "the chain ran");
        // The chain module captured the retainer, not the original.
        assert.equal(h.sandbox.__STUB.captured, "live");
        assert(h.handles.has(FS_PROCESS), "still open after the chain");
        assert(!h.closed.includes(FS_PROCESS), "closed: " + h.closed);
        const kept = plain(h.after.tracked.filter((item) => item.label === "export-FS process"));
        assert.deepEqual(kept, [{handle: FS_PROCESS, label: "export-FS process"}]);
        assert(h.after.kh.stages.complete, "the chain recorded its completion");
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        assert(h.lines.includes("FSD: no FS process handle yet; starting kaiHEN and keeping it"));
        assert(fsd(h).some((l) => /^FSD: DUMP COMPLETE/.test(l)), h.lines.join("\n"));
        // and the retainer and the mirror are gone again: the dump closed its
        // own session for real
        assert.equal(h.stats.closes, 1, "the ro:dmnt session");
        assert.equal(h.socketsOpen, 0);
        assert.equal(h.after.hasCoreApi, false);
        // The chain's own line went through the mirror: it is on the sink,
        // between the entry's lines, where the loader's log has it.
        const place = h.lines.indexOf("KH: stub chain: one line for the sink");
        assert(place > h.lines.indexOf("FSD: no FS process handle yet; starting kaiHEN and keeping it"),
            h.lines.join("\n"));
        assert.deepEqual(sinkLog(h), h.lines, "the sink's log is the loader's log, line for line");
        console.log("     " + fsd(h).concat(["KH: stub chain: one line for the sink"]).join("\n     "));
    });

    // 5. The chain fails after it exported the handle: the entry closes it.
    await suite.test("chain fails after exporting the handle: the entry closes it, no dump", async () => {
        const h = await runConsole({entry: STUB_CHAIN, fsdump: {chain: true},
            tracked: [{handle: 0x5252, label: "export-FS sm session"}], extra: {__STUB_MODE: "fail"}});
        assert.deepEqual(h.closed, [FS_PROCESS]);
        assert.equal(h.handles.has(FS_PROCESS), false);
        assert(fsd(h).includes("FSD: FAILED: KH: stub chain failed on purpose"), h.lines.join("\n"));
        assert.deepEqual(dumpFrames(h), [], "no dump frame");
        assert.equal(h.stats.roRequests, 0);
        assert.equal(h.socketsOpen, 0);
        assert.deepEqual(sinkLog(h), h.lines);
    });

    // 6. A boot that already launched: no second chain, and it says why.
    for (const [entry, built] of STUBBED)
        await suite.test("already launched on this boot: no second chain (" + entry + ")", async () => {
            const h = await runConsole({entry: built, fsdump: {chain: true},
                tracked: [{handle: 0x5252, label: "export-FS sm session"}],
                kh: {stages: {launch: {proof: {}}}, log: []}});
            assert.equal(h.sandbox.__STUB, undefined, "the chain did not run");
            assert.deepEqual(fsd(h), [
                "FSD: sink 10.1.2.3:39390 connected; this log also goes there",
                "FSD: this boot already ran a kaiHEN launch, and that launch closed the FS process handle at its end.",
                "FSD: restart the game and send --chain again."]);
            assert.equal(h.stats.pmRequests + h.stats.roRequests, 0, "nothing is asked of PM or RO");
            assert.equal(h.socketsOpen, 0);
        });

    // 7. A boot whose --chain run already kept the handle: --chain again
    //    only dumps.
    for (const [entry, built] of STUBBED)
        await suite.test("handle already kept on this boot: --chain only dumps (" + entry + ")", async () => {
            const h = await runConsole({entry: built, fsdump: {chain: true}, extra: {__STUB_MODE: "ok"}});
            assert.equal(h.sandbox.__STUB, undefined, "the chain did not run again");
            const {files} = verifySink(h);
            assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        });

    // 8. A sink that is there and then stops: nothing is started. A chain
    //    launched now could not deliver a dump on this boot.
    for (const [entry, built] of STUBBED)
        await suite.test("the sink stops at once: the run stops before the chain is started (" + entry + ")", async () => {
            const h = await runConsole({entry: built, fsdump: {chain: true}, stalledSink: true,
                tracked: [{handle: 0x5252, label: "export-FS sm session"}]});
            assert.equal(h.sandbox.__STUB, undefined, "the chain did not run");
            assert.equal(fsd(h).filter((l) => l.startsWith("FSD: FAILED: ")).length, 1);
            assert(fsd(h).includes("FSD: FAILED: the sink stopped taking log lines: sink send failed: 0"),
                h.lines.join("\n"));
            assert.equal(h.socketsOpen, 0);
            assert.equal(h.stats.pmRequests + h.stats.roRequests + h.stats.dispatcher, 0);
            assert.equal(h.after.hasCoreApi, false);
        });

    return suite.summary();
}
