// FS image dump payload, second build: reads the FS process's code memory
// through kaiHEN RO's private ro:dmnt reader and streams it to a PC sink.
// tools/fsdump.mjs builds, sends and receives it.
//
// Lineage: src/fsdump.js of the first build, which was fired on 2026-11-24
// at 17:23 and stopped at "no process id below 64 goes with the FS process
// handle" (src/kaihen/fsdump2.mjs says why). The modes below are that
// build's. What changed is the order: the sink is opened first, and every
// line this payload or the chain logs is sent on it before it goes to the
// loader's log. That log reaches the PC through the loader's own socket and
// returned nothing for the whole of the first run: the only record of it is
// what was read off the console's screen.
//
// Two inputs come from the kaiHEN chain, and only that chain has them:
// FS's sm: session (for the ro:dmnt lookup) and a handle to the FS process.
// The chain lists both on globalThis.__KH_TRACKED (kaihen/state.mjs track()).
// src/kaihen.js closes the FS process handle when it finishes and retires
// the raw memory endpoint, so nothing sent after it can get that handle back
// on the same boot. That decides between the modes:
//
//   - A chain that kept the handle ran on this boot (this file in --chain
//     mode): dump.
//   - No launch on this boot yet, and __FSDUMP.chain is true: start kaiHEN
//     the way tools/kaihen.mjs does, keeping that one handle, then dump.
//   - Otherwise: say so and stop.
//
// This file imports the core runtime, kaihen/fsdump-handle.mjs and
// kaihen/fsdump2-sink.mjs (neither imports anything from the chain) and
// nothing else statically. Every other kaiHEN module is imported inside
// run(), after the handle retainer and the log mirror are on the core
// runtime object: each module takes closeHandle and log from that object
// when it is first evaluated, so all of them, src/kaihen.js included, see
// both, whichever of them makes the call.

import coreRuntime from "./core/runtime.mjs";
import {FS_PROCESS_LABEL, check, handleRetainer, trackedHandle}
    from "./kaihen/fsdump-handle.mjs";
import {createSink, logMirror} from "./kaihen/fsdump2-sink.mjs";

// The chain's one-launch-per-boot ledger (kaihen.js stageRecord), read
// without importing the chain.
function alreadyLaunched() {
    const stages = globalThis.__KH && globalThis.__KH.stages;
    return Boolean(stages && (stages.launch || stages.complete));
}

// src/kaihen.js runs unmodified, with one difference at its very end: the
// FS process handle stays open.
async function startKaihenKeepingFsProcess(options) {
    const log = (message) => coreRuntime.log(message);
    await log("FSD: no FS process handle yet; starting kaiHEN and keeping it");
    const retainer = handleRetainer(coreRuntime, FS_PROCESS_LABEL);
    coreRuntime.closeHandle = retainer.closeHandle;
    try {
        // What tools/kaihen.mjs sends before src/kaihen.js. The chain
        // replaces the manifest with the kaiHEN release's own file list
        // when the SD card has one (/kaihen/kaihen-civswitch.json).
        const state = await import("./kaihen/state.mjs");
        globalThis.__KH_MODE = "run";
        globalThis.__KH_SKIP = Array.isArray(options.skip) ?
            options.skip : ["dx", "probes"];
        globalThis.__KH_MANIFEST = globalThis.__KH_MANIFEST || state.SD_MANIFEST;
        const chain = await import("./kaihen.js");
        await chain.run();
    } catch (error) {
        // A failed chain releases every handle it opened. Put back the one
        // it could not, so the boot is left as the chain would have left it.
        const kept = retainer.kept();
        if (kept !== 0) {
            const result = Number(retainer.original(BigInt(kept))) >>> 0;
            if (result !== 0)
                await log("FSD: closing the kept FS process handle after the " +
                    "failed chain answered 0x" + result.toString(16));
        }
        throw error;
    } finally {
        coreRuntime.closeHandle = retainer.original;
    }
}

export async function run() {
    const options = globalThis.__FSDUMP || {};
    // Through the runtime object, so that the mirror is seen once it is on.
    const log = (message) => coreRuntime.log(message);
    let mirror = null;
    let sink = null;
    try {
        const port = Number(options.pcPort);
        check(typeof options.pcIp === "string" && Number.isInteger(port) &&
            port >= 1 && port <= 65535,
            "__FSDUMP.pcIp / pcPort are not set; " +
            "send this payload with tools/fsdump.mjs");
        const wantsChain = options.chain === true;

        // The sink first. Without a receiver there is nothing to start: a
        // chain launched now could not deliver its dump on this boot.
        const opened = createSink(options.pcIp, port);
        sink = opened.sink;
        check(sink !== null, opened.error);
        mirror = logMirror(coreRuntime, sink);
        await log("FSD: sink " + sink.peer + " connected; this log also goes there");
        // The first line was a probe of the sink as well as a greeting.
        check(sink.failure === null, sink.failure);

        if (wantsChain && !trackedHandle(FS_PROCESS_LABEL) && !alreadyLaunched())
            await startKaihenKeepingFsProcess(options);

        const processHandle = trackedHandle(FS_PROCESS_LABEL);
        if (!processHandle) {
            if (wantsChain && alreadyLaunched()) {
                await log("FSD: this boot already ran a kaiHEN launch, and that " +
                    "launch closed the FS process handle at its end.");
                await log("FSD: restart the game and send --chain again.");
            } else {
                await log("FSD: no FS process handle on this boot, nothing to dump.");
                await log("FSD: kaihen.js closes that handle when the chain ends, " +
                    "so a dump needs a chain");
                await log("FSD: started by tools/fsdump.mjs --chain on a boot that " +
                    "has not launched kaiHEN yet.");
            }
            return;
        }
        const fsdump = await import("./kaihen/fsdump2.mjs");
        await fsdump.dumpFsImage({
            sink, process: processHandle,
            frameBytes: options.frameBytes, dataWindow: options.dataWindow
        });
    } catch (error) {
        // Chain errors arrive as "KH: ...", this payload's own as "FSD: ...".
        const text = error && error.message ? error.message : String(error);
        await log("FSD: FAILED: " + text.replace(/^FSD: /, ""));
        if (error && error.stack)
            await log(String(error.stack).split("\n").slice(1, 4).join(" | "));
    } finally {
        if (mirror) mirror.restore();
        if (sink) sink.close();
    }
}
