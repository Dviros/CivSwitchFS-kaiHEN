// FS image dump payload, third build: reads the FS process's code memory
// through kaiHEN RO's private ro:dmnt reader, streams it to a PC sink, and
// has the one block RO refuses read through the chain's own endpoint.
// tools/fsdump.mjs builds, sends and receives it.
//
// Lineage: src/fsdump2.js of the second build, fired on 2026-11-24 at 18:57
// (fsdumps/20261124-185708) and left as it was fired. What that build does
// is here unchanged; its header follows this paragraph. What is added:
//
//   The chain retires its endpoint in its finally, so the block RO refuses
//   can be had only while the chain runs. Right after its bootstrap stage
//   the chain logs "=== HEN IS RUNNING ===" and awaits that log
//   (src/kaihen.js): its endpoint is armed, RO is up, both handles are on
//   the tracked list, and the chain is paused. This entry wraps the chain's
//   log for the first line logged in that state, and in the pause
//   kaihen/fsdump3.mjs stashRefusedBlock reads the block: only the block the
//   kit measured, and only in the image that was measured. The bytes are
//   kept for the dump. The wrapper goes on the runtime object before any
//   chain module takes log from it, as with closeHandle and the mirror, and
//   comes off again when the chain has returned, however it returned.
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
// This file imports the core runtime, kaihen/fsdump-handle.mjs,
// kaihen/fsdump2-sink.mjs and kaihen/fsdump3-why.mjs (none imports anything
// from the chain) and nothing else statically. Every other kaiHEN module is
// imported inside run(), after the handle retainer, the log mirror and the
// stash hook are on the core runtime object: each module takes closeHandle
// and log from that object when it is first evaluated, so all of them,
// src/kaihen.js included, see all three, whichever of them makes the call.

import coreRuntime from "./core/runtime.mjs";
import {FS_PROCESS_LABEL, check, handleRetainer, trackedHandle}
    from "./kaihen/fsdump-handle.mjs";
import {createSink, logMirror} from "./kaihen/fsdump2-sink.mjs";
import {sayWhy} from "./kaihen/fsdump3-why.mjs";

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

// The moment of the chain's "=== HEN IS RUNNING ===" (kaihen.js, after
// stage "bootstrap"): the chain's lines only, while its ledger says the
// bootstrap stage is done and the chain is not. That is the first line the
// chain logs with its endpoint armed and about to be retired.
function isStashMoment(message) {
    if (typeof message !== "string" || !message.startsWith("KH: ")) return false;
    const stages = globalThis.__KH && globalThis.__KH.stages;
    return Boolean(stages && stages.bootstrap && !stages.complete);
}

// A stand-in for the mirrored log (fsdump2-sink.mjs) that, once, reads the
// block RO refuses through the chain's endpoint while the chain waits for
// the line it is logging. Whatever happens there, the chain gets its line
// and goes on: it has an endpoint to retire. state() is "armed" until the
// moment comes, then "done" or "failed".
function installStashHook() {
    const inner = coreRuntime.log;
    let state = "armed";
    const log = async function (message) {
        if (state === "armed" && isStashMoment(message)) {
            state = "running";
            try {
                const fsdump = await import("./kaihen/fsdump3.mjs");
                await fsdump.stashRefusedBlock();
                state = "done";
            } catch (error) {
                state = "failed";
                const text = error && error.message ? error.message : String(error);
                await inner("FSD: WARNING: the block RO refuses was not read through " +
                    "the chain's endpoint: " + text.replace(/^(FSD|KH): /, ""));
            }
        }
        return inner(message);
    };
    coreRuntime.log = log;
    return {
        state: () => state,
        restore() {
            if (coreRuntime.log === log) coreRuntime.log = inner;
        }
    };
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

        // The sink first. Without a receiver there is nothing to start: a
        // chain launched now could not deliver its dump on this boot.
        const opened = createSink(options.pcIp, port);
        sink = opened.sink;
        check(sink !== null, opened.error);
        mirror = logMirror(coreRuntime, sink);
        await log("FSD: sink " + sink.peer + " connected; this log also goes there");
        // The first line was a probe of the sink as well as a greeting.
        check(sink.failure === null, sink.failure);

        const wantsChain = options.chain === true;

        if (wantsChain && !trackedHandle(FS_PROCESS_LABEL) && !alreadyLaunched()) {
            const hook = installStashHook();
            try {
                await startKaihenKeepingFsProcess(options);
            } finally {
                hook.restore();
            }
            if (hook.state() === "armed")
                await log("FSD: WARNING: the chain did not pause where the block RO " +
                    "refuses is read, so that block is not in the dump");
        }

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
        const fsdump = await import("./kaihen/fsdump3.mjs");
        await fsdump.dumpFsImage({
            sink, process: processHandle,
            frameBytes: options.frameBytes, dataWindow: options.dataWindow
        });
    } catch (error) {
        // Chain errors arrive as "KH: ...", this payload's own as "FSD: ...".
        // The dump has said its own already, before its stop frame.
        if (!(error && error.fsdumpSaidWhy))
            await sayWhy(log, error);
    } finally {
        if (mirror) mirror.restore();
        if (sink) sink.close();
    }
}
