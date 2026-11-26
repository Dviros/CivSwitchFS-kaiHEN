// FS image dump payload: reads the FS process's code memory through kaiHEN
// RO's private ro:dmnt reader and streams it to a PC sink. tools/fsdump.mjs
// builds, sends and receives it.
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
// This file imports the core runtime and kaihen/fsdump-handle.mjs (which
// imports nothing from the chain) and nothing else statically. Every other
// kaiHEN module is imported inside run(), after the handle retainer is on
// the core runtime object: each module takes closeHandle from that object
// when it is first evaluated, so all of them, src/kaihen.js included, see
// the retainer, whichever of them makes the close.

import coreRuntime from "./core/runtime.mjs";
import {FS_PROCESS_LABEL, check, handleRetainer, trackedHandle}
    from "./kaihen/fsdump-handle.mjs";

// The chain's one-launch-per-boot ledger (kaihen.js stageRecord), read
// without importing the chain.
function alreadyLaunched() {
    const stages = globalThis.__KH && globalThis.__KH.stages;
    return Boolean(stages && (stages.launch || stages.complete));
}

// src/kaihen.js runs unmodified, with one difference at its very end: the
// FS process handle stays open.
async function startKaihenKeepingFsProcess(options) {
    const {log} = coreRuntime;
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
    const {log} = coreRuntime;
    try {
        const port = Number(options.pcPort);
        check(typeof options.pcIp === "string" && Number.isInteger(port) &&
            port >= 1 && port <= 65535,
            "__FSDUMP.pcIp / pcPort are not set; " +
            "send this payload with tools/fsdump.mjs");

        const wantsChain = options.chain === true;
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
        const fsdump = await import("./kaihen/fsdump.mjs");
        await fsdump.dumpFsImage({
            process: processHandle, pcIp: options.pcIp, pcPort: port,
            frameBytes: options.frameBytes, dataWindow: options.dataWindow
        });
    } catch (error) {
        // Chain errors arrive as "KH: ...", this payload's own as "FSD: ...".
        const text = error && error.message ? error.message : String(error);
        await log("FSD: FAILED: " + text.replace(/^FSD: /, ""));
        if (error && error.stack)
            await log(String(error.stack).split("\n").slice(1, 4).join(" | "));
    }
}
