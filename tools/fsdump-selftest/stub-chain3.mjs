// Stands in for src/kaihen.js when the self-test needs the third build's
// --chain mode (src/fsdump3.js) to reach the end of a SUCCESSFUL chain, on a
// fake console that has the chain's endpoint (runConsole option endpoint).
// The second build's stand-in is stub-chain.mjs, which has no endpoint.
//
// It does what the real chain does around the endpoint and the FS process
// handle, and nothing else:
//   - endpoint stage (kaihen.js line 422): armEndpoint(context), the real
//     code of kaihen/endpoint.mjs, on the layout the promotion left in
//     globalThis.fsKaihen. It leaves the data descriptor's pointer on the
//     cache array;
//   - one read through the endpoint afterwards (readFs, the real code), as
//     the chain's layout stage and the stages after it read FS's memory
//     through it. From here on the pointer is where the chain's last read
//     left it, not on the array: what the dump entry has to put it back on;
//   - fs-process stage: FS's own process handle is exported to the game and
//     tracked, as exportHandle and state.mjs track do;
//   - bootstrap stage: recorded as done, then the line the chain logs after
//     it, through the runtime's log and awaited (kaihen.js lines 695-697).
//     The dump entry reads the block RO refuses in that pause;
//   - the finally (kaihen.js lines 733-755): RETIRE. The I/O cache is
//     invalidated, the alias is neutralised with 16 bytes of 0x42 at offset
//     0, and the save is committed. The first two calls are not awaited
//     there, and are not here;
//   - the end of a run: the FS process handle is closed (kaihen.js line 783).
//
// With __STUB_MODE "fail" it throws after the RETIRE, as a chain that fails
// at its very end would, and then does what the chain's finally does for a
// failed run: every tracked handle is closed, newest first, and the tracked
// list is dropped. With __STUB_MODE "no-pause" it does not record the
// bootstrap stage and does not log the line after it: a chain that never
// gives the dump entry its moment.
import runtime from "../../src/core/runtime.mjs";
import {armEndpoint, readFs} from "../../src/kaihen/endpoint.mjs";
import {track} from "../../src/kaihen/state.mjs";

const {closeHandle} = runtime;

// The fake console's handle to FS's own process (fake-console.mjs).
const FS_PROCESS = 0x5151;

export async function run() {
    const mode = globalThis.__STUB_MODE || "ok";
    globalThis.__STUB = {ran: true, mode,
        // Whether this module took closeHandle from the runtime object after
        // the entry installed its retainer ("live"), as the chain's modules
        // do when the entry imports them inside run().
        captured: globalThis.__CIVSWITCH_CORE_API__.closeHandle === closeHandle ? "live" : "stale"};
    const ledger = globalThis.__KH = globalThis.__KH || {stages: {}, log: []};
    const state = globalThis.fsKaihen;
    // What createContext builds (kaihen/state.mjs), without the checks.
    const context = {state, candidateHandle: state.candidateHandle, handles: []};

    // endpoint
    await runtime.log("KH: stub chain: endpoint stage");
    const ep = await armEndpoint(context);
    // The pointer is moved by the stages after it, and stays where the last
    // read left it.
    await readFs(context, state.domainLayout.table, 0x18);
    globalThis.__STUB.pointerAfterArm = ep.pointer;

    // fs-process
    track(context, FS_PROCESS, "export-FS process");
    await runtime.log("KH: stub chain: FS process handle exported");

    // bootstrap, then the line after it
    if (mode !== "no-pause") {
        ledger.stages.bootstrap = {proof: {ok: true}, at: Date.now()};
        await runtime.log("KH: === HEN IS RUNNING ===");
    }

    // RETIRE, as the chain's finally has it
    const storage = context.candidateHandle;
    const invalidated = runtime.ipcStorageInvalidate(storage, 0, 0x8000);
    const retireBuf = runtime.allocPage(0x1000);
    for (let i = 0; i < 16; i++)
        runtime.write8(retireBuf + BigInt(i), 0x42n);
    runtime.ipcStorageWrite(storage, 0n, retireBuf, 16);
    // A run that goes on from here has made it (kaihen.js stageDone
    // "complete", after the two lines that follow the bootstrap stage).
    if (mode !== "fail")
        ledger.stages.complete = {proof: {ok: true, invalidated}, at: Date.now()};
    await runtime.log("KH: stub chain: endpoint retired");

    if (mode === "fail") {
        // A failed run (kaihen.js, the end of the finally): every tracked
        // handle is closed, newest first, and the list is dropped.
        for (let i = context.handles.length - 1; i >= 0; i--) {
            try { await closeHandle(context.handles[i].handle); }
            catch (error) { /* closing a dead handle is harmless */ }
        }
        globalThis.__KH_TRACKED = null;
        throw new Error("KH: stub chain failed on purpose");
    }
    // kaihen.js, end of a run.
    await closeHandle(FS_PROCESS);
}
