// Stands in for src/kaihen.js when the self-test needs the --chain mode of
// src/fsdump.js to reach the end of a SUCCESSFUL chain, which the fake
// console cannot carry the real chain to.
//
// It does what the real chain does around the FS process handle, and nothing
// else:
//   - it takes closeHandle from the core runtime object when it is first
//     evaluated, as kaihen.js does (`const {closeHandle} = coreRuntime`);
//   - it leaves the exported handle on the tracked list, as the fs-process
//     stage does (objects.mjs exportHandle -> state.mjs track);
//   - it closes that handle when it finishes, as kaihen.js's finally does.
//
// With __STUB_MODE "fail" it throws after that close, as a chain that fails
// at a later stage would.
import runtime from "../../src/core/runtime.mjs";

const {closeHandle} = runtime;

export async function run() {
    globalThis.__STUB = {ran: true,
        // The stub was evaluated after the entry installed its retainer, or
        // not: this says which closeHandle this module captured.
        captured: globalThis.__CIVSWITCH_CORE_API__.closeHandle === closeHandle ? "live" : "stale"};
    globalThis.__KH = globalThis.__KH || {stages: {}, log: []};
    // A line of the chain's own, through the runtime's log: the entry's
    // mirror has to carry it to the sink.
    await runtime.log("KH: stub chain: one line for the sink");
    const tracked = globalThis.__KH_TRACKED || (globalThis.__KH_TRACKED = []);
    tracked.push({handle: 0x5151, label: "export-FS process"});
    // kaihen.js, end of a run.
    await closeHandle(0x5151n);
    if (globalThis.__STUB_MODE === "fail")
        throw new Error("KH: stub chain failed on purpose");
    globalThis.__KH.stages.complete = {proof: {ok: true}, at: Date.now()};
}
