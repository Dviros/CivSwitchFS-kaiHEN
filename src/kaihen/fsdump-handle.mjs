// kaiHEN port — FS image dump: the pieces that must exist before any other
// kaiHEN module is evaluated, so this file imports none of them.
//
// Every kaiHEN module takes closeHandle from the core runtime object when it
// is first evaluated. A chain run that should leave the FS process handle
// open therefore has to put the retainer on that object first; src/fsdump.js
// imports this file statically and everything else afterwards.

// kaihen/state.mjs track() lists every handle a chain run left open on this
// boot, under the label objects.mjs exportHandle gave it.
export const FS_PROCESS_LABEL = "export-FS process";
export const FS_SM_LABEL = "export-FS sm session";

export function check(ok, message) {
    if (!ok) throw new Error("FSD: " + message);
}

// The newest tracked handle with this label, or 0.
export function trackedHandle(label) {
    const tracked = globalThis.__KH_TRACKED;
    let found = 0;
    for (const item of Array.isArray(tracked) ? tracked : [])
        if (item && item.label === label && Number.isInteger(item.handle) &&
                item.handle > 0)
            found = item.handle;
    return found;
}

// A stand-in for core.closeHandle that leaves the tracked handle `label`
// open, for a chain run that would otherwise close it (src/kaihen.js closes
// the FS process handle when it finishes). Every other close goes to the
// original unchanged. kept() tells which handle it held back.
export function handleRetainer(core, label) {
    const original = core.closeHandle;
    let kept = 0;
    const closeHandle = function (handle) {
        const number = Number(handle) >>> 0;
        const wanted = trackedHandle(label);
        if (wanted !== 0 && number === wanted) {
            kept = number;
            return 0n;
        }
        return original(handle);
    };
    return {closeHandle, original, kept: () => kept};
}
