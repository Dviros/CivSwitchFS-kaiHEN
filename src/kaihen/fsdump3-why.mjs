// kaiHEN port — FS image dump, third build: saying why the dump stopped.
//
// One FAILED line, then the first lines of the stack, on whichever log the
// caller names. src/fsdump3.js and kaihen/fsdump3.mjs both know how to say
// it and say it once between them: the dump says it before it sends its
// stop frame, since that frame ends the sink's stream and nothing logged
// after it reaches the PC, and marks the error as said. The entry says it
// only for an error that nothing has said.
//
// Imports nothing from the chain.
export async function sayWhy(log, error) {
    const text = error && error.message ? error.message : String(error);
    await log("FSD: FAILED: " + text.replace(/^FSD: /, ""));
    if (error && error.stack)
        await log(String(error.stack).split("\n").slice(1, 4).join(" | "));
}
