// Offline self-test for the FS dump payload: the block search, the payload
// against a fake console, its --chain mode, the block RO refuses read
// through the chain's endpoint (the third build), and the PC-side command
// run end to end against that fake console. Nothing here talks to a real console or
// needs one; run it before firing tools/fsdump.mjs.
//
// Usage:
//   node tools/fsdump-selftest.mjs                    all parts
//   node tools/fsdump-selftest.mjs search dump ...    only these parts:
//                                                    search | builds | dump | chain | gap | tool
//
// Exit status 0 when every case passed, 1 otherwise.

const parts = {
    search: () => import("./fsdump-selftest/search.test.mjs"),
    builds: () => import("./fsdump-selftest/builds.test.mjs"),
    dump: () => import("./fsdump-selftest/dump.test.mjs"),
    chain: () => import("./fsdump-selftest/chain.test.mjs"),
    gap: () => import("./fsdump-selftest/gap.test.mjs"),
    tool: () => import("./fsdump-selftest/tool.test.mjs")
};

const wanted = process.argv.slice(2);
for (const name of wanted)
    if (!parts[name]) {
        console.error("Usage: node tools/fsdump-selftest.mjs [search] [builds] [dump] [chain] [gap] [tool]");
        process.exit(2);
    }

const started = Date.now();
let failed = 0;
for (const [name, load] of Object.entries(parts)) {
    if (wanted.length && !wanted.includes(name)) continue;
    try {
        failed += await (await load()).run();
    } catch (error) {
        // A case that threw outside its own test, or could not even be loaded.
        failed++;
        console.log("FAIL part " + name + " crashed: " +
            (error && error.stack ? error.stack.split("\n").slice(0, 6).join("\n     ") : error) + "\n");
    }
}
console.log("-- fsdump self-test: " + (failed === 0 ? "every case passed" : failed +
    " case(s) FAILED") + " (" + ((Date.now() - started) / 1000).toFixed(1) + " s) --");
process.exitCode = failed === 0 ? 0 : 1;
