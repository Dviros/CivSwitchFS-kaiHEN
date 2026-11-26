// The payload of each build, as tools/fsdump.mjs would send it, and what the
// third build shares with the second. Nothing here talks to a console.
//
// A payload that was fired is a record: its files stay as they were, and a
// later change to a file it imports would change it too. This says so.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {buildPayload, ROOT, MAX_PAYLOAD_BYTES} from "../bundle.mjs";
import {ENTRY} from "../fsdump.mjs";
import {createSuite} from "./suite.mjs";

// [entry, bytes, sha256] of each build that was fired, as its run left them.
const FIRED = [
    // Fired on 2026-11-24 at 17:23 (fsdumps/20261124-172307). That run's
    // layout.json predates the record of the payload, so these are the
    // bytes as they were built for it.
    ["src/fsdump.js", 174082, "5907c39cf5d77f3c7186cb81fb2ade4e2e6749afc69ef66542b2d020495f612e"],
    // Fired on 2026-11-24 at 18:57 (fsdumps/20261124-185708), which recorded
    // exactly this in its layout.json.
    ["src/fsdump2.js", 177370, "d85e9a10240a528cc19210f79827982c87840c9f81fd263a2273713ba7dc83bb"],
    // Fired once, on 2026-11-26 at 16:28 (fsdumps/20261126-162804), which
    // recorded exactly this in its layout.json: the run that read the block.
    ["src/fsdump3.js", 185697, "4f5cdcc23dbda1d4a068e09accf3e6186885b5f5bef97bd55fe6091f516541dd"]];
const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
// What stands between two marker lines of a source file.
const between = (file, from, to) => {
    const text = fs.readFileSync(path.join(ROOT, file), "utf8");
    const start = text.indexOf(from), end = text.indexOf(to, start);
    assert(start >= 0 && end > start, file + ": markers " + from + " / " + to);
    return text.slice(start, end);
};

export async function run() {
    const suite = createSuite("the builds");

    for (const [entry, bytes, hash] of FIRED)
        await suite.test(entry + " still builds to the bytes it was fired with", async () => {
            const built = await buildPayload({entry: path.join(ROOT, entry)});
            assert.equal(Buffer.byteLength(built.payload, "utf8"), bytes);
            assert.equal(sha256(built.payload), hash);
        });

    await suite.test("the tool sends the third build, under the payload limit", async () => {
        assert.equal(ENTRY, "src/fsdump3.js");
        const built = await buildPayload({entry: path.join(ROOT, ENTRY)});
        const bytes = Buffer.byteLength(built.payload, "utf8");
        assert.equal(bytes, built.bytes);
        assert(bytes <= MAX_PAYLOAD_BYTES, bytes + " bytes; the limit is " + MAX_PAYLOAD_BYTES);
        // What it is made of: no chain module that is not the entry's own.
        const own = built.modules.filter((name) => /fsdump/.test(name)).map((name) => path.basename(name));
        assert.deepEqual(own, ["fsdump-handle.mjs", "fsdump2-blocks.mjs", "fsdump2-sink.mjs",
            "fsdump3-why.mjs", "fsdump3-blocks.mjs", "fsdump3.mjs", "fsdump3.js"]);
    });

    await suite.test("the third build's buffers, sender, reader and pid search are the second's, byte for byte", () => {
        // From the buffers to what follows the pid search: in fsdump2.mjs
        // that is the dump, in fsdump3.mjs the survey both callers share.
        const second = between("src/kaihen/fsdump2.mjs", "// -- Game-side buffers", "// -- The dump");
        const third = between("src/kaihen/fsdump3.mjs", "// -- Game-side buffers", "// -- The survey");
        assert(second.includes("function createReader(") && second.includes("function findFsPid("));
        assert.equal(third.replace(/\s+/g, " "), second.replace(/\s+/g, " "),
            "kaihen/fsdump3.mjs changed what it shares with fsdump2.mjs");
    });

    await suite.test("the third build leaves the chain's files alone: it adds, and imports", () => {
        // Nothing of the third build is named in a chain file: src/kaihen.js
        // and kaihen/endpoint.mjs run as they did when they were fired.
        for (const file of ["src/kaihen.js", "src/kaihen/endpoint.mjs", "src/kaihen/state.mjs",
            "src/kaihen/wire.mjs"])
            assert(!/fsdump/.test(fs.readFileSync(path.join(ROOT, file), "utf8")), file + " mentions fsdump");
    });

    return suite.summary();
}
