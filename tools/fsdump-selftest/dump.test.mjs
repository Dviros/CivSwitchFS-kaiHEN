// Console-side cases for the FS dump payload: the real built payload in a
// fresh fake console per case (fake-console.mjs). Unless a case says
// otherwise the fake FS is the measured layout at small sizes (SMALL_SPANS):
// .text 128 KiB, .rodata 32 KiB, then a 12 KiB block RO refuses for its
// attributes with the vtable in it, then .data + .bss; the data window is
// 64 KiB. So a dump is text 4 frames, rodata 1, data 2.
//
// Every case runs for both builds, src/fsdump2.js (fired on 2026-11-24 at
// 18:57) and src/fsdump3.js: where no block was read through the chain's
// endpoint the third build does what the second does, and logs the same
// lines. What it adds is gap.test.mjs. Only the manifest's version differs.
// Nothing here talks to a console.
import assert from "node:assert/strict";
import {runConsole, verifySink, verifyBytes, verifyClean, parseSink, dumpFrames, sinkLog,
    dumpReads, framesFor, FS_BASE, SMALL_SPANS} from "./fake-console.mjs";
import {createSuite} from "./suite.mjs";

const TEXT = 0x20000, RODATA = 0x8000, WINDOW = 0x10000, LOCKED = 0x3000;
const fsd = (h) => h.lines.filter((l) => l.startsWith("FSD:"));
const at = (offset) => "0x" + (FS_BASE + BigInt(offset)).toString(16);
// A stopped dump says why, once, on the log, and that same line is on the
// sink too (the entry logs the failure, then its stack).
const failedWith = (h, pattern) => {
    assert.equal(h.error, null, "the payload's run() should catch and log, not throw: " + h.error);
    const failures = fsd(h).filter((l) => l.startsWith("FSD: FAILED: "));
    assert.equal(failures.length, 1, "one FAILED line; log:\n" + h.lines.join("\n"));
    assert(pattern.test(failures[0]), "wrong failure: " + failures[0]);
    assert(!fsd(h).some((l) => /DUMP COMPLETE/.test(l)));
    if (h.sink.length) {
        // (a sink that was never reached carries nothing)
        const mirroredFailures = sinkLog(h).filter((l) => l.startsWith("FSD: FAILED: "));
        assert.deepEqual(mirroredFailures, failures, "the sink carries the FAILED line");
    }
};
// ... and tells the receiver why, in one abort frame.
const abortFrame = (h, pattern) => {
    const frames = dumpFrames(h);
    assert.equal(frames.length, 1, "one frame besides the log, the abort; got " + frames.length);
    assert.equal(frames[0].tag, 4, "abort tag");
    const abort = JSON.parse(frames[0].payload.toString());
    assert.equal(abort.ok, false);
    assert(pattern.test(abort.error), "abort says: " + abort.error);
    return abort;
};
const complete = (h, pattern) => assert(fsd(h).some((l) => pattern.test(l)),
    "no DUMP COMPLETE line matching " + pattern + ":\n" + h.lines.join("\n"));
// Every FSD line, in order and once, on the sink: the log the dump itself
// carries, for when the loader's does not arrive.
const mirrored = (h) => assert.deepEqual(sinkLog(h), fsd(h), "the sink's log is the FSD lines");

const BUILDS = [["src/fsdump2.js", 2], ["src/fsdump3.js", 3]];

export async function run() {
    let failed = 0;
    for (const [entry, version] of BUILDS) failed += await runBuild(entry, version);
    return failed;
}

async function runBuild(entry, version) {
    const suite = createSuite("dump payload: " + entry);
    const test = (name, options, body) =>
        suite.test(name, async () => body(await runConsole({entry, ...options})));

    // 1. The layout the kit measured, at the measured sizes.
    await test("measured layout (real sizes): text + rodata + data window, byte for byte; the vtables reported missing",
        {kit: true}, async (h) => {
        const {manifest, files, summary} = verifySink(h);
        assert.equal(h.sinkPeer, "10.1.2.3:39390");
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        // .data + .bss: its end is not followed, so its size is unknown.
        assert.deepEqual(manifest.blocks.map((b) => b.size), ["0x24e000", "0x5a000", null]);
        assert.deepEqual(manifest.blocks.map((b) => b.dumpSize), ["0x24e000", "0x5a000", "0x100000"]);
        assert.deepEqual(manifest.blocks.map((b) => b.gapBelow), ["0x0", "0x0", "0x11000"]);
        assert.deepEqual(manifest.blocks.map((b) => b.start), [at(0), at(0x24e000), at(0x2b9000)]);
        // 0x24e000 / 0x8000 = 73.75, 0x5a000 / 0x8000 = 11.25, 0x100000 / 0x8000 = 32
        assert.deepEqual(manifest.blocks.map((b) => b.frames), [74, 12, 32]);
        assert.deepEqual(manifest.blocks.map((b) => b.frames),
            [framesFor(0x24e000), framesFor(0x5a000), framesFor(0x100000)]);
        const word = (offset) => "0x" + h.fsImage(FS_BASE + BigInt(offset), 4n).readUInt32LE(0).toString(16);
        assert.deepEqual(manifest.blocks.map((b) => b.firstWord), ["0xd503245f", word(0x24e000), word(0x2b9000)]);
        assert.deepEqual([manifest.tool, manifest.version, manifest.roles, manifest.textConfirmed,
            manifest.programId, manifest.processId, manifest.pidSource, manifest.pmProcessId,
            manifest.frameBytes, manifest.readBytes],
        ["civswitchfs-fsdump", version, "position", true, "0x400000000000000", 8, "pm", 8, 0x8000, "0x400000"]);
        // The pid was established on FS's domain table, which kaiHEN reads.
        assert.deepEqual(manifest.control, {name: "table", address: at(0x2ba000)});
        // The vtable is in the block RO refuses, 8 pages above the page the dump starts from.
        assert.deepEqual([manifest.vtable, manifest.vtableInDump, manifest.anchor, manifest.anchorSteps],
            [at(0x2afd60), false, at(0x2a7000), 8]);
        assert.deepEqual(manifest.skipped, [{start: at(0x2a8000), end: at(0x2b9000),
            bytes: "0x11000", pages: 17, pagesRefused: 17}]);
        assert.equal(manifest.warnings.length, 1, manifest.warnings.join(" | "));
        assert.match(manifest.warnings[0], /^the vtables are not in the dump: RO refuses the block that holds /);
        assert.equal(verifyBytes(h, files), 0x24e000 + 0x5a000 + 0x100000);
        assert.equal(summary.frames, 118);
        assert.equal(summary.probes, h.stats.roRequests);
        assert(h.lines.includes("FSD: sink 10.1.2.3:39390 connected; this log also goes there"));
        assert(h.lines.includes("FSD: FS pid 8 (from pm): RO read table at " + at(0x2ba000)));
        assert(h.lines.includes("FSD: RO refuses the vtable address " + at(0x2afd60) +
            " and the 8 pages above " + at(0x2a7000) + ": reading from there"));
        assert(h.lines.includes("FSD: text " + at(0) + " +0x24e000"));
        assert(h.lines.includes("FSD: rodata " + at(0x24e000) + " +0x5a000"));
        assert(h.lines.includes("FSD: data " + at(0x2b9000) +
            " (end not followed: at least 0x100000 long) (gap 0x11000 below), dumping 0x100000"));
        assert(h.lines.includes("FSD: text starts with 0xd503245f, a BTI instruction"));
        assert(h.lines.includes("FSD: not in the dump: 0x11000 bytes from " + at(0x2a8000) + " to " +
            at(0x2b9000) + " (RO refused every page); the vtables are among them"));
        assert(h.lines.includes("FSD: text sent, 74 frames, 0x24e000 bytes"));
        assert(h.lines.includes("FSD: rodata sent, 86 frames, 0x2a8000 bytes"));
        assert(h.lines.includes("FSD: data sent, 118 frames, 0x3a8000 bytes"));
        complete(h, /^FSD: DUMP COMPLETE 118 frames, 0x3a8000 bytes, \d+ RO requests, [\d.]+ s$/);
        mirrored(h);
        // text, rodata and the data window: each read once before anything is
        // announced and once to be sent, one read per block, and no read
        // above a search probe otherwise.
        const reads = dumpReads(h, manifest);
        assert.equal(reads.count, 3);
        assert.deepEqual(manifest.blocks.map((b) => b.reads), [1, 1, 1]);
        assert.deepEqual(reads.sent.map((r) => r.size), [0x24e000n, 0x5a000n, 0x100000n]);
        const big = h.stats.ranges.filter((r) => r.capacity > 0x40000n);
        assert.deepEqual(big.map((r) => r.size),
            [0x24e000n, 0x5a000n, 0x100000n, 0x24e000n, 0x5a000n, 0x100000n]);
        assert.equal(h.stats.roFailed, 0);
        assert.equal(h.stats.pmRequests, 1, "pm:shell answers; pm:dmnt is not asked");
        assert.equal(h.stats.smRequests, 1);
        assert.equal(h.stats.bare, 0, "the SDK dispatcher accepted every request");
        assert.equal(h.stats.closes, 1, "only the ro:dmnt session is closed");
        assert.equal(h.socketsOpen, 0);
        verifyClean(h);
        const copied = h.stats.ranges.reduce((sum, r) => sum + r.size, 0n);
        console.log("     " + fsd(h).join("\n     "));
        console.log("     RO: " + h.stats.roRequests + " requests = " + h.stats.roCopies + " accepted + " +
            h.stats.roRefused + " refused; copied " + (Number(copied) / 1024).toFixed(0) + " KiB in all (" +
            (Number(copied - 2n * 0x3a8000n) / 1024).toFixed(0) + " KiB by search probes); buffers " +
            h.allocations.map((a) => "0x" + a.bytes.toString(16)).join(" ") + "; " + h.stats.rop + " ROP calls");
    });

    // 2. PM silent in both ways: the pid is found by asking RO at the table.
    for (const [label, options, pmRequests] of [
        ["no PM session is tracked", {tracked: [
            {handle: 0x5252, label: "export-FS sm session"}, {handle: 0x5151, label: "export-FS process"}]}, 0],
        ["PM answers with an error", {pmKnowsFs: false}, 2]]) {
        await test("pid by trial when " + label, options, async (h) => {
            const {manifest, files} = verifySink(h);
            assert.deepEqual([manifest.processId, manifest.pidSource, manifest.pmProcessId], [8, "trial", null]);
            assert.equal(h.stats.pmRequests, pmRequests);
            assert(h.lines.includes("FSD: FS pid 8 (from trial): RO read table at " + at(0x2c000)));
            assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
            verifyClean(h);
        });
    }
    // 3. PM's answer is a candidate, not the truth.
    await test("PM's answer is wrong: the trial finds the pid, and the log says what PM answered",
        {pmPid: 5n}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual([manifest.processId, manifest.pidSource, manifest.pmProcessId], [8, "trial", 5]);
        assert(h.lines.includes("FSD: FS pid 8 (from trial): RO read table at " + at(0x2c000) +
            "; PM had said 5"));
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        verifyClean(h);
    });
    // 4. The first address kaiHEN reads is refused: the next one decides.
    await test("the first control address is not readable: the pid is established on the next",
        {controls: {table: FS_BASE + 0x28000n}}, async (h) => {
        const {manifest} = verifySink(h);
        assert.deepEqual(manifest.control, {name: "entry", address: at(0x2c030)});
        assert(h.lines.includes("FSD: FS pid 8 (from pm): RO read entry at " + at(0x2c030)));
    });
    // 5. Nothing kaiHEN reads is readable for any pid: the handle is not
    //    FS's process. Stops there: the vtable's page is never asked about.
    await test("no pid reads any address of FS: stops before the scan, never asking for the vtable's page",
        {controls: {table: FS_BASE + 0x28000n, entry: FS_BASE + 0x28100n, domain: FS_BASE + 0x28200n,
            manager: FS_BASE + 0x28300n, object: FS_BASE + 0x28400n}}, async (h) => {
        failedWith(h, /^FSD: FAILED: no process id below 64 reads any FS address through the FS process handle \(RO refused 315 reads\): the handle is not FS's process$/);
        abortFrame(h, /no process id below 64 reads any FS address/);
        assert.equal(h.stats.roRequests, 5 * 63, "5 addresses x 63 candidates (PM's answer tried first among them)");
        assert.equal(h.stats.asked.has(FS_BASE + 0x29000n), false, "the vtable's page was asked about");
        verifyClean(h);
    });

    // 6. The failure paths: a clear reason, an abort frame, nothing left behind.
    await test("sm refuses ro:dmnt", {smKnowsRo: false}, async (h) => {
        failedWith(h, /^FSD: FAILED: sm refused ro:dmnt with 0x615 \(is kaiHEN's RO running\?\)$/);
        abortFrame(h, /sm refused ro:dmnt with 0x615/);
        assert.equal(h.stats.roRequests, 0);
        verifyClean(h);
    });
    await test("FS process handle is closed (0xE401 on the first read)", {handleClosed: true}, async (h) => {
        failedWith(h, /^FSD: FAILED: RO could not read table at 0x[0-9a-f]+: 0xe401 \(kernel: invalid handle\) \(the FS process handle is closed, or is not FS's process\)$/);
        abortFrame(h, /0xe401/);
        assert.equal(h.stats.roRequests, 1, "no 63 retries on a dead handle");
        verifyClean(h, true);
    });
    await test("no layout on globalThis", {noAnchor: true}, async (h) => {
        failedWith(h, /fsKaihen\.domainLayout is missing/);
        assert.equal(h.stats.roRequests, 0);
        assert.equal(h.stats.pmRequests, 0);
        verifyClean(h);
    });
    await test("the sink is not listening", {connectFails: true}, async (h) => {
        failedWith(h, /connect to 10\.1\.2\.3:39390 failed: -109 \(is tools\/fsdump\.mjs listening\?\)/);
        assert.equal(h.sink.length, 0);
        assert.equal(h.stats.pmRequests, 0, "nothing is asked of PM or RO without a receiver");
        assert.equal(h.stats.roRequests, 0);
        verifyClean(h);
    });
    await test("the sink stops reading", {stalledSink: true}, async (h) => {
        failedWith(h, /^FSD: FAILED: the sink stopped taking log lines: sink send failed: 0$/);
        assert.equal(h.stats.pmRequests, 0, "nothing is asked of anything once the sink is known dead");
        assert.equal(h.stats.roRequests, 0);
        verifyClean(h);
    });
    await test("no FS process handle on the boot", {tracked: [
        {handle: 0x5252, label: "export-FS sm session"}]}, async (h) => {
        assert.equal(h.error, null);
        assert.deepEqual(fsd(h), [
            "FSD: sink 10.1.2.3:39390 connected; this log also goes there",
            "FSD: no FS process handle on this boot, nothing to dump.",
            "FSD: kaihen.js closes that handle when the chain ends, so a dump needs a chain",
            "FSD: started by tools/fsdump.mjs --chain on a boot that has not launched kaiHEN yet."]);
        assert.deepEqual(dumpFrames(h), [], "no dump was announced");
        mirrored(h);
        for (const name of ["pmRequests", "roRequests", "smRequests", "dispatcher", "bare"])
            assert.equal(h.stats[name], 0, "not one " + name);
        verifyClean(h);
    });
    await test("no FS sm session on the boot", {tracked: [
        {handle: 0x5151, label: "export-FS process"}]}, async (h) => {
        failedWith(h, /^FSD: FAILED: FS's sm: session is not open on this boot; start kaiHEN first$/);
        assert.equal(h.stats.pmRequests, 0);
        assert.equal(h.stats.roRequests, 0);
        verifyClean(h);
    });
    await test("__FSDUMP is not set (payload sent by the plain sender)", {noFsdump: true}, async (h) => {
        failedWith(h, /__FSDUMP\.pcIp \/ pcPort are not set; send this payload with tools\/fsdump\.mjs/);
        assert.equal(h.stats.roRequests, 0);
        assert.equal(h.sink.length, 0, "no sink address, no sink");
        verifyClean(h);
    });

    // 7. Where the dump starts.
    await test("nothing readable at or below the vtable address: stops after the bounded scan", {spans: [
        [FS_BASE + 0x20000n, 0x8000n, 3, 1, 0], [FS_BASE + 0x30000n, 0x180000n, 4, 3, 0]],
        anchor: FS_BASE + 0x600000n}, async (h) => {
        failedWith(h, /^FSD: FAILED: RO reads no page within 0x400 pages at or below the vtable address 0x[0-9a-f]+ \(RO refuses all of the FS image there\)$/);
        abortFrame(h, /RO reads no page within 0x400 pages/);
        assert.equal(h.stats.roRequests, 1 + 0x401, "the pid's read, then one probe per page");
        assert.equal(h.stats.asked.has(FS_BASE + 0x600000n + 0x1000n), false, "nothing above the vtable address");
        verifyClean(h);
    });
    await test("a kernel image without the locked block (the vtable in .rodata): starts right there", {spans: [
        SMALL_SPANS[0], SMALL_SPANS[1], [FS_BASE + 0x28000n, 0x180000n, 4, 3, 0]],
        anchor: FS_BASE + 0x21d60n}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual([manifest.anchorSteps, manifest.vtableInDump, manifest.skipped, manifest.warnings],
            [0, true, [], []]);
        assert(h.lines.includes("FSD: the vtable address " + at(0x21d60) + " is in a block RO reads"));
        assert.deepEqual(manifest.blocks.map((b) => [b.name, b.gapBelow]),
            [["text", "0x0"], ["rodata", "0x0"], ["data", "0x0"]]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
    });
    await test("the anchor inside a block longer than one RO read: named for its place, cut at the window",
        {spans: [[FS_BASE, 0x1000n, 4, 3, 0], [FS_BASE + 0x1000n, 0x500000n, 4, 3, 0]],
            anchor: FS_BASE + 0x1000n + 0x3fd60n}, async (h) => {
        const {manifest, files} = verifySink(h);
        // The block under the anchor's is .text by its place here too, and it
        // does start with the image's BTI prologue (the fake writes it at the
        // image's first bytes).
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata"]);
        assert.deepEqual(manifest.blocks.map((b) => b.size), ["0x1000", null]);
        assert.deepEqual(manifest.blocks.map((b) => b.dumpSize), ["0x1000", "0x10000"]);
        assert.deepEqual([manifest.roles, manifest.textConfirmed], ["position", true]);
        assert.deepEqual(manifest.warnings, []);
        assert.equal(verifyBytes(h, files), 0x1000 + WINDOW);
        assert(h.lines.includes("FSD: rodata " + at(0x1000) +
            " (end not followed: at least 0x10000 long), dumping 0x10000"));
        assert(h.lines.includes("FSD: text " + at(0) + " +0x1000"));
    });
    await test("only .rodata and .data are readable: no .text, and none invented", {spans: [
        SMALL_SPANS[1], SMALL_SPANS[2], SMALL_SPANS[3]], anchor: SMALL_SPANS[2][0] + 0xd60n}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["rodata", "data"]);
        assert.equal(manifest.textConfirmed, null);
        assert.equal(verifyBytes(h, files), RODATA + WINDOW);
        assert.equal(h.lines.some((l) => l.includes(" text ")), false);
    });

    // 8. What RO will not read.
    await test("the kernel refuses to map .text at all: the search cannot see it, and the dump says so twice over",
        {refuseMapping: [4]}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["rodata", "data"]);
        assert.equal(manifest.textConfirmed, null);
        // Every page of .text the search asked for (33) was a failed mapping.
        assert.equal(h.stats.roFailed, 33);
        assert.equal(manifest.warnings.length, 2, manifest.warnings.join(" | "));
        assert.match(manifest.warnings[0], /^the vtables are not in the dump/);
        assert.match(manifest.warnings[1], /^RO answered 0xd401 \(kernel: permission denied\) for 33 reads \(first at 0x[0-9a-f]+1f000\): a code block it could not map there is not in the dump$/);
        // Every warning is on the log, once, under WARNING.
        for (const warning of manifest.warnings)
            assert(h.lines.includes("FSD: WARNING: " + warning), warning);
        assert.equal(fsd(h).filter((l) => l.startsWith("FSD: WARNING: ")).length, manifest.warnings.length);
        assert.deepEqual(manifest.skipped, [
            {start: at(0x28000), end: at(0x2b000), bytes: "0x3000", pages: 3, pagesRefused: 3}]);
        assert.equal(verifyBytes(h, files), RODATA + WINDOW);
        assert.deepEqual(manifest.blocks.map((b) => b.reads), [1, 1]);
        complete(h, /DUMP COMPLETE 3 frames, 0x18000 bytes/);
        mirrored(h);
        verifyClean(h);
    });
    await test("the kernel will not map .text whole: it is read in four pieces, and nothing is left out",
        {kit: true, refuseMappingAbove: 0x100000}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.deepEqual(manifest.blocks.map((b) => b.reads), [4, 1, 1]);
        // 0x24e000 is 590 pages: halved to 0x127000, still over the limit,
        // and again, in whole pages, to 0x93000 and 0x94000.
        const reads = dumpReads(h, manifest);
        assert.equal(reads.count, 6);
        assert.deepEqual(reads.sent.map((r) => [r.address - FS_BASE, r.size]), [
            [0n, 0x93000n], [0x93000n, 0x94000n], [0x127000n, 0x93000n], [0x1ba000n, 0x94000n],
            [0x24e000n, 0x5a000n], [0x2b9000n, 0x100000n]]);
        // The read, then its two halves: three that failed, none larger than the
        // search's own probes.
        assert.equal(h.stats.roFailed, 3);
        assert.equal(manifest.warnings.length, 1, "only the vtables', as on every run of this layout");
        assert.equal(verifyBytes(h, files), 0x24e000 + 0x5a000 + 0x100000);
        // A frame never spans two reads: 19 for each piece of .text instead of 74.
        assert.deepEqual(manifest.blocks.map((b) => b.frames), [76, 12, 32]);
        assert(h.lines.includes("FSD: text " + at(0) + " +0x24e000, in 4 reads"));
        complete(h, /^FSD: DUMP COMPLETE 120 frames, 0x3a8000 bytes/);
        verifyClean(h);
    });
    await test(".text not starting with a BTI instruction: 'text' is its place's name, and the log says so",
        {noBti: true}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.equal(manifest.textConfirmed, false);
        // (and the vtables', as on every run of this layout)
        assert.equal(manifest.warnings.length, 2, manifest.warnings.join(" | "));
        const warning = manifest.warnings.find((w) => w.startsWith("the block under .rodata starts with"));
        assert.match(warning, /^the block under \.rodata starts with 0x[0-9a-f]+, not a BTI instruction/);
        assert.equal(manifest.blocks[0].firstWord, warning.match(/0x[0-9a-f]+/)[0]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        assert(h.lines.includes("FSD: WARNING: " + warning));
    });

    // 9. The image's other shapes.
    await test("separate .bss block: data + data2, each with the window", {spans: [
        SMALL_SPANS[0], SMALL_SPANS[1], SMALL_SPANS[2], [FS_BASE + 0x2b000n, 0x4000n, 4, 3, 0],
        [FS_BASE + 0x2b4000n, 0x80000n, 4, 3, 0]]}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data", "data2"]);
        assert.deepEqual(manifest.blocks.map((b) => b.size), ["0x20000", "0x8000", "0x4000", null]);
        assert.deepEqual(manifest.blocks.map((b) => b.dumpSize), ["0x20000", "0x8000", "0x4000", "0x10000"]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + 0x4000 + WINDOW);
        verifyClean(h);
    });
    await test("gaps between segments are crossed and recorded", {spans: [
        SMALL_SPANS[0], [FS_BASE + 0x26000n, 0x8000n, 3, 1, 0], [FS_BASE + 0x2e000n, 0x3000n, 4, 1, 0x10],
        [FS_BASE + 0x50000n, 0x180000n, 4, 3, 0]], anchor: FS_BASE + 0x2fd60n}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.deepEqual(manifest.blocks.map((b) => b.gapBelow), ["0x0", "0x6000", "0x22000"]);
        // 6 unmapped pages between .text and .rodata. Between .rodata and
        // .data: the locked block and 31 unmapped pages, one gap of 34.
        assert.deepEqual(manifest.skipped, [
            {start: at(0x20000), end: at(0x26000), bytes: "0x6000", pages: 6, pagesRefused: 6},
            {start: at(0x2e000), end: at(0x50000), bytes: "0x22000", pages: 34, pagesRefused: 34}]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        assert(h.lines.includes("FSD: rodata " + at(0x26000) + " +0x8000 (gap 0x6000 below)"));
        verifyClean(h);
    });

    // 10. The SDK dispatcher refuses the shape: the bare svc send carries on.
    await test("SDK dispatcher refuses: bare svc fallback, reported once", {dispatcherRefuses: true}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + WINDOW);
        assert(h.stats.bare > 0);
        const notes = h.lines.filter((l) =>
            /the SDK dispatcher refused \d+ requests \(0x25a0b\); the bare svc send answered 0x0/.test(l));
        assert.equal(notes.length, 1, "one line, not one per request:\n" + h.lines.join("\n"));
        complete(h, /DUMP COMPLETE/);
        verifyClean(h);
    });

    // 11. A game that cannot spare 4 MiB: a 256 KiB buffer, more reads, the
    //     same bytes. Text here is 384 KiB, so it takes two reads.
    await test("heap too small for 4 MiB and 1 MiB: falls back to 256 KiB reads",
        {heapLimit: 0x50000, spans: [
            [FS_BASE, 0x60000n, 3, 4, 0], [FS_BASE + 0x60000n, 0x8000n, 3, 1, 0],
            [FS_BASE + 0x68000n, 0x3000n, 4, 1, 0x10], [FS_BASE + 0x6b000n, 0x180000n, 4, 3, 0]],
            anchor: FS_BASE + 0x69d60n}, async (h) => {
        const {manifest, files} = verifySink(h);
        assert.equal(manifest.readBytes, "0x40000");
        assert.equal(verifyBytes(h, files), 0x60000 + RODATA + WINDOW);
        // text in two reads of 256 KiB and 128 KiB, rodata, data: the same
        // four reads before the manifest and after it
        const reads = dumpReads(h, manifest);
        assert.equal(reads.count, 4);
        assert.deepEqual(reads.sent.map((r) => [r.address, r.size]),
            [[FS_BASE, 0x40000n], [FS_BASE + 0x40000n, 0x20000n],
                [FS_BASE + 0x60000n, 0x8000n], [FS_BASE + 0x6b000n, 0x10000n]]);
        assert.deepEqual(reads.dry, reads.sent);
        assert(h.stats.largestSpan <= 0x40000n);
        verifyClean(h);
    });

    // 12. Other knobs: 4 KiB frames and a 32 KiB data window.
    await test("4 KiB frames, 32 KiB data window",
        {fsdump: {frameBytes: 0x1000, dataWindow: 0x8000}}, async (h) => {
        const {manifest, files, summary} = verifySink(h);
        assert.equal(manifest.frameBytes, 4096);
        assert.deepEqual(manifest.blocks.map((b) => b.frames), [32, 8, 8]);
        assert.equal(summary.frames, 48);
        assert.equal(verifyBytes(h, files), TEXT + RODATA + 0x8000);
        verifyClean(h);
    });

    // 13. The pieces on their own.
    await suite.test("retainer: holds back exactly the tracked FS process handle", async () => {
        const {handleRetainer, trackedHandle, FS_PROCESS_LABEL} =
            await import("../../src/kaihen/fsdump-handle.mjs");
        const core = {closeHandle: (handle) => "closed " + handle};
        const saved = globalThis.__KH_TRACKED;
        try {
            globalThis.__KH_TRACKED = [{handle: 1, label: "export-FS process"}, {handle: 2, label: "sdcard"},
                {handle: 3, label: "export-FS process"}];
            const retainer = handleRetainer(core, FS_PROCESS_LABEL);
            core.closeHandle = retainer.closeHandle;
            assert.equal(trackedHandle(FS_PROCESS_LABEL), 3, "the newest one");
            assert.equal(core.closeHandle(3n), 0n, "the FS process handle stays open");
            assert.equal(retainer.kept(), 3);
            assert.equal(core.closeHandle(1n), "closed 1", "an older number under the same label is not it");
            assert.equal(core.closeHandle(2n), "closed 2", "other handles close as before");
            assert.equal(core.closeHandle(0x1n), "closed 1", "handle values are numbers, however written");
            assert.equal(retainer.kept(), 3, "unchanged by the others");
            core.closeHandle = retainer.original;
            assert.equal(core.closeHandle(3n), "closed 3", "restored: the original closes it");
            globalThis.__KH_TRACKED = [{handle: 0, label: "export-FS process"}, null, "x",
                {handle: "7", label: "export-FS process"}];
            assert.equal(trackedHandle(FS_PROCESS_LABEL), 0, "only real positive integers count");
            globalThis.__KH_TRACKED = null;
            assert.equal(trackedHandle(FS_PROCESS_LABEL), 0);
        } finally {
            globalThis.__KH_TRACKED = saved;
        }
    });
    await suite.test("log mirror: the sink first, the original next even when the sink throws; restored after",
        async () => {
        const {logMirror} = await import("../../src/kaihen/fsdump2-sink.mjs");
        const calls = [];
        const original = async (message) => { calls.push("original " + message); };
        const core = {log: original};
        const mirror = logMirror(core, {log: (message) => { calls.push("sink " + message); }});
        assert.equal(mirror.original, original);
        assert.notEqual(core.log, original, "the chain modules will capture the mirror");
        await core.log("one");
        assert.deepEqual(calls, ["sink one", "original one"]);
        mirror.restore();
        assert.equal(core.log, original);
        calls.length = 0;
        const throwing = logMirror(core, {log: () => { throw new Error("gone"); }});
        await core.log("two");
        assert.deepEqual(calls, ["original two"], "a sink that throws costs no line");
        throwing.restore();
        assert.equal(logMirror(core, null).original, original);
        assert.equal(core.log, original, "no sink: nothing is replaced");
    });

    return suite.summary();
}
