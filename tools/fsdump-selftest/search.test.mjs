// The block search and plan in src/kaihen/fsdump2-blocks.mjs, and the UTF-8
// of src/kaihen/fsdump2-sink.mjs, offline under plain node.
//
// RO's rule is "a read is accepted only when its whole range lies inside one
// block of FS code memory that has no attributes". Every walk is compared
// with `expected()`, which states the contract from the file's comments and
// shares no code with the implementation. The framing (CRC, header words) is
// checked here too.
// Nothing here talks to a console.
import assert from "node:assert/strict";
import zlib from "node:zlib";
import {findBlock, walkBlocks, findAnchorPage, blockIndexAt, planFromAnchor, blockRole,
    refusedPagesIn, isBtiInstruction, BTI_INSTRUCTIONS, PAGE, DEFAULT_PROBE_READ,
    DEFAULT_DATA_WINDOW, DEFAULT_EXTRA_WINDOW, DEFAULT_ANCHOR_SCAN, RO_MAX_READ, RO_BAD_REQUEST,
    KERNEL_PERMISSION_DENIED, SINK, crc32, crcStart, crcUpdate, crcFinish, frameHeaderWords}
    from "../../src/kaihen/fsdump2-blocks.mjs";
import {planDump, locateText} from "../../src/kaihen/fsdump-blocks.mjs";
import {utf8Bytes} from "../../src/kaihen/fsdump2-sink.mjs";
import {createSuite} from "./suite.mjs";

// The walk's contract:
//  - the anchor's block is measured exactly unless it reaches RO_MAX_READ
//    past its start; then it is open (end null) and nothing above is looked for;
//  - blocks below the anchor's are measured exactly;
//  - each block above is followed only for `window` bytes; one that reaches
//    that far is open, and nothing above it is looked for.
function expected(spans, anchor, window = DEFAULT_DATA_WINDOW,
    anchorHorizon = RO_MAX_READ) {
    const i = spans.findIndex(([s, e]) => anchor >= s && anchor < e);
    assert(i >= 0, "anchor inside a block");
    const out = spans.slice(0, i).map(([s, e]) => ({start: s, end: e}));
    const [as, ae] = spans[i];
    if (ae - as >= anchorHorizon) return [...out, {start: as, end: null}];
    out.push({start: as, end: ae});
    for (let j = i + 1; j < spans.length; j++) {
        const [s, e] = spans[j];
        const open = e - s >= window;
        out.push({start: s, end: open ? null : e});
        if (open) break;
    }
    return out;
}

function makeOk(spans) {
    const state = {probes: 0, accepted: 0, copied: 0n, largest: 0n, asked: new Set()};
    const ok = (address, size) => {
        state.probes++;
        state.asked.add(address);
        // No search probe reads more than the probe size.
        assert(size > 0n && size <= DEFAULT_PROBE_READ, "probe over the probe size: " + size);
        assert((address & (PAGE - 1n)) === 0n || size <= PAGE, "unaligned probe " + address);
        for (const [start, end] of spans)
            if (address >= start && address + size <= end) {
                state.accepted++;
                state.copied += size;
                if (size > state.largest) state.largest = size;
                return true;
            }
        return false;
    }
    return {ok, state};
}
const base = 0x2537800000n;
const kib = (n) => (Number(n) / 1024).toFixed(0) + " KiB";
const HUGE = 0x100000000n;     // a window no block in these tests reaches
const asBlocks = (spans) => spans.map(([start, end]) => ({start, end}));

function checkWalk(spans, anchors, limits = {}, window) {
    let worst = null;
    for (const anchor of anchors) {
        const {ok, state} = makeOk(spans);
        const blocks = walkBlocks(ok, anchor, limits);
        const got = blocks.map((b) => ({start: b.start, end: b.end}));
        const want = expected(spans, anchor, window ?? BigInt(limits.window ?? DEFAULT_DATA_WINDOW));
        assert.deepEqual(got, want, "anchor " + anchor.toString(16));
        blocks.forEach((block, index) => assert.equal(block.gapBelow,
            index === 0 ? 0n : block.start - blocks[index - 1].end, "gap " + index));
        if (!worst || state.probes > worst.probes) worst = state;
    }
    return worst;
}

// FS's image as the kit measured it (fake-console.mjs KIT_SPANS has the
// provenance), with only the blocks RO reads as spans.
const MEASURED = [
    [base, base + 0x24e000n],                        // .text
    [base + 0x24e000n, base + 0x2a8000n],            // .rodata
    [base + 0x2b9000n, base + 0x2b9000n + 0x2000000n]];   // .data + .bss
const VTABLE = base + 0x2afd60n;                    // in the block RO refuses

export async function run() {
    const suite = createSuite("block search");

    // .text's size is the measured one; the rest is a guess. Anchors on
    // first/last pages and in the middle of each block.
    const kit = [
        [base, base + 0x24e000n],
        [base + 0x24e000n, base + 0x24e000n + 0x62000n],
        [base + 0x2b0000n, base + 0x2b0000n + 0x2000000n]];
    const kitAnchors = [
        base, base + 0x1000n, base + 0x24d000n, base + 0x1201b0n,
        base + 0x24e000n, base + 0x2a0000n, base + 0x2afd60n,
        base + 0x2b0000n, base + 0x12b0000n, base + 0x22ae000n];

    await suite.test("kit layout, every block measured", async () => {
        const worst = checkWalk(kit, kitAnchors, {window: HUGE});
        console.log("     worst anchor: " + worst.probes + " probes, " + worst.accepted +
            " accepted, " + kib(worst.copied) + " copied by probes, largest " + kib(worst.largest));
    });
    await suite.test("kit layout, default window: the data block is left open", async () => {
        const {ok, state} = makeOk(kit);
        const blocks = walkBlocks(ok, base + 0x2afd60n);
        assert.deepEqual(blocks.map((b) => [b.start, b.end]),
            [[base, base + 0x24e000n], [base + 0x24e000n, base + 0x2b0000n], [base + 0x2b0000n, null]]);
        console.log("     " + state.probes + " probes, " + kib(state.copied) + " copied by probes");
    });
    await suite.test("8 MiB block: open through the walk, exact on request", async () => {
        const big = [[base, base + 0x800000n]];
        const walk = walkBlocks(makeOk(big).ok, base + 0x3ff000n);
        assert.deepEqual(walk.map((b) => [b.start, b.end]), [[base, null]]);
        const {ok} = makeOk(big);
        assert.deepEqual([findBlock(ok, base + 0x3ff000n).start, findBlock(ok, base + 0x3ff000n).end],
            [base, base + 0x800000n]);
        assert.equal(findBlock(ok, base + 0x1000n, {window: HUGE}).end, base + 0x800000n);
        assert.equal(findBlock(ok, base + 0x3ff000n, {horizonFromStart: 0x800000n}).end, null);
        const b = findBlock(ok, base + 0x3ff000n, {horizonFromStart: 0x1000000n});
        assert.deepEqual([b.start, b.end], [base, base + 0x800000n]);
    });
    await suite.test("the anchor's block is open exactly when it reaches 4 MiB", async () => {
        for (const [extra, open] of [[0n, true], [PAGE, true], [-PAGE, false]]) {
            const spans = [[base, base + RO_MAX_READ + extra]];
            const walk = walkBlocks(makeOk(spans).ok, base + 0x1000n);
            assert.equal(walk[0].end === null, open, "limit " + extra);
            assert.equal(walk[0].start, base);
            const exact = findBlock(makeOk(spans).ok, base + 0x1000n, {horizonFromStart: 0x1000000n});
            assert.deepEqual([exact.start, exact.end], [base, base + RO_MAX_READ + extra]);
        }
    });
    await suite.test("gaps between blocks are stepped across", async () => {
        checkWalk([[base, base + 0x10000n], [base + 0x40000n, base + 0x50000n]],
            [base, base + 0xf000n, base + 0x40000n], {window: HUGE});
        checkWalk([[base, base + 0x10000n], [base + 0x310000n, base + 0x320000n]],
            [base, base + 0x31f000n], {window: HUGE});
        const three = [[base, base + 0x10000n], [base + 0x30000n, base + 0x40000n],
            [base + 0x90000n, base + 0xa0000n]];
        checkWalk(three, [base + 0x35000n], {window: HUGE});
        checkWalk(three, [base + 0x8000n], {window: HUGE});
    });
    await suite.test("a gap beyond 16 MiB ends the walk", async () => {
        const {ok} = makeOk([[base, base + 0x10000n], [base + 0x2000000n, base + 0x2001000n]]);
        assert.equal(walkBlocks(ok, base + 0x8000n, {window: HUGE}).length, 1);
    });
    await suite.test("an open block ends the walk, even with another block above it", async () => {
        const spans = [[base, base + 0x10000n], [base + 0x10000n, base + 0x300000n],
            [base + 0x300000n, base + 0x310000n]];
        const {ok, state} = makeOk(spans);
        const blocks = walkBlocks(ok, base + 0x8000n, {window: 0x40000n});
        assert.deepEqual(blocks.map((b) => [b.start, b.end]),
            [[base, base + 0x10000n], [base + 0x10000n, null]]);
        assert(state.copied <= 0x40000n + 0x10000n + 2n * DEFAULT_PROBE_READ,
            "not past the window: copied " + state.copied);
    });
    await suite.test("six 12 KiB blocks, and a single block", async () => {
        const spans = [];
        for (let i = 0n; i < 6n; i++) spans.push([base + i * 0x3000n, base + (i + 1n) * 0x3000n]);
        checkWalk(spans, [base, base + 0x3000n, base + 0xef00n], {window: HUGE});
        checkWalk([[base, base + 0x24e000n]], [base, base + 0x120000n]);
    });
    await suite.test("a non-code anchor is refused after 1 probe, never probed blindly", async () => {
        const {ok, state} = makeOk(kit);
        assert.throws(() => findBlock(ok, base - 0x100000n), /not FS code memory/);
        assert.equal(state.probes, 1);
    });
    await suite.test("6000 random layouts x 2 windows match the contract", async () => {
        let seed = 0x12345678;
        const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
        let worstProbes = 0, worstCopied = 0n, walks = 0;
        for (let trial = 0; trial < 6000; trial++) {
            const spans = [];
            let at = base + BigInt(rnd(0x1000)) * PAGE;
            const count = 1 + rnd(6);
            for (let i = 0; i < count; i++) {
                const size = BigInt(1 + rnd(3000)) * PAGE;
                spans.push([at, at + size]);
                at += size + (rnd(4) === 0 ? BigInt(1 + rnd(64)) * PAGE : 0n);
            }
            const pick = spans[rnd(spans.length)];
            const anchor = pick[0] + BigInt(rnd(Number((pick[1] - pick[0]) / PAGE))) * PAGE;
            for (const window of [DEFAULT_DATA_WINDOW, HUGE]) {
                const {ok, state} = makeOk(spans);
                const got = walkBlocks(ok, anchor, {window}).map((b) => ({start: b.start, end: b.end}));
                assert.deepEqual(got, expected(spans, anchor, BigInt(window)),
                    "trial " + trial + " window " + window);
                walks++;
                if (state.probes > worstProbes) worstProbes = state.probes;
                if (state.copied > worstCopied) worstCopied = state.copied;
            }
        }
        console.log("     " + walks + " walks; worst " + worstProbes + " probes, worst " +
            kib(worstCopied) + " copied by probes");
    });

    // -- The measured layout, end to end through the search ------------------
    await suite.test("measured layout: vtable in the refused block, .rodata found below it", async () => {
        const {ok, state} = makeOk(MEASURED);
        const anchor = findAnchorPage(ok, VTABLE);
        assert.deepEqual(anchor, {page: base + 0x2a7000n, steps: 8n});
        // Nothing above the vtable address was asked about.
        assert([...state.asked].every((at) => at <= VTABLE), "asked above the vtable");
        const blocks = walkBlocks(ok, anchor.page);
        assert.deepEqual(blocks.map((b) => [b.start, b.end]),
            [[base, base + 0x24e000n], [base + 0x24e000n, base + 0x2a8000n],
                [base + 0x2b9000n, null]]);
        assert.deepEqual(blocks.map((b) => b.gapBelow), [0n, 0n, 0x11000n]);
        assert.equal(blockIndexAt(blocks, anchor.page), 1);
        // Every one of the 17 pages of the refused block was asked about.
        const refused = new Set();
        const probe = (address, size) => {
            const yes = makeOk(MEASURED).ok(address, size);
            if (!yes) refused.add((address & ~(PAGE - 1n)) / PAGE);
            return yes;
        };
        walkBlocks(probe, findAnchorPage(probe, VTABLE).page);
        assert.equal(refusedPagesIn(refused, base + 0x2a8000n, base + 0x2b9000n), 17);
        console.log("     " + state.probes + " probes, " + state.accepted + " accepted, " +
            kib(state.copied) + " copied by probes, largest " + kib(state.largest));
    });
    await suite.test("findAnchorPage: the address itself, a limit, and nothing asked above", async () => {
        const {ok, state} = makeOk(MEASURED);
        // A vtable in a block RO reads (a kernel image without the locked block).
        assert.deepEqual(findAnchorPage(ok, base + 0x250000n), {page: base + 0x250000n, steps: 0n});
        assert.equal(state.probes, 1);
        // The last page within the limit is found, one further is not.
        assert.deepEqual(findAnchorPage(ok, base + 0x2a7000n + 4n * PAGE, 4), {page: base + 0x2a7000n, steps: 4n});
        assert.equal(findAnchorPage(ok, base + 0x2a7000n + 5n * PAGE, 4), null);
        // Nothing readable within the limit (unmapped, above .bss): null,
        // after exactly limit + 1 probes, none of them below the start.
        const far = base + 0x22c0000n + BigInt(DEFAULT_ANCHOR_SCAN + 2) * PAGE;
        const before = state.probes;
        assert.equal(findAnchorPage(ok, far, DEFAULT_ANCHOR_SCAN), null);
        assert.equal(state.probes - before, DEFAULT_ANCHOR_SCAN + 1);
        assert.equal(findAnchorPage(ok, far, 3), null);
        assert.equal(state.probes - before, DEFAULT_ANCHOR_SCAN + 5);
        assert([...state.asked].every((at) => at <= far), "asked above the start");
        // Nothing anywhere: stops at the first page, never asks below it.
        const nothing = makeOk([]);
        assert.equal(findAnchorPage(nothing.ok, 0x3000n, 10), null);
        assert.deepEqual([...nothing.state.asked], [0x3000n, 0x2000n, 0x1000n, 0n]);
    });
    await suite.test("blockIndexAt: the block holding the page, or -1", async () => {
        const blocks = asBlocks([[base, base + 0x1000n], [base + 0x1000n, base + 0x2000n]]);
        blocks.push({start: base + 0x2000n, end: null});
        assert.equal(blockIndexAt(blocks, base), 0);
        assert.equal(blockIndexAt(blocks, base + 0x1fffn & ~0xfffn), 1);
        assert.equal(blockIndexAt(blocks, base + 0x900000n), 2);
        assert.equal(blockIndexAt(blocks, base - PAGE), -1);
        assert.equal(blockIndexAt(blocks, base + 0x1000n - PAGE), 0);
    });

    // -- The plan ---------------------------------------------------------------
    const measuredBlocks = [
        {start: base, end: base + 0x24e000n}, {start: base + 0x24e000n, end: base + 0x2a8000n},
        {start: base + 0x2b9000n, end: null}];
    await suite.test("plan: names from the anchor's block, measured layout", async () => {
        const plan = planFromAnchor(measuredBlocks, 1, {dataWindow: 0x100000});
        assert.deepEqual(plan.map((p) => p.role), ["text", "rodata", "data"]);
        assert.deepEqual(plan.map((p) => p.size), [0x24e000n, 0x5a000n, null]);
        assert.deepEqual(plan.map((p) => p.dumpSize), [0x24e000n, 0x5a000n, 0x100000n]);
        assert.deepEqual(plan.map((p) => p.start), [base, base + 0x24e000n, base + 0x2b9000n]);
    });
    await suite.test("plan: nothing readable under .rodata leaves no .text", async () => {
        const plan = planFromAnchor(measuredBlocks.slice(1), 0, {dataWindow: 0x100000});
        assert.deepEqual(plan.map((p) => p.role), ["rodata", "data"]);
        assert.deepEqual(plan.map((p) => p.dumpSize), [0x5a000n, 0x100000n]);
    });
    await suite.test("plan: blocks under .text get the small window, blocks above .data the data window", async () => {
        const blocks = asBlocks([[base - 0x30000n, base], [base, base + 0x24e000n],
            [base + 0x24e000n, base + 0x2a8000n], [base + 0x2b9000n, base + 0x2bd000n],
            [base + 0x2bd000n, base + 0x4000000n]]);
        const plan = planFromAnchor(blocks, 2, {dataWindow: 0x100000});
        assert.deepEqual(plan.map((p) => p.role), ["below-text1", "text", "rodata", "data", "data2"]);
        assert.deepEqual(plan.map((p) => p.dumpSize),
            [BigInt(DEFAULT_EXTRA_WINDOW), 0x24e000n, 0x5a000n, 0x4000n, 0x100000n]);
        assert.equal(blockRole(0, -1), "rodata");
        assert.equal(blockRole(4, 1), "data2");
        assert.equal(blockRole(5, 1), "data3");
    });
    await suite.test("plan: an open block is cut at the window whatever its name", async () => {
        // The anchor's block, open: .rodata by place, cut like .data.
        const plan = planFromAnchor([{start: base, end: null}], 0, {dataWindow: 0x100000});
        assert.deepEqual([plan[0].role, plan[0].size, plan[0].dumpSize], ["rodata", null, 0x100000n]);
        // A block open under a closed one: .text by place, and cut the same.
        const pair = planFromAnchor([{start: base, end: null},
            {start: base + 0x800000n, end: base + 0x900000n}], 1, {dataWindow: 0x40000});
        assert.deepEqual([pair[0].role, pair[0].size, pair[0].dumpSize], ["text", null, 0x40000n]);
        assert.deepEqual([pair[1].role, pair[1].dumpSize], ["rodata", 0x100000n]);
    });
    await suite.test("plan: the same as the first build's wherever both put .text in the same block", async () => {
        // The first build (fsdump-blocks.mjs planDump) named .text from the
        // vtable it read at its anchor; this build names it as the block
        // under the anchor's. Given the same .text, the two must agree on
        // every block: same names, same amounts. (It only holds when the
        // vtable sits in .rodata; on the measured layout RO cannot read it.)
        const layouts = [
            [asBlocks(kit), 0],
            [asBlocks([[base - 0x10000n, base], ...kit]), 1],
            [asBlocks([kit[0], kit[1], kit[2], [base + 0x5000000n, base + 0x6000000n]]), 0],
            [asBlocks([kit[0], kit[1], [base + 0x2b0000n, base + 0x2b4000n],
                [base + 0x2b4000n, base + 0x4000000n]]), 0]];
        for (const [blocks, textIndex] of layouts) {
            const pointers = Array.from({length: 16}, (_, i) =>
                blocks[textIndex].start + 0x1000n + BigInt(i) * 0x40n);
            assert.equal(locateText(blocks, pointers).base, textIndex, "the first build's verdict");
            const strip = (plan) => plan.map(({role, start, size, dumpSize}) => ({role, start, size, dumpSize}));
            assert.deepEqual(strip(planFromAnchor(blocks, textIndex + 1, {dataWindow: 0x100000})),
                strip(planDump(blocks, {dataWindow: 0x100000, pointers})));
        }
        // With the anchor one block lower, the names differ: a sign that the
        // comparison above can fail.
        const blocks = asBlocks(kit);
        assert.notDeepEqual(planFromAnchor(blocks, 0, {}).map((p) => p.role),
            planDump(blocks, {pointers: []}).map((p) => p.role));
    });

    // -- What the names rest on -------------------------------------------------
    await suite.test("BTI instructions: bti, bti j, bti c, bti jc, and nothing else", async () => {
        assert.deepEqual(BTI_INSTRUCTIONS, [0xd503241f, 0xd503245f, 0xd503249f, 0xd50324df]);
        for (const word of BTI_INSTRUCTIONS) {
            assert.equal(isBtiInstruction(word), true);
            assert.equal(isBtiInstruction(BigInt(word)), true, "as the loader reads it, a BigInt");
        }
        // The kit read `bti c; sub sp, sp, #0x20; ...` at image+0x1201b0.
        assert.equal(isBtiInstruction(0xd503245fn), true);
        assert.equal(isBtiInstruction(0xd10083ffn), false, "sub sp, sp, #0x20");
        for (const word of [0xd503201fn, 0xd503241en, 0xd503249en, 0xd503249cn, 0xd503241en, 0xd503245en,
            0xd50324dfn ^ 1n, 0n, 0xffffffff, 0xd503245fn << 1n])
            assert.equal(isBtiInstruction(word), false, "0x" + word.toString(16));
    });
    await suite.test("refusedPagesIn counts the pages of a range that were refused", async () => {
        const refused = new Set([10n, 11n, 12n, 13n, 14n, 15n, 16n, 20n, 21n]);
        assert.equal(refusedPagesIn(refused, 10n * PAGE, 17n * PAGE), 7);
        assert.equal(refusedPagesIn(refused, 10n * PAGE, 17n * PAGE + 1n), 7);
        assert.equal(refusedPagesIn(refused, 10n * PAGE, 10n * PAGE), 0);
        assert.equal(refusedPagesIn(new Set(), PAGE, 5n * PAGE), 0);
    });

    // -- Framing ----------------------------------------------------------------
    await suite.test("framing: CRC32 against zlib (one-shot, sliced, empty), header words, constants", async () => {
        assert.equal(RO_BAD_REQUEST, 0x1759);
        assert.equal(KERNEL_PERMISSION_DENIED, 0xd401);
        assert.equal(SINK.TAG_LOG, 5);
        assert.deepEqual([SINK.TAG_DATA, SINK.TAG_MANIFEST, SINK.TAG_EOF, SINK.TAG_ABORT], [1, 2, 3, 4]);
        assert.equal(DEFAULT_PROBE_READ * 16n, RO_MAX_READ);
        assert.equal(DEFAULT_ANCHOR_SCAN, 0x400);
        for (const n of [0, 1, 2, 3, 64, 1000]) {
            const bytes = new Uint8Array(n);
            for (let i = 0; i < n; i++) bytes[i] = (i * 37 + 11) & 0xff;
            assert.equal(crc32(bytes), zlib.crc32(bytes) >>> 0, "crc " + n);
        }
        const bytes = new Uint8Array(5001);
        for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 97 + 5) & 0xff;
        for (const slice of [1, 7, 64, 4096, 5001, 9000]) {
            let state = crcStart();
            for (let at = 0; at < bytes.length; at += slice)
                state = crcUpdate(state, bytes.subarray(at, at + slice));
            assert.equal(crcFinish(state), crc32(bytes), "slice " + slice);
        }
        assert.equal(crcFinish(crcStart()), 0);
        assert.deepEqual(frameHeaderWords(1, 5, 0x8000, 0xdeadbeef),
            [0x000000014e533253n, 0x0000800000000005n, 0xdeadbeefn]);
        assert.deepEqual(frameHeaderWords(SINK.TAG_LOG, 0, 12, 0), [0x000000054e533253n, 0x0000000c00000000n, 0n]);
    });
    await suite.test("utf8Bytes is Buffer's UTF-8: ASCII, accents, CJK, emoji, lone surrogates", async () => {
        const samples = ["", "FSD: DUMP COMPLETE", "KH: === kaiHEN start ===",
            "caf\u00e9 na\u00efve, \u20ac \u00a5", "\u65e5\u672c\u8a9e \ud55c\uad6d\uc5b4",
            "\ud83d\ude00 \ud83c\udde9\ud83c\uddea", "mixed \u00e4\u00f6\u00fc \u4e2d\u6587 \ud83d\ude2e\u200d\ud83c\udf08",
            "lone \ud800 surrogate \udc00 pair \ud83d\ude00", "tab\t and quote \" and \\"];
        let seed = 99;
        const rnd = (n) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
        for (let i = 0; i < 300; i++) {
            let text = "";
            for (let k = 0; k < 1 + rnd(12); k++) {
                const point = [rnd(0x80), 0x80 + rnd(0x800), 0x800 + rnd(0xd800 - 0x800),
                    0x10000 + rnd(0x100000 - 0x10000), 0xd800 + rnd(0x800)][rnd(5)];
                text += String.fromCodePoint(point);
            }
            samples.push(text);
        }
        // Buffer.from writes a lone surrogate as U+FFFD; so must the payload.
        assert.deepEqual([...Buffer.from("lone \ud800", "utf8")].slice(5), [0xef, 0xbf, 0xbd]);
        for (const text of samples)
            assert.deepEqual(utf8Bytes(text), [...Buffer.from(text, "utf8")], JSON.stringify(text));
        assert.deepEqual(utf8Bytes("A\u00e9\u20ac\ud83d\ude00"), [0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80]);
    });

    return suite.summary();
}
