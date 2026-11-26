// The third build (src/fsdump3.js): the block RO refuses, read through the
// chain's own endpoint while the chain is paused on a log line.
//
// Two halves.
//   - The rule (src/kaihen/fsdump3-blocks.mjs) under plain node: one range,
//     the one the kit measured, and every other layout refused with the
//     first value that differs.
//   - The real built payload in the fake console, with the chain's endpoint
//     (fake-console.mjs option endpoint), the stand-in chain of the third
//     build (stub-chain3.mjs), and the measured image at the measured sizes.
// What reaches the sink is checked byte for byte against the fake FS, and
// every request the fake IStorage saw is checked against what the chain and
// the dump entry may ask of it.
// Nothing here talks to a console.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {measuredRefusedBlock, mod0OffsetFrom, entryKind, gapsBetween, stashCovers,
    MEASURED, REFUSED_ROLE} from "../../src/kaihen/fsdump3-blocks.mjs";
import {PAGE, isBtiInstruction} from "../../src/kaihen/fsdump2-blocks.mjs";
import {runConsole, buildWithChainStub, verifySink, verifyBytes, dumpFrames, sinkLog,
    dumpReads, framesFor, runSink, FS_BASE, KIT_SPANS, BTI_PROLOGUE, STUB_CHAIN3}
    from "./fake-console.mjs";
import {createSuite} from "./suite.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const hex = (value) => "0x" + BigInt(value).toString(16);

// -- The rule ------------------------------------------------------------------

// The blocks of the measured image as walkBlocks finds them, at the base of
// the dump of 2026-11-24 (fsdumps/20261124-185708).
const BASE = 0x542d600000n;
const TEXT = MEASURED.text, RODATA = MEASURED.rodata, GAP = MEASURED.refused;
const GAP_START = BASE + TEXT + RODATA, GAP_END = GAP_START + GAP;
const measuredBlocks = () => [
    {start: BASE, end: BASE + TEXT, gapBelow: 0n},
    {start: BASE + TEXT, end: GAP_START, gapBelow: 0n},
    {start: GAP_END, end: null, gapBelow: GAP}];
const allRefused = () => {
    const refused = new Set();
    for (let at = GAP_START; at < GAP_END; at += PAGE) refused.add(at / PAGE);
    return refused;
};
// That dump's rootVptr: 0x9420 into the block. (The kit's boot had it at
// 0x7d60: the address is not the same from one boot to the next.)
const VTABLE = BASE + 0x2b1420n;
const ENTRY = MEASURED.entry.map((word) => BigInt(word));
const MOD0 = [MEASURED.mod0.magic, MEASURED.mod0.dynamic, MEASURED.mod0.bssStart,
    MEASURED.mod0.bssEnd].map((word) => BigInt(word));
const ask = (over = {}) => measuredRefusedBlock({blocks: measuredBlocks(), anchorIndex: 1,
    vtable: VTABLE, refused: allRefused(), entryWords: ENTRY, mod0Words: MOD0, ...over});
const REFUSED = (reason) => ({start: null, end: null, size: null, reason});
const ENTRY_REASON = ".text does not start with the measured entry (0x14000003, 0x24e01c, 0x24e050)";
const MOD0_REASON = "MOD0 at image +0x24e01c is not the measured one";
const NO_END_REASON = ".text or .rodata reaches past where its end was looked for, so it is not the measured size";

async function rule() {
    const suite = createSuite("the rule (fsdump3-blocks.mjs)");

    await suite.test("the measured image: the gap above .rodata, 17 pages, and nothing else said", () => {
        assert.deepEqual(ask(), {start: GAP_START, end: GAP_END, size: GAP, reason: null});
        assert.equal(hex(GAP_START - BASE), "0x2a8000");
        assert.equal(hex(GAP_END - BASE), "0x2b9000");
        assert.equal(Number(GAP / PAGE), 17);
        assert.equal(REFUSED_ROLE, "pointers");
    });
    await suite.test("what the kit's boot had, with its own base and its own vtable address", () => {
        // KIT_SPANS: the same four blocks at 0x2537800000, the vtable at 0x2afd60.
        const [text, rodata, locked, data] = KIT_SPANS;
        const refused = new Set();
        for (let at = locked[0]; at < locked[0] + locked[1]; at += PAGE) refused.add(at / PAGE);
        const found = measuredRefusedBlock({anchorIndex: 1, vtable: FS_BASE + 0x2afd60n, refused,
            blocks: [{start: text[0], end: text[0] + text[1], gapBelow: 0n},
                {start: rodata[0], end: rodata[0] + rodata[1], gapBelow: 0n},
                {start: data[0], end: null, gapBelow: locked[1]}],
            // Numbers where read32 answers BigInts: both are taken.
            entryWords: MEASURED.entry.slice(),
            mod0Words: [MEASURED.mod0.magic, MEASURED.mod0.dynamic, MEASURED.mod0.bssStart,
                MEASURED.mod0.bssEnd]});
        assert.deepEqual(found, {start: locked[0], end: locked[0] + locked[1], size: locked[1], reason: null});
    });

    const refusals = [
        ["no block under .rodata", {blocks: measuredBlocks().slice(1), anchorIndex: 0},
            ".text does not lie directly under .rodata"],
        ["a page RO refuses between .text and .rodata", {blocks: [
            {start: BASE, end: BASE + TEXT - PAGE, gapBelow: 0n},
            {start: BASE + TEXT, end: GAP_START, gapBelow: PAGE}, measuredBlocks()[2]]},
            ".text does not lie directly under .rodata"],
        [".text one page short", {blocks: [
            {start: BASE, end: BASE + TEXT - PAGE, gapBelow: 0n},
            {start: BASE + TEXT - PAGE, end: GAP_START, gapBelow: 0n}, measuredBlocks()[2]]},
            ".text is 0x24d000 bytes long, not the measured 0x24e000"],
        [".text one page long", {blocks: [
            {start: BASE, end: BASE + TEXT + PAGE, gapBelow: 0n},
            {start: BASE + TEXT + PAGE, end: GAP_START, gapBelow: 0n}, measuredBlocks()[2]]},
            ".text is 0x24f000 bytes long, not the measured 0x24e000"],
        [".rodata one page short", {blocks: [measuredBlocks()[0],
            {start: BASE + TEXT, end: GAP_START - PAGE, gapBelow: 0n},
            {start: GAP_END, end: null, gapBelow: GAP + PAGE}]},
            ".rodata is 0x59000 bytes long, not the measured 0x5a000"],
        [".rodata one page long", {blocks: [measuredBlocks()[0],
            {start: BASE + TEXT, end: GAP_START + PAGE, gapBelow: 0n},
            {start: GAP_END, end: null, gapBelow: GAP - PAGE}]},
            ".rodata is 0x5b000 bytes long, not the measured 0x5a000"],
        ["no block above .rodata", {blocks: measuredBlocks().slice(0, 2)},
            "RO reads no block above .rodata, so the block it refuses there has no known end"],
        [".rodata reaching past where its end was looked for", {blocks: [measuredBlocks()[0],
            {start: BASE + TEXT, end: null, gapBelow: 0n}]}, NO_END_REASON],
        ["the gap one page short", {blocks: [measuredBlocks()[0], measuredBlocks()[1],
            {start: GAP_END - PAGE, end: null, gapBelow: GAP - PAGE}]},
            "the gap above .rodata is 0x10000 bytes long, not the measured 0x11000"],
        ["the gap one page long", {blocks: [measuredBlocks()[0], measuredBlocks()[1],
            {start: GAP_END + PAGE, end: null, gapBelow: GAP + PAGE}]},
            "the gap above .rodata is 0x12000 bytes long, not the measured 0x11000"],
        ["a page of the gap RO was not asked about",
            {refused: new Set([...allRefused()].slice(1))},
            "RO was not refused for every page of the gap above .rodata"],
        ["a page of the gap that RO reads", {refused: new Set([...allRefused()]
            .filter((page) => page !== (GAP_START + 8n * PAGE) / PAGE))},
            "RO was not refused for every page of the gap above .rodata"],
        ["the vtable in .rodata", {vtable: BASE + TEXT + PAGE},
            "the vtable address " + hex(BASE + TEXT + PAGE) + " is not in the gap above .rodata"],
        ["the vtable in the block above", {vtable: GAP_END},
            "the vtable address " + hex(GAP_END) + " is not in the gap above .rodata"],
        ["the vtable below .text", {vtable: BASE - 8n},
            "the vtable address " + hex(BASE - 8n) + " is not in the gap above .rodata"],
        ["the entry words not read", {entryWords: null}, ENTRY_REASON],
        ["one entry word", {entryWords: ENTRY.slice(0, 2)}, ENTRY_REASON],
        ["the branch differs", {entryWords: [0x14000004n, ENTRY[1], ENTRY[2]]}, ENTRY_REASON],
        ["MOD0's offset differs", {entryWords: [ENTRY[0], 0x24e018n, ENTRY[2]]}, ENTRY_REASON],
        ["the second offset differs", {entryWords: [ENTRY[0], ENTRY[1], 0x24e054n]}, ENTRY_REASON],
        ["MOD0 not read", {mod0Words: null}, MOD0_REASON],
        ["MOD0's magic differs", {mod0Words: [0x30444f4en, MOD0[1], MOD0[2], MOD0[3]]}, MOD0_REASON],
        ["MOD0's .dynamic offset differs", {mod0Words: [MOD0[0], 0x6a4d0n, MOD0[2], MOD0[3]]}, MOD0_REASON],
        ["MOD0's bss start differs", {mod0Words: [MOD0[0], MOD0[1], 0x6bfe0n, MOD0[3]]}, MOD0_REASON],
        ["MOD0's bss end differs", {mod0Words: [MOD0[0], MOD0[1], MOD0[2], 0xfb07e8n]}, MOD0_REASON]
    ];
    for (const [name, over, reason] of refusals)
        await suite.test("not read: " + name, () =>
            assert.deepEqual(ask(over), REFUSED(reason)));
    await suite.test("read: the vtable at either end of the gap, inside it", () => {
        for (const vtable of [GAP_START, GAP_END - 8n])
            assert.equal(ask({vtable}).reason, null);
    });

    await suite.test("MOD0's offset: inside .rodata, with its 16 bytes clear of the end", () => {
        const low = Number(TEXT), high = Number(TEXT + RODATA);
        assert.equal(mod0OffsetFrom(ENTRY, TEXT, RODATA), 0x24e01cn);
        // as Numbers, and with a Number for the first word
        assert.equal(mod0OffsetFrom(MEASURED.entry, Number(TEXT), Number(RODATA)), 0x24e01cn);
        assert.equal(mod0OffsetFrom([ENTRY[0], BigInt(low)], TEXT, RODATA), BigInt(low));
        // the last offset whose 16 bytes lie inside
        assert.equal(mod0OffsetFrom([ENTRY[0], BigInt(high - 16)], TEXT, RODATA), BigInt(high - 16));
        // one word past it, and the whole way out of .rodata
        for (const offset of [high - 12, high - 4, high, 0x400000, 0xffffffff])
            assert.equal(mod0OffsetFrom([ENTRY[0], BigInt(offset)], TEXT, RODATA), null, hex(offset));
        // into .text
        assert.equal(mod0OffsetFrom([ENTRY[0], 0x1000n], TEXT, RODATA), null);
        assert.equal(mod0OffsetFrom([ENTRY[0], 0n], TEXT, RODATA), null);
    });
    await suite.test("MOD0's offset: no offset from anything but the measured branch", () => {
        assert.equal(mod0OffsetFrom([0xd503245fn, 0x24e01cn], TEXT, RODATA), null);
        assert.equal(mod0OffsetFrom([0x14000004n, 0x24e01cn], TEXT, RODATA), null);
        assert.equal(mod0OffsetFrom([0x14000003n], TEXT, RODATA), null);
        assert.equal(mod0OffsetFrom(null, TEXT, RODATA), null);
        assert.equal(mod0OffsetFrom([0x14000003n, -1n], TEXT, RODATA), null);
    });

    await suite.test("what the start of .text says it is", () => {
        const [b0, b1, b2, b3] = BTI_PROLOGUE;
        const bti = BigInt((b0 | b1 << 8 | b2 << 16 | b3 << 24) >>> 0);
        assert.equal(hex(bti), "0xd503245f");
        assert.equal(isBtiInstruction(bti), true);
        assert.equal(entryKind([bti], TEXT, RODATA), "bti");
        assert.equal(entryKind(ENTRY, TEXT, RODATA), "crt0");
        // as Numbers
        assert.equal(entryKind(MEASURED.entry.slice(), TEXT, RODATA), "crt0");
        // the branch alone says nothing, nor does it over offsets that are
        // not both inside .rodata
        assert.equal(entryKind([ENTRY[0]], TEXT, RODATA), "neither");
        assert.equal(entryKind([ENTRY[0], ENTRY[1], 0x1000n], TEXT, RODATA), "neither");
        assert.equal(entryKind([ENTRY[0], TEXT + RODATA, ENTRY[2]], TEXT, RODATA), "neither");
        // pacibsp, the prologue the kit read at image+0x1201b0: not an entry
        assert.equal(entryKind([0xd503237fn], TEXT, RODATA), "neither");
        assert.equal(entryKind([], TEXT, RODATA), "unknown");
        assert.equal(entryKind(null, TEXT, RODATA), "unknown");
    });

    await suite.test("the gaps between blocks, each with its neighbours", () => {
        const [a, b, c, d] = [{start: 0n, end: 0x1000n}, {start: 0x2000n, end: 0x3000n},
            {start: 0x3000n, end: 0x4000n}, {start: 0x7000n, end: 0x8000n}];
        [a, b, c, d].forEach((block, index, all) =>
            block.gapBelow = index === 0 ? 0n : block.start - all[index - 1].end);
        assert.deepEqual(gapsBetween([a, b, c, d]), [
            {start: 0x1000n, end: 0x2000n, size: 0x1000n, below: 0, above: 1},
            {start: 0x4000n, end: 0x7000n, size: 0x3000n, below: 2, above: 3}]);
        assert.deepEqual(gapsBetween([a]), []);
        assert.deepEqual(gapsBetween([a, {...c, start: 0x1000n, gapBelow: 0n}]), []);
    });

    await suite.test("a stash is for exactly one gap", () => {
        const gap = {start: GAP_START, end: GAP_END, size: GAP};
        const stash = {start: hex(GAP_START), end: hex(GAP_END), bytes: new Array(Number(GAP)).fill(1)};
        assert.equal(stashCovers(stash, gap), true);
        assert.equal(stashCovers({...stash, start: GAP_START, end: GAP_END}, gap), true, "numbers for addresses");
        assert.equal(stashCovers(stash, {...gap, start: GAP_START - PAGE}), false);
        assert.equal(stashCovers(stash, {...gap, end: GAP_END + PAGE}), false);
        assert.equal(stashCovers({...stash, bytes: stash.bytes.slice(1)}, gap), false, "a byte short");
        assert.equal(stashCovers({...stash, bytes: stash.bytes.concat([1])}, gap), false, "a byte long");
        assert.equal(stashCovers({...stash, bytes: {length: Number(GAP)}}, gap), false, "not an array");
        assert.equal(stashCovers(null, gap), false);
        assert.equal(stashCovers(stash, {start: GAP_START, end: GAP_END}), false, "no size to compare");
    });

    // The constants, against what the console gave. The dump is not in the
    // tree (fsdumps/ is ignored): where it is not, this says so and passes.
    const dump = path.join(ROOT, "fsdumps", "20261124-185708");
    const dumped = fs.existsSync(path.join(dump, "text.bin")) &&
        fs.existsSync(path.join(dump, "manifest.json"));
    await suite.test("MEASURED is what the dump of 2026-11-24 18:57 holds" +
        (dumped ? "" : " (that dump is not on this machine: skipped)"), () => {
        if (!dumped) return;
        const text = fs.readFileSync(path.join(dump, "text.bin"));
        const rodata = fs.readFileSync(path.join(dump, "rodata.bin"));
        const manifest = JSON.parse(fs.readFileSync(path.join(dump, "manifest.json"), "utf8"));
        assert.equal(text.length, Number(TEXT), ".text as dumped is MEASURED.text long");
        assert.equal(rodata.length, Number(RODATA));
        assert.deepEqual([text.readUInt32LE(0), text.readUInt32LE(4), text.readUInt32LE(8)], MEASURED.entry);
        // The first entry word names MOD0's place in the image: 0x1c into
        // .rodata, where the module's headers are.
        const mod0 = MEASURED.entry[1] - Number(TEXT);
        assert.equal(mod0, 0x1c);
        assert.equal(rodata.readUInt32LE(mod0), MEASURED.mod0.magic);
        assert.deepEqual([4, 8, 12].map((at) => rodata.readUInt32LE(mod0 + at)),
            [MEASURED.mod0.dynamic, MEASURED.mod0.bssStart, MEASURED.mod0.bssEnd]);
        const [first, second] = manifest.blocks;
        assert.equal(BigInt(first.size), TEXT);
        assert.equal(BigInt(second.size), RODATA);
        assert.equal(BigInt(second.start) - BigInt(first.start), TEXT);
        assert.equal(manifest.skipped.length, 1);
        const [skipped] = manifest.skipped;
        assert.equal(BigInt(skipped.bytes), GAP);
        assert.equal(BigInt(skipped.start) - BigInt(first.start), TEXT + RODATA);
        assert.equal(BigInt(skipped.end) - BigInt(skipped.start), GAP);
        const vtable = BigInt(manifest.vtable) - BigInt(first.start);
        assert(vtable >= TEXT + RODATA && vtable < TEXT + RODATA + GAP, hex(vtable));
        // MOD0's own account: .dynamic lies in the block, 0x104d4 into it.
        assert.equal(Number(TEXT) + MEASURED.mod0.dynamic - Number(TEXT + RODATA), 0x104d4);
        assert.equal(manifest.version, 2, "that dump is the second build's");
    });

    return suite.summary();
}

// -- The payload, with the endpoint --------------------------------------------

const WINDOW = 0x10000;
const FS_PROCESS = 0x5151;
// A boot that has not launched: the tracked list the promotion and the
// chain's early stages leave, without the FS process handle, which the chain
// exports later (the stand-in does the same).
const BEFORE_LAUNCH = [{handle: 0x7777, label: "sdcard"}, {handle: 0x5252, label: "export-FS sm session"},
    {handle: 0x5353, label: "pm:shell"}, {handle: 0x5454, label: "pm:dmnt"}];
const fsd = (h) => h.lines.filter((l) => l.startsWith("FSD:"));
// The chain's own hex() prints in capitals.
const cap = (value) => "0x" + BigInt(value).toString(16).toUpperCase();
const READ = "FSD: read 0x11000 bytes through the chain's endpoint";
// The stand-in chain, the endpoint, and the measured image at the measured sizes.
const boot = (options = {}) => runConsole({entry: STUB_CHAIN3, kit: true, image: "measured", endpoint: true,
    fsdump: {chain: true, dataWindow: WINDOW}, tracked: BEFORE_LAUNCH,
    extra: {__STUB_MODE: "ok", ...(options.extra || {})}, ...options});
const spans = (list) => list.map(([offset, size, kind]) => [FS_BASE + BigInt(offset), BigInt(size), ...kind]);
const CODE_X = [3, 4, 0], CODE_R = [3, 1, 0], LOCKED = [4, 1, 0x10], DATA = [4, 3, 0];

// What the fake IStorage saw, in order.
const seen = (h) => h.endpoint.ops.map((op) => ({op: op.op, where: op.where,
    at: op.where === "data" ? op.address : op.offset, size: op.size,
    ...(op.value === undefined ? {} : {value: op.value})}));
// The chain's own use of the endpoint, before the dump entry's: armEndpoint
// (kaihen/endpoint.mjs) and the read the stand-in makes after it.
const chainOwn = (h) => {
    const ep = h.endpoint, entry = BigInt(ep.dataEntry), field = entry + 0x20n;
    return [
        {op: "read", where: "control", at: 0n, size: 0x30n},
        {op: "read", where: "control", at: entry, size: 0x30n},
        {op: "read", where: "control", at: entry, size: 0x30n},
        {op: "write", where: "control", at: field, size: 8n, value: ep.owner},
        {op: "read", where: "control", at: field, size: 8n},
        {op: "read", where: "data", at: ep.owner, size: 0x78n},
        {op: "read", where: "control", at: entry, size: 0x30n},
        {op: "write", where: "control", at: field, size: 8n, value: ep.array},
        {op: "read", where: "control", at: field, size: 8n},
        {op: "read", where: "control", at: entry, size: 0x30n},
        {op: "write", where: "control", at: field, size: 8n, value: BigInt(h.layout.table)},
        {op: "read", where: "control", at: field, size: 8n},
        {op: "read", where: "data", at: BigInt(h.layout.table), size: 0x18n}];
};
const RETIRE = [
    {op: "invalidate", where: null, at: 0n, size: 0x8000n},
    {op: "write", where: "file", at: 0n, size: 0x10n}];
// One piece of the block: the descriptor checked, the pointer moved and read
// back, then the bytes.
const piece = (h, start, at, size) => {
    const entry = BigInt(h.endpoint.dataEntry), field = entry + 0x20n;
    return [
        {op: "read", where: "control", at: entry, size: 0x30n},
        {op: "write", where: "control", at: field, size: 8n, value: start + at},
        {op: "read", where: "control", at: field, size: 8n},
        {op: "read", where: "data", at: start + at, size}];
};
const theBlock = (h, start) => [piece(h, start, 0n, 0x4000n), piece(h, start, 0x4000n, 0x4000n),
    piece(h, start, 0x8000n, 0x4000n), piece(h, start, 0xc000n, 0x4000n),
    piece(h, start, 0x10000n, 0x1000n)].flat();
// The chain's two reads through the data bucket, and nothing else.
const chainDataOnly = (h) => assert.deepEqual(
    h.endpoint.ops.filter((op) => op.where === "data").map((op) => [op.address, op.size]),
    [[h.endpoint.owner, 0x78n], [BigInt(h.layout.table), 0x18n]]);
// The pointer is where the chain's last read left it when the chain retires
// the endpoint, and the endpoint was retired once, as the chain does it.
const leftAsFound = (h) => {
    assert.equal(h.endpoint.pointerAtInvalidate, BigInt(h.layout.table), "the pointer at the invalidate");
    assert.equal(h.endpoint.invalidates, 1);
    assert.deepEqual(seen(h).slice(-2), RETIRE);
    // The alias is gone before the 0x42 write: that write reached the file.
    assert.deepEqual([...h.endpoint.backing.subarray(0, 16)], new Array(16).fill(0x42));
    assert.deepEqual(h.endpoint.faults, []);
};
// What the run leaves: no socket, no ro:dmnt session, the core API object
// gone, and the FS process handle still the chain's to close (the stand-in
// closes it at its end; the entry's retainer holds it).
const leftClean = (h) => {
    assert.equal(h.socketsOpen, 0, "sockets left open");
    assert.equal([...h.handles.values()].filter((v) => v.kind === "ro:dmnt").length, 0,
        "the ro:dmnt session was left open");
    assert.equal(h.after.hasCoreApi, false, "__CIVSWITCH_CORE_API__ was not removed");
    assert(h.handles.has(FS_PROCESS), "the FS process handle was closed");
    assert(h.handles.has(0x5252) && h.handles.has(0x5353) && h.handles.has(0x5454) && h.handles.has(0x7777),
        "a handle the chain left was closed");
    // What was not released is the core's: allocPage keeps a page for the
    // endpoint's two buffers and for the RETIRE's, and every IStorage call
    // of the core's helpers keeps its packet (memory.js allocRawTracked, as
    // the chain's own calls do). Nothing of the dump's is left.
    const open = h.allocations.filter((a) => !a.freed);
    const sizes = open.map((a) => a.bytes).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    assert.deepEqual(sizes.slice(0, 3), [0x3000n, 0x3000n, 0x3000n], "three pages: " + sizes.map(String));
    assert.deepEqual(sizes.slice(3), new Array(h.endpoint.ops.length).fill(0x4000n),
        "one packet per storage operation, and nothing else");
};

async function payload() {
    const suite = createSuite("the block RO refuses, through the endpoint (src/fsdump3.js)");
    await buildWithChainStub({entry: "src/fsdump3.js", stub: "stub-chain3.mjs", key: STUB_CHAIN3});

    // 1. The whole of it, on the measured image.
    await suite.test("measured image: the block is read in the chain's pause, the pointer put back, and no range of the dump left out", async () => {
        const h = await boot();
        assert.equal(h.error, null, h.error && h.error.stack);
        const B = FS_BASE, start = B + TEXT + RODATA, end = start + GAP;
        const table = BigInt(h.layout.table);
        const word = (offset) => "0x" + h.fsImage(B + BigInt(offset), 4n).readUInt32LE(0).toString(16);
        const lines = h.lines;
        const place = (line) => {
            const at = lines.indexOf(line);
            assert(at >= 0, "no such line: " + line + "\n" + lines.join("\n"));
            return at;
        };
        const logged = fsd(h);
        assert.deepEqual(logged.slice(0, -1), [
            "FSD: sink 10.1.2.3:39390 connected; this log also goes there",
            "FSD: no FS process handle yet; starting kaiHEN and keeping it",
            "FSD: RO refuses 0x11000 bytes at " + hex(start) + ", between .rodata and the block above it, " +
                "and the image is the measured one: reading it through the chain's endpoint",
            READ + " in 5 pieces, first word " + word(TEXT + RODATA) + "; the endpoint's pointer is back on " +
                hex(table),
            "FSD: FS pid 8 (from pm): RO read table at " + hex(table),
            "FSD: RO refuses the vtable address " + hex(B + 0x2afd60n) + " and the 8 pages above " +
                hex(B + 0x2a7000n) + ": reading from there",
            "FSD: text " + hex(B) + " +0x24e000",
            "FSD: rodata " + hex(B + TEXT) + " +0x5a000",
            "FSD: data " + hex(end) + " (end not followed: at least " + hex(WINDOW) + " long) " +
                "(0x11000 below it, in the dump: read through the chain's endpoint), dumping " + hex(WINDOW),
            "FSD: text starts with 0x14000003, a branch over the image offsets 0x24e01c and 0x24e050: " +
                "the entry of a module whose headers are in .rodata",
            "FSD: pointers " + hex(start) + " +0x11000 (the block RO refuses for its attributes, " +
                "read through the chain's endpoint)",
            "FSD: text sent, 74 frames, 0x24e000 bytes",
            "FSD: rodata sent, 86 frames, 0x2a8000 bytes",
            "FSD: pointers sent, 89 frames, 0x2b9000 bytes",
            "FSD: data sent, 91 frames, 0x2c9000 bytes"]);
        assert.match(logged.at(-1),
            /^FSD: DUMP COMPLETE 91 frames, 0x2c9000 bytes, \d+ RO requests, [\d.]+ s$/);
        assert.equal(lines.filter((l) => l.startsWith("FSD: WARNING") || l.startsWith("FSD: FAILED")).length, 0,
            lines.join("\n"));
        // In the chain's pause: after it armed the endpoint, before its line.
        const read = lines.findIndex((l) => l.startsWith(READ));
        assert(read > place("KH: endpoint re-armed array=" + cap(h.endpoint.array) +
            " owner=" + cap(h.endpoint.owner)));
        assert(read < place("KH: === HEN IS RUNNING ==="), lines.join("\n"));
        assert(read < place("KH: stub chain: endpoint retired"));
        assert.deepEqual(sinkLog(h), lines, "the sink's log is the loader's log, line for line");

        // The dump: four blocks, bottom-up, nothing of what it takes left out.
        const {manifest, files, summary} = verifySink(h);
        assert.equal(manifest.version, 3);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "pointers", "data"]);
        assert.deepEqual(manifest.blocks.map((b) => b.start), [hex(B), hex(B + TEXT), hex(start), hex(end)]);
        assert.deepEqual(manifest.blocks.map((b) => b.size), ["0x24e000", "0x5a000", "0x11000", null]);
        assert.deepEqual(manifest.blocks.map((b) => b.dumpSize), ["0x24e000", "0x5a000", "0x11000", hex(WINDOW)]);
        assert.deepEqual(manifest.blocks.map((b) => b.gapBelow), ["0x0", "0x0", "0x0", "0x11000"]);
        assert.deepEqual(manifest.blocks.map((b) => b.frames),
            [framesFor(0x24e000), framesFor(0x5a000), framesFor(0x11000), framesFor(WINDOW)]);
        assert.deepEqual(manifest.blocks.map((b) => b.frames), [74, 12, 3, 2]);
        assert.deepEqual(manifest.blocks.map((b) => b.source), ["ro", "ro", "endpoint", "ro"]);
        assert.deepEqual(manifest.blocks.map((b) => b.reads), [1, 1, 0, 1]);
        assert.deepEqual(manifest.blocks.map((b) => b.firstWord),
            ["0x14000003", word(TEXT), word(TEXT + RODATA), word(TEXT + RODATA + GAP)]);
        assert.deepEqual([manifest.vtableInDump, manifest.textConfirmed, manifest.skipped, manifest.warnings],
            [true, true, [], []]);
        assert.equal(summary.frames, 91);
        assert.equal(summary.bytes, "0x2c9000");
        // The frames of the block: 32 KiB, 32 KiB, 4 KiB.
        const dataFrames = dumpFrames(h).filter((f) => f.tag === 1);
        assert.deepEqual(dataFrames.slice(86, 89).map((f) => f.payload.length), [0x8000, 0x8000, 0x1000]);
        // Every byte, against the image: the vtable is where it was, in the block.
        assert.equal(verifyBytes(h, files), Number(TEXT + RODATA + GAP) + WINDOW);
        const pointers = files.pointers.chunk;
        assert.equal(pointers.length, Number(GAP));
        assert.deepEqual(pointers.subarray(Number(0x2afd60n - (TEXT + RODATA)),
            Number(0x2afd60n - (TEXT + RODATA)) + 128),
            h.fsImage(B + 0x2afd60n, 128n));
        // RO read the three blocks it reads, twice, and never the fourth.
        dumpReads(h, manifest);
        // RO returns no byte of the block. It was asked about every page of the
        // gap, and refused: ranges holds the accepted reads only, so the second
        // check alone could not tell a refusal from a request never made.
        for (let page = start; page < end; page += PAGE)
            assert(h.stats.asked.has(page), "RO was not asked about " + hex(page));
        for (const range of h.stats.ranges)
            assert(!(range.address < end && range.address + range.size > start),
                "RO read " + hex(range.address) + " +" + hex(range.size) + ", inside the block it refuses");

        // What the endpoint was asked, all of it.
        assert.deepEqual(seen(h), [
            ...chainOwn(h),
            // the dump entry, in the chain's pause: the descriptor as it is, then the block
            {op: "read", where: "control", at: BigInt(h.endpoint.dataEntry), size: 0x30n},
            ...theBlock(h, start),
            // the pointer back where the chain's last read left it, by a write and its readback
            {op: "write", where: "control", at: BigInt(h.endpoint.dataEntry) + 0x20n, size: 8n, value: table},
            {op: "read", where: "control", at: BigInt(h.endpoint.dataEntry) + 0x20n, size: 8n},
            ...RETIRE]);
        leftAsFound(h);
        leftClean(h);

        // What the pause left on the boot, for a later payload.
        const stash = h.sandbox.__FSDUMP_STASH;
        assert.deepEqual(Object.keys(stash).sort(),
            ["at", "bytes", "end", "previous", "restored", "source", "start"]);
        assert.deepEqual([stash.start, stash.end, stash.source, stash.previous, stash.restored],
            [hex(start), hex(end), "endpoint", Number(table), true], "previous is a Number, as addresses are on this boot");
        assert.equal(stash.bytes.length, Number(GAP));
        assert(Buffer.from(stash.bytes).equals(pointers));
        // The hook's share of the storage calls: the descriptor, five pieces
        // of four calls, and the two of the restore: 23 packets of 0x4000.
        assert.equal(seen(h).length - chainOwn(h).length - RETIRE.length, 23);
        // The chain module took the retainer, and the chain's ledger is as a
        // finished chain leaves it.
        assert.equal(h.sandbox.__STUB.captured, "live");
        assert(h.after.kh.stages.bootstrap && h.after.kh.stages.complete);
    });

    // 2. Not the measured image: the block stays out, and the log names the
    //    first value that differs. The endpoint is not asked for one byte.
    const ENTRY_REASON = ".text does not start with the measured entry (0x14000003, 0x24e01c, 0x24e050)";
    const MOD0_REASON = "MOD0 at image +0x24e01c is not the measured one";
    // Each: what the image is, the reason, and where the block RO refuses
    // is in it (into the image).
    const refusals = [
        ["the entry's branch differs", {imageWords: [[0, 0x14000004]]}, ENTRY_REASON],
        ["the entry's MOD0 offset differs", {imageWords: [[4, 0x24e018]]}, ENTRY_REASON],
        ["the entry's second offset differs", {imageWords: [[8, 0x24e054]]}, ENTRY_REASON],
        ["MOD0's magic differs", {imageWords: [[0x24e01c, 0x30444f4e]]}, MOD0_REASON],
        ["MOD0's .dynamic offset differs", {imageWords: [[0x24e020, 0x6a4d0]]}, MOD0_REASON],
        ["MOD0's bss start differs", {imageWords: [[0x24e024, 0x6bfe0]]}, MOD0_REASON],
        ["MOD0's bss end differs", {imageWords: [[0x24e028, 0xfb07e8]]}, MOD0_REASON],
        [".text one page short", {spans: spans([[0, 0x24d000, CODE_X], [0x24d000, 0x5a000, CODE_R],
            [0x2a7000, 0x11000, LOCKED], [0x2b8000, 0x2000000, DATA]])},
            ".text is 0x24d000 bytes long, not the measured 0x24e000", 0x2a7000, 0x11000],
        [".rodata one page short", {spans: spans([[0, 0x24e000, CODE_X], [0x24e000, 0x59000, CODE_R],
            [0x2a7000, 0x11000, LOCKED], [0x2b8000, 0x2000000, DATA]])},
            ".rodata is 0x59000 bytes long, not the measured 0x5a000", 0x2a7000, 0x11000],
        ["the gap one page short", {spans: spans([[0, 0x24e000, CODE_X], [0x24e000, 0x5a000, CODE_R],
            [0x2a8000, 0x10000, LOCKED], [0x2b8000, 0x2000000, DATA]])},
            "the gap above .rodata is 0x10000 bytes long, not the measured 0x11000", 0x2a8000, 0x10000],
        ["the gap one page long", {spans: spans([[0, 0x24e000, CODE_X], [0x24e000, 0x5a000, CODE_R],
            [0x2a8000, 0x12000, LOCKED], [0x2ba000, 0x2000000, DATA]])},
            "the gap above .rodata is 0x12000 bytes long, not the measured 0x11000", 0x2a8000, 0x12000],
        ["a page RO refuses between .text and .rodata", {spans: spans([[0, 0x24d000, CODE_X],
            [0x24d000, 0x1000, LOCKED], [0x24e000, 0x5a000, CODE_R], [0x2a8000, 0x11000, LOCKED],
            [0x2b9000, 0x2000000, DATA]])}, ".text does not lie directly under .rodata"],
        ["the small test layout, whatever its first words say", {kit: false},
            ".text is 0x20000 bytes long, not the measured 0x24e000", 0x28000, 0x3000]
    ];
    for (const [name, options, reason, gapAt = 0x2a8000, gapBytes = 0x11000] of refusals)
        await suite.test("not the measured image (" + name + "): the block stays out, and the log says why", async () => {
            const h = await boot(options);
            assert.equal(h.error, null, h.error && h.error.stack);
            const line = "FSD: the block RO refuses is not read through the chain's endpoint: " + reason;
            assert(fsd(h).includes(line), h.lines.join("\n"));
            const start = FS_BASE + BigInt(gapAt);
            assert.equal(fsd(h).filter((l) => l.startsWith("FSD: the block RO refuses")).length, 1);
            assert(!fsd(h).some((l) => l.startsWith(READ)), "nothing was read through the endpoint");
            // The chain went on from its pause, and retired its endpoint.
            const lines = h.lines;
            assert(lines.indexOf(line) < lines.indexOf("KH: === HEN IS RUNNING ==="));
            chainDataOnly(h);
            leftAsFound(h);
            assert.equal(h.sandbox.__FSDUMP_STASH, undefined, "nothing was stashed");
            // The dump is the second build's: three blocks, the gap described.
            const {manifest} = verifySink(h);
            assert(manifest.blocks.every((b) => b.source === "ro" && b.name !== "pointers"));
            assert.equal(manifest.vtableInDump, false);
            // Among the ranges left out is the block RO refuses, whole.
            const pages = BigInt(gapBytes) / PAGE;
            assert.deepEqual(manifest.skipped.filter((gap) => gap.start === hex(start)),
                [{start: hex(start), end: hex(start + BigInt(gapBytes)), bytes: hex(gapBytes),
                    pages: Number(pages), pagesRefused: Number(pages)}], JSON.stringify(manifest.skipped));
            assert(manifest.warnings.some((w) => w.startsWith("the vtables are not in the dump: ")),
                JSON.stringify(manifest.warnings));
            assert.equal(h.stats.closes, 2, "the dump's ro:dmnt session, twice: one survey in the pause, one for the dump");
            leftClean(h);
        });
    await suite.test("not the measured image (no block above .rodata): the block's end is not known", async () => {
        // .data and .bss are not there for RO to read, so the addresses
        // kaiHEN reads (the pid is established on them) have to be in .text.
        const h = await boot({spans: spans([[0, 0x24e000, CODE_X], [0x24e000, 0x5a000, CODE_R],
            [0x2a8000, 0x11000, LOCKED]]),
            controls: {table: FS_BASE + 0x1000n, entry: FS_BASE + 0x1030n, domain: FS_BASE + 0x1040n,
                manager: FS_BASE + 0x1050n, object: FS_BASE + 0x1060n}});
        assert.equal(h.error, null, h.error && h.error.stack);
        const line = "FSD: the block RO refuses is not read through the chain's endpoint: " +
            "RO reads no block above .rodata, so the block it refuses there has no known end";
        assert(fsd(h).includes(line), h.lines.join("\n"));
        assert(!fsd(h).some((l) => l.startsWith(READ)));
        chainDataOnly(h);
        leftAsFound(h);
        const {manifest} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata"]);
        assert.equal(manifest.vtableInDump, false);
    });

    // 3. The endpoint fails in the middle of the block: nothing more is
    //    asked of it, the chain goes on and retires it, and the dump is the
    //    second build's.
    await suite.test("the endpoint fails on the second piece: nothing more is asked of it, the chain retires it, no block", async () => {
        // The fourth read through the data bucket: the chain's two, then the
        // first piece; this is the second piece's.
        const h = await boot({storageResult: (op, n) =>
            op.where === "data" && op.op === "read" && n === 4 ? 0x202 : 0});
        assert.equal(h.error, null, h.error && h.error.stack);
        const start = FS_BASE + TEXT + RODATA;
        assert(fsd(h).includes("FSD: WARNING: the block RO refuses was not read through the chain's " +
            "endpoint: readFs control read failed transport=0x0 result=0x202"), h.lines.join("\n"));
        assert(!fsd(h).some((l) => l.startsWith(READ)));
        const ops = seen(h);
        const failed = ops.findIndex((op) => op.op === "read" && op.where === "data" && op.at === start + 0x4000n);
        assert(failed > 0);
        // The pointer stays on the second piece: it is not put back after a
        // read that failed, and nothing follows until the chain's RETIRE.
        assert.equal(h.endpoint.pointerAtInvalidate, start + 0x4000n);
        assert.deepEqual(ops.slice(failed + 1), RETIRE);
        assert.equal(h.sandbox.__FSDUMP_STASH, undefined);
        const {manifest} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.equal(manifest.vtableInDump, false);
        leftClean(h);
    });

    // 4. The pointer's readback fails: said on the log, and the block is in
    //    the dump all the same. The write before it landed, so the pointer is
    //    where it should be; what the chain's own bookkeeping remembers of it
    //    is not, and the chain asks nothing more of the endpoint.
    await suite.test("the pointer is not put back: said on the log; the block is in the dump all the same", async () => {
        const table = BigInt(FS_BASE + 0x2ba000n);
        // The readback of the write that puts the pointer back: the first
        // read of the pointer field after the block's last piece.
        const h = await boot({storageResult: (op, n, ops) =>
            op.where === "control" && op.op === "read" && op.offset === 0xb0n &&
            ops.filter((done) => done.where === "data").length === 7 ? 0x202 : 0});
        assert.equal(h.error, null, h.error && h.error.stack);
        const start = FS_BASE + TEXT + RODATA;
        assert(fsd(h).includes(READ + " in 5 pieces, first word " +
            "0x" + h.fsImage(start, 4n).readUInt32LE(0).toString(16) + "; the endpoint's pointer is NOT back on " +
            hex(table)), h.lines.join("\n"));
        assert(fsd(h).some((l) => l.startsWith("FSD: WARNING: the endpoint's pointer was not put back on " +
            hex(table) + ": fsdump restore readback control read failed")), h.lines.join("\n"));
        assert.equal(h.endpoint.pointerAtInvalidate, table, "the write landed before its readback failed");
        assert.equal(h.endpoint.invalidates, 1);
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "pointers", "data"]);
        assert.equal(verifyBytes(h, files), Number(TEXT + RODATA + GAP) + WINDOW);
        assert.equal(h.sandbox.__FSDUMP_STASH.restored, false);
    });

    // 5. The limit of the rule. RO's refusal cannot tell a block with
    //    attributes from memory that is not mapped, so a hole inside a gap
    //    that looks like the measured one is read, and faults FS.
    await suite.test("the limit: a hole inside a gap that looks measured is read, and faults", async () => {
        const h = await boot({spans: spans([[0, 0x24e000, CODE_X], [0x24e000, 0x5a000, CODE_R],
            [0x2a8000, 0x8000, LOCKED], [0x2b9000, 0x2000000, DATA]])});
        const start = FS_BASE + TEXT + RODATA;
        assert.deepEqual(h.endpoint.faults.map((op) => [op.address, op.size]), [[start + 0x8000n, 0x4000n]],
            "the third piece, the first page of which is not mapped");
        // The entry's own report of it, and the chain went on to its line.
        assert(fsd(h).some((l) => l.startsWith("FSD: WARNING: the block RO refuses was not read through " +
            "the chain's endpoint: the fake FS faulted: the storage was asked for 0x4000 bytes at " +
            hex(start + 0x8000n) + ", which is not mapped")), h.lines.join("\n"));
        assert(h.lines.includes("KH: === HEN IS RUNNING ==="));
        // On the console nothing works after that; in the fake console the
        // chain's RETIRE is the next request, and fails the same way.
        assert(fsd(h).some((l) => l.startsWith("FSD: FAILED: the fake FS is down: it faulted on ")));
    });

    // 6. The chain fails after its pause: what was read stays on the boot,
    //    there is no dump, and the boot is left as a failed chain leaves it.
    await suite.test("the chain fails after its pause: the block stays stashed on the boot, no dump", async () => {
        let whenTheChainEnded = null;
        const h = await boot({extra: {__STUB_MODE: "fail"},
            onLog: (message, sandbox, asked) => {
                if (message === "KH: stub chain: endpoint retired") whenTheChainEnded = {...asked};
            }});
        assert(whenTheChainEnded, "the stand-in did not log its RETIRE");
        assert.equal(h.error, null);
        const start = FS_BASE + TEXT + RODATA;
        assert(fsd(h).some((l) => l.startsWith(READ)));
        assert.equal(h.sandbox.__FSDUMP_STASH.start, hex(start));
        assert(h.lines.indexOf("FSD: FAILED: KH: stub chain failed on purpose") >
            h.lines.indexOf("KH: === HEN IS RUNNING ==="));
        assert.equal(fsd(h).filter((l) => l.startsWith("FSD: FAILED: ")).length, 1);
        assert.deepEqual(dumpFrames(h), [], "no dump frame");
        // The pause's survey opened and closed one ro:dmnt session and asked
        // RO for the blocks; from the moment the chain ended, nothing was
        // asked of PM or RO: there was no dump.
        assert.equal(h.stats.closes, 2);
        assert.deepEqual({roRequests: h.stats.roRequests, pmRequests: h.stats.pmRequests},
            {roRequests: whenTheChainEnded.roRequests, pmRequests: whenTheChainEnded.pmRequests},
            "nothing asked of PM or RO after the chain ended");
        assert.equal(h.handles.has(FS_PROCESS), false, "the entry closed the handle it had kept");
        assert.equal(h.closed.at(-1), FS_PROCESS, "closed last, by the entry: " + h.closed.map(hex).join(" "));
        assert.equal(h.after.tracked, null, "a failed chain clears the tracked list");
        assert.equal(h.socketsOpen, 0);
        assert.equal(h.after.hasCoreApi, false);
        assert.equal(h.endpoint.invalidates, 1, "the chain retired its endpoint before it failed");
        assert.deepEqual(sinkLog(h), h.lines);
    });

    // 7. A chain that never gives the entry its pause: said after the chain.
    await suite.test("the chain does not pause there: said so, and the dump is the second build's", async () => {
        const h = await boot({extra: {__STUB_MODE: "no-pause"}});
        assert.equal(h.error, null, h.error && h.error.stack);
        const warning = "FSD: WARNING: the chain did not pause where the block RO refuses is read, " +
            "so that block is not in the dump";
        assert.deepEqual(fsd(h).slice(0, 3), [
            "FSD: sink 10.1.2.3:39390 connected; this log also goes there",
            "FSD: no FS process handle yet; starting kaiHEN and keeping it", warning]);
        assert(h.lines.indexOf(warning) > h.lines.indexOf("KH: stub chain: endpoint retired"));
        assert(!fsd(h).some((l) => l.startsWith(READ)));
        chainDataOnly(h);
        leftAsFound(h);
        const {manifest, files} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        assert.equal(verifyBytes(h, files), Number(TEXT + RODATA) + WINDOW);
        leftClean(h);
    });

    // 8. A second payload on the same boot: the block was read once, in the
    //    chain's pause; it is sent again from the stash, and the endpoint,
    //    long retired, is not touched.
    await suite.test("a second payload on the same boot sends the stashed block, and touches nothing else", async () => {
        const h = await boot({runs: 2, fsdump: {chain: true, dataWindow: 0},
            betweenRuns: (sandbox) => {
                sandbox.__FSDUMP = {pcIp: "10.1.2.3", pcPort: 39390, chain: true, dataWindow: WINDOW};
            }});
        assert.equal(h.error, null);
        // The first payload: the chain and the block, then a dump that
        // stops at its own checks, before it opens anything: no frame but
        // the log, whose last lines are the reason and the stack.
        const first = runSink(h, 1), second = runSink(h, 2);
        assert.deepEqual(dumpFrames(h, first), []);
        const firstLog = sinkLog(h, first);
        assert.equal(firstLog.at(-2), "FSD: FAILED: the data window must be between 1 byte and 16 MiB");
        assert.match(firstLog.at(-1), /^\s+at /);
        assert.equal(firstLog.filter((l) => l.startsWith("FSD: FAILED: ")).length, 1);
        assert.equal(h.lines.filter((l) => l.startsWith(READ)).length, 1, "read once");
        assert.equal(h.lines.filter((l) => l.startsWith("FSD: DUMP COMPLETE")).length, 1, "dumped once");
        assert.equal(h.lines.filter((l) => l === "KH: stub chain: endpoint stage").length, 1, "one chain");
        // The second payload: the chain's handle was kept, so no chain, and
        // the dump has the block from the stash.
        const {manifest, files, log} = verifySink(h, second);
        assert.deepEqual(log.filter((l) => l.startsWith("FSD:")).slice(0, 2), [
            "FSD: sink 10.1.2.3:39390 connected; this log also goes there",
            "FSD: FS pid 8 (from pm): RO read table at " + hex(h.layout.table)]);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "pointers", "data"]);
        assert.equal(verifyBytes(h, files), Number(TEXT + RODATA + GAP) + WINDOW);
        // The endpoint: the chain's use, the block, the restore, the RETIRE,
        // and not one request more.
        assert.equal(seen(h).length, chainOwn(h).length + 1 + theBlock(h, 0n).length + 2 + RETIRE.length);
        assert.equal(h.endpoint.invalidates, 1);
        assert.equal(h.stats.closes, 2, "two ro:dmnt sessions: the pause's survey, and the second dump's");
    });

    // 9. The largest data window the payload accepts, 16 MiB, on the measured
    //    blocks: what a run for the rest of .bss sends. The handle is already
    //    kept, so no chain starts and no block comes through the endpoint.
    await suite.test("a 16 MiB data window: four requests of 4 MiB, 598 frames, every byte against the image", async () => {
        const h = await runConsole({entry: "src/fsdump3.js", kit: true, fsdump: {chain: true, dataWindow: 0x1000000}});
        assert.equal(h.error, null, h.error && h.error.stack);
        const {manifest, files, summary} = verifySink(h);
        assert.deepEqual(manifest.blocks.map((b) => b.name), ["text", "rodata", "data"]);
        const data = manifest.blocks[2];
        assert.deepEqual([data.dumpSize, data.reads, data.frames], ["0x1000000", 4, 512]);
        assert.deepEqual([summary.frames, summary.bytes], [598, "0x12a8000"]);
        assert.equal(verifyBytes(h, files), 0x24e000 + 0x5a000 + 0x1000000);
        // The send pass: .text and .rodata in one read each, then the window in
        // four reads of RO's limit, 4 MiB.
        assert.deepEqual(h.stats.ranges.slice(-6).map((r) => r.size),
            [0x24e000n, 0x5a000n, 0x400000n, 0x400000n, 0x400000n, 0x400000n]);
        assert(h.lines.includes("FSD: data 0x2537ab9000 (end not followed: at least 0x1000000 long) " +
            "(gap 0x11000 below), dumping 0x1000000, in 4 reads"), h.lines.join("\n"));
    });

    return suite.summary();
}

export async function run() {
    let failed = await rule();
    failed += await payload();
    return failed;
}
