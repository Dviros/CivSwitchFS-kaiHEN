// kaiHEN port — FS image dump, third build: the half that needs no loader
// globals. On top of fsdump2-blocks.mjs (the second build, which stays as it
// was fired): the one block RO refuses.
//
// Lineage: fsdump2-blocks.mjs of the second build, fired on 2026-11-24 at
// 18:57. That dump has .text, .rodata and a window of .data, and a hole
// where the relocated pointers are: 658 vtable addresses, .dynamic and the
// GOT. RO refuses that block for its attributes and the kernel lets no other
// process map it. The chain's own reader (kaihen/endpoint.mjs readFs) is of
// another kind: FS copies from an address in its own address space, so no
// memory attribute is consulted. The third build uses it, and this file is
// the rule that keeps it safe.
//
// readFs is FS dereferencing a pointer this code chooses. Aimed at memory
// that is not mapped, it faults FS, and with FS the system. RO's refusal
// cannot tell a block with attributes from unmapped memory, so the rule
// does not try to: the endpoint is aimed at one range, the block the kit
// asked the kernel about on 2026-11-11
// (civswitch-kit/port/engine/runs/switch2-xwxVsQ/switch2/process/
// switch2-xwxVsQ-qualification-1794436885415.json: "fsRodata", one block
// at [image+0x2a8000, image+0x2b9000), type 4, permission R, attribute 0x10;
// "fsRodataRead", mapping it answered 0xD401. The kit's names are one block
// off there: its "fsText" is .rodata), and only when everything RO can read
// of the image says it is the image that was measured (MEASURED, and the
// dump of 2026-11-24). Anything else is left out, and the dump says why.
//
// tools/fsdump.mjs runs this file under plain node to test the rule.

import {PAGE, refusedPagesIn, hex, isBtiInstruction} from "./fsdump2-blocks.mjs";

// What two sessions agree on about the FS image: the kit's queries of
// 2026-11-11 (the kernel's own answers) and the dump of 2026-11-24 (what RO
// read, and the sizes of the blocks around what it refused).
export const MEASURED = Object.freeze({
    // .text, [image, image + 0x24e000).
    text: 0x24e000n,
    // .rodata, [image + 0x24e000, image + 0x2a8000): what RO reads of it.
    rodata: 0x5a000n,
    // The block RO refuses, [image + 0x2a8000, image + 0x2b9000): relocated
    // pointers. 17 pages.
    refused: 0x11000n,
    // The first three words of .text: `b .+12`, then two u32 image offsets
    // into .rodata. The first is where MOD0 is.
    entry: Object.freeze([0x14000003, 0x24e01c, 0x24e050]),
    // MOD0 (image + 0x24e01c), as four u32 read there. Its offsets count
    // from the start of .rodata: .dynamic lands inside the refused block, at
    // 0x104d4 from its start.
    mod0: Object.freeze({magic: 0x30444f4d, dynamic: 0x6a4d4, bssStart: 0x6bfe4, bssEnd: 0xfb07ec})
});

// What a block read through the endpoint is called in the dump.
export const REFUSED_ROLE = "pointers";

// The refused block between .rodata and the block above it, when the image
// is the measured one: {start, end, size}. Otherwise {start: null, end: null,
// size: null, reason}, and `reason` names the first thing that differs.
//
//   blocks       what walkBlocks found (fsdump2-blocks.mjs), bottom-up
//   anchorIndex  the index of the block findAnchorPage landed in (.rodata)
//   vtable       fsKaihen.domainLayout.rootVptr, as a BigInt
//   refused      the page numbers RO refused a probe in
//   entryWords   the first three u32 of the block under .rodata, as Numbers
//   mod0Words    the four u32 at the MOD0 the entry words name, as Numbers,
//                or null when they were not read (the offset is not where a
//                module header of this image can be)
// A u32 as a Number, from what read32 answers (a BigInt) or a Number.
const u32 = (word) => Number(word) >>> 0;

export function measuredRefusedBlock({blocks, anchorIndex, vtable, refused, entryWords, mod0Words}) {
    const no = (reason) => ({start: null, end: null, size: null, reason});
    const rodata = blocks[anchorIndex];
    const text = blocks[anchorIndex - 1];
    const above = blocks[anchorIndex + 1];
    if (!text || text.gapBelow !== 0n || text.end !== rodata.start)
        return no(".text does not lie directly under .rodata");
    // A block whose end was not followed has no size to compare.
    if (text.end === null || rodata.end === null)
        return no(".text or .rodata reaches past where its end was looked for, so it is not the measured size");
    const textSize = text.end - text.start;
    if (textSize !== MEASURED.text)
        return no(".text is " + hex(textSize) + " bytes long, not the measured " + hex(MEASURED.text));
    const rodataSize = rodata.end - rodata.start;
    if (rodataSize !== MEASURED.rodata)
        return no(".rodata is " + hex(rodataSize) + " bytes long, not the measured " +
            hex(MEASURED.rodata));
    if (!above)
        return no("RO reads no block above .rodata, so the block it refuses there has no known end");
    const start = rodata.end, end = above.start, size = end - start;
    if (size !== MEASURED.refused)
        return no("the gap above .rodata is " + hex(size) + " bytes long, not the measured " +
            hex(MEASURED.refused));
    const pages = Number(size / PAGE);
    if (refusedPagesIn(refused, start, end) !== pages)
        return no("RO was not refused for every page of the gap above .rodata");
    if (!(vtable >= start && vtable < end))
        return no("the vtable address " + hex(vtable) + " is not in the gap above .rodata");
    if (!entryWords || entryWords.length < 3 ||
            u32(entryWords[0]) !== MEASURED.entry[0] ||
            u32(entryWords[1]) !== MEASURED.entry[1] ||
            u32(entryWords[2]) !== MEASURED.entry[2])
        return no(".text does not start with the measured entry (" +
            MEASURED.entry.map((word) => hex(word)).join(", ") + ")");
    const want = [MEASURED.mod0.magic, MEASURED.mod0.dynamic, MEASURED.mod0.bssStart, MEASURED.mod0.bssEnd];
    if (!mod0Words || mod0Words.length < 4 ||
            mod0Words.some((word, index) => u32(word) !== want[index]))
        return no("MOD0 at image +0x24e01c is not the measured one");
    return {start, end, size, reason: null};
}

// Where MOD0 is, from the entry words: the offset into the image as a BigInt,
// or null when it is not where a module header of this image can be (its 16
// bytes inside .rodata, a block RO reads whole). Nothing is read at an offset
// that is not.
export function mod0OffsetFrom(entryWords, textSize, rodataSize) {
    if (!entryWords || entryWords.length < 2 || u32(entryWords[0]) !== MEASURED.entry[0]) return null;
    const offset = u32(entryWords[1]);
    const low = Number(textSize), high = Number(textSize + rodataSize) - 16;
    return offset >= low && offset <= high ? BigInt(offset) : null;
}

// What the start of .text says about whether it is .text. A kernel image may
// begin with a BTI instruction (the second build's check, unchanged); the
// measured one begins with `b .+12` over two u32 image offsets, both into
// the block above (.rodata holds the module headers). Either is an entry;
// anything else is not confirmed.
export function entryKind(words, textSize, nextSize) {
    if (!words || !words.length) return "unknown";
    if (isBtiInstruction(words[0])) return "bti";
    if (u32(words[0]) === MEASURED.entry[0] && words.length >= 3) {
        const low = Number(textSize), high = Number(textSize + nextSize);
        const inside = (word) => { const value = u32(word); return value >= low && value < high; };
        if (inside(words[1]) && inside(words[2])) return "crt0";
    }
    return "neither";
}

// What lies between consecutive blocks: [{start, end, size, below, above}],
// bottom-up. `below` and `above` are indices into `blocks`.
export function gapsBetween(blocks) {
    const gaps = [];
    for (let index = 1; index < blocks.length; index++) {
        const size = blocks[index].gapBelow;
        if (size === 0n) continue;
        gaps.push({start: blocks[index - 1].end, end: blocks[index].start, size,
            below: index - 1, above: index});
    }
    return gaps;
}

// Whether a stash (what stashRefusedBlock left) is whole and for exactly
// this gap.
export function stashCovers(stash, gap) {
    return Boolean(stash && BigInt(stash.start) === gap.start && BigInt(stash.end) === gap.end &&
        Array.isArray(stash.bytes) && stash.bytes.length === Number(gap.size));
}
