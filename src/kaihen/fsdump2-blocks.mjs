// kaiHEN port — FS image dump, second build: the half that needs no loader
// globals. Block discovery on top of kaiHEN RO's refuse/succeed answer, the
// dump plan, the sink framing and its CRC. tools/fsdump.mjs uses the framing
// on the PC side and runs this file under plain node to test the search.
//
// Lineage: fsdump-blocks.mjs of the first build, which was fired on
// 2026-11-24 at 17:23 and stopped at "no process id below 64 goes with the
// FS process handle", with what that run taught. The first build's files
// stay as they were fired.
//
// What the first build got wrong is where it looked. It started at the
// vtable address fsKaihen.domainLayout.rootVptr and took RO's refusal there
// for a wrong pid. The kit's probes of FS on this console (2026-11-11,
// civswitch-kit/port/engine/runs/switch2-xwxVsQ/switch2/process/,
// *qualification*.json and *process-probe*.json) show what RO meets there:
//
//   image +   size     type  attr  perm
//   0         24e000     3     0     X    .text, execute-only
//   24e000    5a000      3     0     R    .rodata
//   2a8000    11000      4     0x10  R    relocated pointers, the vtables among them
//
// attr 0x10 is MemAttr_IsPermissionLocked (libounce,
// nx/include/switch/kernel/svc.h). RO refuses any block whose attributes
// are not zero (kaihen-src/ro/source/fs_memory.cpp, checkCodeBlock), so the
// vtables are refused whatever the pid; and the kernel refuses to map that
// block into another process at all (the kit's small reader, which makes no
// such check, got 0xD401 for it). The vtable address therefore only says
// where .rodata ENDS: .rodata is the block right below it, so the first page
// at or under the vtable address that RO reads belongs to .rodata.
//
// What RO does read is proven on this console: .text, execute-only or not.
// The kit read, patched and ran code there through the same
// svcMapProcessMemory alias that RO's reader uses, and saw that alias as
// read/write with no attributes.

// kaiHEN RO's private reader (kaihen-src/common/ro_dmnt.h): at most 4 MiB
// per request, and only a range that lies inside ONE block of FS code
// memory. Anything else is refused with a result; RO never touches unmapped
// memory.
export const RO_READ_COMMAND = 0x524f0016;
export const RO_MAX_READ = 0x400000n;

// RO's refusal (ro/source/results.h, RoResult_BadRequest): a malformed
// message, a handle that is not FS's process, a pid that does not match, a
// size out of range, or a range that is not inside one block of FS code
// memory with no attributes. The shipped ro/main loads this value at 18
// sites. Anything else is a real error (0xE401 for a closed handle, a kernel
// or libnx code for a mapping that failed), so a search must not treat it as
// "nothing here".
export const RO_BAD_REQUEST = 0x1759;
// The kernel's answer when it will not map a range into RO
// (KERNELRESULT(PermissionDenied); what the kit's small reader got for the
// permission-locked block).
export const KERNEL_PERMISSION_DENIED = 0xd401;

// What the FS process is on Switch 2 (kaiHEN's ro/source/fs_memory.cpp).
export const FS_PROGRAM_ID = 0x0400000000000000n;

export const PAGE = 0x1000n;

// Frame format shared with CivSwitch/sink_receiver.py: a 20-byte header,
// little-endian, then the payload.
//   u32 magic 0x4E533253 | u32 tag | u32 seq | u32 len | u32 crc32(payload)
// A log frame carries one logged line as UTF-8, without its line end. The
// payload sends one for every line it logs, ahead of the loader's own log:
// that log goes out through the loader's socket and is lost when that fails
// (it returned nothing for the whole first run), while these arrive on the
// connection the dump itself uses.
export const SINK = {
    MAGIC: 0x4E533253,
    TAG_DATA: 1,
    TAG_MANIFEST: 2,
    TAG_EOF: 3,
    TAG_ABORT: 4,
    TAG_LOG: 5
};
export const SINK_HEADER_BYTES = 20;
export const SINK_MAX_PAYLOAD = 0x10000;

// What one search probe may read at once. A probe RO accepts costs it a
// mapping and a copy of the whole range; a probe it refuses costs nothing,
// and block edges are found by refusals as often as by accepts. So probes
// stay small, and only the dump itself reads up to RO_MAX_READ at a time.
export const DEFAULT_PROBE_READ = 0x40000n;

// How far below the vtable address to look for a page RO reads. The
// permission-locked block is 17 pages on the measured firmware; a search
// that has not found .rodata after this is not looking at a kernel image.
export const DEFAULT_ANCHOR_SCAN = 0x400;

// Default windows. RO cannot tell .data from .bss (its answer is the same
// for both), so every block from .data up is cut: .data is a few hundred
// KiB, and .bss is runtime state many MiB long.
export const DEFAULT_FRAME_BYTES = 0x8000;
export const DEFAULT_DATA_WINDOW = 0x100000;
export const DEFAULT_EXTRA_WINDOW = 0x10000;

export function hex(value) {
    return "0x" + BigInt(value).toString(16);
}

// -- Block discovery ----------------------------------------------------------
//
// `ok(address, size)` is RO's answer for a read: true only when the whole
// range lies in one block of FS code memory that RO will read. That one bit
// is enough to find exact block edges, because a range that crosses from one
// block into the next is refused even when both are code.

// End of the block that holds `at`, a page RO has already answered for.
// With a `horizon`, null instead once the block is known to reach that far:
// a block the dump only takes a window from is not worth walking to the end
// of (.data + .bss is tens of MiB).
function blockEnd(ok, at, maxRead, maxSpan, horizon) {
    let base = at;
    for (let walked = 0n; walked < maxSpan; walked += maxRead) {
        // The largest length up to maxRead that RO accepts at `base`.
        let low = PAGE;
        let high = maxRead;
        if (!ok(base, high)) {
            while (high - low > 1n) {
                const middle = low + ((high - low) >> 1n);
                if (ok(base, middle)) low = middle;
                else high = middle;
            }
            const end = base + low;
            // A block that reaches the horizon is open, however it was found.
            return horizon !== undefined && end >= horizon ? null : end;
        }
        // The block reaches at least base + maxRead. One page laid across
        // that line tells whether it is still the same block.
        const next = base + maxRead;
        if (horizon !== undefined && next >= horizon) return null;
        if (!ok(next - PAGE, 2n * PAGE)) {
            let low = PAGE;
            let high = 2n * PAGE;
            while (high - low > 1n) {
                const middle = low + ((high - low) >> 1n);
                if (ok(next - PAGE, middle)) low = middle;
                else high = middle;
            }
            return next - PAGE + low;
        }
        base = next;
    }
    throw new Error("block at " + hex(at) + " is longer than " + hex(maxSpan));
}

// Start of the block that holds `at`.
function blockStart(ok, at, maxRead, maxSpan) {
    // A window that may reach down to `at` has maxRead bytes and must still
    // cover `at`'s own page, or it says nothing about `at`'s block.
    const reach = maxRead - PAGE;
    let base = at;
    for (let walked = 0n; walked < maxSpan; walked += reach) {
        const probe = base - reach;
        if (probe < PAGE || !ok(probe, maxRead)) break;
        base = probe;
    }
    // The start lies in (base - reach, base]: a full window below `base`
    // would have continued the loop.
    let low = base - reach;
    let high = base;
    if (low < PAGE) low = PAGE;
    // Smallest page `s` in [low, high] with ok(s, base - s + PAGE). The
    // answer stays in [low, high]; `low` is only ever moved onto an untested
    // page, so it is tested once more at the end.
    while (high - low > PAGE) {
        const middle = low + ((high - low) / (2n * PAGE)) * PAGE;
        if (ok(middle, base - middle + PAGE)) high = middle;
        else low = middle + PAGE;
    }
    if (low < high && ok(low, base - low + PAGE)) return low;
    return high;
}

// The block that holds `anchor` (any address in it): {start, end}. With
// limits.horizonFromStart, `end` is null when the block reaches that far
// past its start, and nothing is asked about what lies beyond.
export function findBlock(ok, anchor, limits = {}) {
    const maxRead = limits.maxRead || DEFAULT_PROBE_READ;
    const maxSpan = limits.maxSpan || 0x4000000n;
    const at = anchor & ~(PAGE - 1n);
    if (at < PAGE || !ok(at, PAGE))
        throw new Error("anchor page " + hex(at) + " is not FS code memory");
    const start = blockStart(ok, at, maxRead, maxSpan);
    const horizon = limits.horizonFromStart === undefined ?
        undefined : start + BigInt(limits.horizonFromStart);
    return {start, end: blockEnd(ok, at, maxRead, maxSpan, horizon)};
}

// Distances to try when looking past a gap: every page up to `linearGap`,
// then every 16 pages (the smallest segment worth a dump is wider than
// that) up to `maxGap`. A gap is whatever RO refuses between two blocks it
// reads: unmapped memory, or a block with attributes such as the
// permission-locked one.
function gapDistances(limits) {
    const linearGap = limits.linearGap || 0x100000n;
    const maxGap = limits.maxGap || 0x1000000n;
    const distances = [];
    for (let gap = PAGE, step = PAGE; gap <= maxGap; gap += step) {
        distances.push(gap);
        if (gap >= linearGap) step = 0x10000n;
    }
    return distances;
}

// The next block of code memory below `lowest`, or null. An unmapped page
// right below a block is not the end of the image, since a kernel may pad
// between segments. Every miss is only a refused read.
function neighbourBelow(ok, lowest, limits) {
    for (const gap of gapDistances(limits)) {
        const at = lowest.start - gap;
        if (at < PAGE) return null;
        if (!ok(at, PAGE)) continue;
        const next = findBlock(ok, at, limits);
        return next.end <= lowest.start ? next : null;
    }
    return null;
}

// The next block of code memory above `highest`, or null (same search).
function neighbourAbove(ok, highest, limits) {
    for (const gap of gapDistances(limits)) {
        const at = highest.end + gap;
        if (!ok(at, PAGE)) continue;
        const next = findBlock(ok, at, limits);
        return next.start >= highest.end ? next : null;
    }
    return null;
}

// The blocks of code memory around the anchor's block, bottom-up. Below the
// anchor every block is measured to its exact end (that is where .text and
// .rodata are, and they go into the dump whole). Above it, each block is
// followed only for `limits.window` bytes, the most the dump takes from it:
// a longer one ends in null ("reaches at least that far"), and nothing is
// asked about what lies beyond it. `gapBelow` on a block is the distance
// RO refused between it and the one under it (0 when they touch).
export function walkBlocks(ok, anchor, limits = {}) {
    const maxBlocks = limits.maxBlocks || 8;
    const window = BigInt(limits.window ?? DEFAULT_DATA_WINDOW);
    const whole = {...limits, horizonFromStart: RO_MAX_READ};
    const top = {...limits, horizonFromStart: window};
    const blocks = [findBlock(ok, anchor, whole)];
    while (blocks.length < maxBlocks) {
        const lowest = blocks[0];
        const next = ok(lowest.start - PAGE, PAGE) ?
            findBlock(ok, lowest.start - PAGE, limits) : neighbourBelow(ok, lowest, limits);
        if (!next) break;
        blocks.unshift(next);
    }
    while (blocks.length < maxBlocks) {
        const highest = blocks[blocks.length - 1];
        if (highest.end === null) break;
        const next = ok(highest.end, PAGE) ?
            findBlock(ok, highest.end, top) : neighbourAbove(ok, highest, top);
        if (!next) break;
        blocks.push(next);
    }
    blocks.forEach((block, index) => {
        block.gapBelow = index === 0 ? 0n : block.start - blocks[index - 1].end;
    });
    return blocks;
}

// -- Where to look, and what to call what --------------------------------------

// The first page at or below `from` that RO reads: {page, steps}, or null
// when none is within `limit` pages. Nothing is asked about pages above
// `from`. `from` is the vtable address: in a block RO refuses on the
// measured firmware, so the answer is the last page of .rodata.
export function findAnchorPage(ok, from, limit = DEFAULT_ANCHOR_SCAN) {
    let page = from & ~(PAGE - 1n);
    for (let steps = 0n; steps <= BigInt(limit); steps++) {
        if (ok(page, 16n)) return {page, steps};
        if (page < PAGE) return null;
        page -= PAGE;
    }
    return null;
}

// The index of the block that holds `page`, or -1.
export function blockIndexAt(blocks, page) {
    return blocks.findIndex((block) => page >= block.start &&
        (block.end === null || page < block.end));
}

// A block's role from its position relative to the one playing .text.
export function blockRole(index, base) {
    const place = index - base;
    if (place === 0) return "text";
    if (place === 1) return "rodata";
    if (place === 2) return "data";
    if (place > 2) return "data" + (place - 1);
    return "below-text" + (-place);
}

// What to read from each block, given that block `anchorIndex` is .rodata
// (findAnchorPage). A kernel image is mapped .text, .rodata, .data upwards,
// so the block under it is .text and the ones above .data and up; anything
// lower is named for what it is, a block under .text, and gets a small
// window. .text and .rodata go whole. Everything from .data up is cut at
// `dataWindow`: .data and .bss look the same to RO, .data is a few hundred
// KiB, and .bss is runtime state. A block whose end was not followed (size
// null) is cut the same way, whatever its name.
export function planFromAnchor(blocks, anchorIndex, options = {}) {
    const dataWindow = BigInt(options.dataWindow ?? DEFAULT_DATA_WINDOW);
    const extraWindow = BigInt(options.extraWindow ?? DEFAULT_EXTRA_WINDOW);
    return blocks.map((block, index) => {
        const role = blockRole(index, anchorIndex - 1);
        const size = block.end === null ? null : block.end - block.start;
        let window = size;
        if (role.startsWith("data")) window = dataWindow;
        else if (role.startsWith("below-text")) window = extraWindow;
        else if (size === null) window = dataWindow;
        return {role, start: block.start, size,
            dumpSize: size === null || size > window ? window : size};
    });
}

// The first instruction of a function that may be branched to indirectly
// (Arm ARM C5.2.2). A kernel image begins with one: the kit read
// `bti c; sub sp, sp, #0x20; stp x29, x30, [sp, #0x10]` at image+0x1201b0.
export const BTI_INSTRUCTIONS = [0xd503241f, 0xd503245f, 0xd503249f, 0xd50324df];

export function isBtiInstruction(word) {
    return BTI_INSTRUCTIONS.includes(Number(word) >>> 0);
}

// The part of a gap that is known to be refused page by page, from the
// pages `refused` holds (page numbers RO refused a probe in): how many of
// the gap's pages that is.
export function refusedPagesIn(refused, start, end) {
    let count = 0;
    for (let page = start; page < end; page += PAGE)
        if (refused.has(page / PAGE)) count++;
    return count;
}

// -- Sink framing -------------------------------------------------------------

const CRC_TABLE = (() => {
    const table = new Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        table[n] = c >>> 0;
    }
    return table;
})();

// zlib-style CRC32 over a JS byte array or Uint8Array.
export function crc32(bytes) {
    return crcFinish(crcUpdate(crcStart(), bytes));
}

// The same CRC in parts, so a caller can yield between slices: the state
// is the running value from one crcUpdate to the next.
export function crcStart() {
    return 0xFFFFFFFF;
}

export function crcUpdate(state, bytes) {
    let c = state;
    for (let i = 0; i < bytes.length; i++)
        c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return c >>> 0;
}

export function crcFinish(state) {
    return (state ^ 0xFFFFFFFF) >>> 0;
}

// The three little-endian u64 words of a frame header; 20 of the 24 bytes
// go on the wire.
export function frameHeaderWords(tag, seq, length, crc) {
    return [
        BigInt(SINK.MAGIC) | (BigInt(tag) << 32n),
        BigInt(seq) | (BigInt(length) << 32n),
        BigInt(crc >>> 0)
    ];
}
