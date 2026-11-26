// kaiHEN port — FS image dump, the half that needs no loader globals: block
// discovery on top of kaiHEN RO's refuse/succeed answer, the sink framing and
// its CRC. tools/fsdump.mjs uses the framing on the PC side and runs this
// file under plain node to test the search.

// kaiHEN RO's private reader (common/ro_dmnt.h): at most 4 MiB per request,
// and only a range that lies inside ONE block of FS code memory. Anything
// else is refused with a result; RO never touches unmapped memory.
export const RO_READ_COMMAND = 0x524f0016;
export const RO_MAX_READ = 0x400000n;

// RO's refusal (ro/source/results.h, RoResult_BadRequest): a malformed
// message, a handle that is not FS's process, a pid that does not match, a
// size out of range, or a range that is not inside one block of FS code
// memory. The shipped ro/main loads this value at 18 sites. Anything else
// is a real error (0xE401 for a closed handle, a kernel or libnx code for
// a mapping that failed), so a search must not treat it as "nothing here".
export const RO_BAD_REQUEST = 0x1759;

// What the FS process is on Switch 2 (kaiHEN's ro/source/fs_memory.cpp).
export const FS_PROGRAM_ID = 0x0400000000000000n;

export const PAGE = 0x1000n;

// Frame format shared with CivSwitch/sink_receiver.py: a 20-byte header,
// little-endian, then the payload.
//   u32 magic 0x4E533253 | u32 tag | u32 seq | u32 len | u32 crc32(payload)
export const SINK = {
    MAGIC: 0x4E533253,
    TAG_DATA: 1,
    TAG_MANIFEST: 2,
    TAG_EOF: 3,
    TAG_ABORT: 4
};
export const SINK_HEADER_BYTES = 20;
export const SINK_MAX_PAYLOAD = 0x10000;

// What one search probe may read at once. A probe RO accepts costs it a
// mapping and a copy of the whole range; a probe it refuses costs nothing,
// and block edges are found by refusals as often as by accepts. So probes
// stay small, and only the dump itself reads up to RO_MAX_READ at a time.
export const DEFAULT_PROBE_READ = 0x40000n;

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
// range lies in one block of FS code memory. That one bit is enough to find
// exact block edges, because a range that crosses from one block into the
// next is refused even when both are code.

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

// Distances to try when looking past an unmapped gap: every page up to
// `linearGap`, then every 16 pages (the smallest segment worth a dump is
// wider than that) up to `maxGap`.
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
// asked about what lies beyond it. `gapBelow` on a block is the unmapped
// distance to the one under it (0 when they touch).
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

// -- Naming the blocks --------------------------------------------------------
//
// RO's answer does not name the types. A KIP image is mapped bottom-up as
// text, rodata, data (+ bss), and a vtable's entries are function addresses,
// so the entries of the vtable at the anchor say which block is .text. The
// other blocks take their names from their position around it.

// Where .text is among `blocks`, from the vtable `pointers` read at the
// anchor. `base` is the index that plays .text's role:
//   - the block holding the most entries, when there is one;
//   - -1 when most of the entries point under the lowest block, and more of
//     them do than land in any block: those functions live in a .text that
//     RO could not map, so the lowest block found is what comes after it
//     (`missing`);
//   - 0 when the entries say nothing at all (`guess`).
const OPEN_END = 1n << 64n;   // stands for the unknown end of an open block

export function locateText(blocks, pointers) {
    const inside = blocks.map(() => 0);
    let below = 0, elsewhere = 0, entries = 0;
    for (const pointer of pointers) {
        if (pointer <= 0n) continue;
        entries++;
        if (pointer < blocks[0].start) {
            below++;
            continue;
        }
        const index = blocks.findIndex((block) =>
            pointer < (block.end === null ? OPEN_END : block.end));
        if (index < 0 || pointer < blocks[index].start) elsewhere++;
        else inside[index]++;
    }
    let text = -1;
    for (let index = 0; index < inside.length; index++)
        if (inside[index] > 0 && (text < 0 || inside[index] > inside[text]))
            text = index;
    const best = text < 0 ? 0 : inside[text];
    const count = {inside: best, below, elsewhere};
    if (below > best && BigInt(2 * below) > BigInt(entries))
        return {base: -1, text: -1, ...count, guess: false, missing: true};
    if (best > 0)
        return {base: text, text, ...count, guess: false, missing: false};
    return {base: 0, text: -1, ...count, guess: true, missing: false};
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

// What to read from each block. .text and .rodata go whole. Everything
// from .data up is cut at `dataWindow`: .data and .bss look the same to RO,
// .data is a few hundred KiB, and .bss is runtime state. A block whose end
// was not followed (size null) is cut the same way, whatever its name.
export function planDump(blocks, options = {}) {
    const dataWindow = BigInt(options.dataWindow ?? DEFAULT_DATA_WINDOW);
    const extraWindow = BigInt(options.extraWindow ?? DEFAULT_EXTRA_WINDOW);
    const where = locateText(blocks, options.pointers || []);
    return blocks.map((block, index) => {
        const role = blockRole(index, where.base);
        const size = block.end === null ? null : block.end - block.start;
        let window = size;
        if (role.startsWith("data")) window = dataWindow;
        else if (role.startsWith("below-text")) window = extraWindow;
        else if (size === null) window = dataWindow;
        return {role, start: block.start, size,
            dumpSize: size === null || size > window ? window : size};
    });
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
