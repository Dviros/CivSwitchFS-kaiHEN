// What the code says about the block RO refuses, and, for a dump that has the
// block, what the block holds. Offline and read-only: it looks at a dump
// tools/fsdump.mjs wrote, and touches no console.
//
// Decodes .text and collects the addresses the code forms with adrp followed
// by the first add or ldr on the same register. An adrp+add into the block is
// a vtable address on its way into an object; an adrp+ldr there is a word of
// the GOT. MOD0 is decoded as well, since its .dynamic offset lands in the
// block too. MOD0's offsets count from MOD0 itself: crt0 clears from
// MOD0 + bss_start and passes MOD0 + dynamic to its first call.
//
// When the dump holds the block (pointers.bin, from the third build's run of
// 2026-11-26 on), the block's own words are read as well: its parts as
// .dynamic names them, the vtables and the type records by their shape, and
// the code's addresses against them.
//
// Usage, from CivSwitchFS/:
//   node tools/fsdump-vtables.mjs [fsdumps/<date-time>] [--names]
//     default: the newest run in fsdumps/. --names lists every type record name.
import fs from "node:fs";
import path from "node:path";

const runs = fs.readdirSync("fsdumps")
    .filter((name) => fs.existsSync(path.join("fsdumps", name, "layout.json"))).sort();
const args = process.argv.slice(2).filter((arg) => arg !== "--names");
const RUN = args[0] || path.join("fsdumps", runs[runs.length - 1]);
const LAYOUT = JSON.parse(fs.readFileSync(RUN + "/layout.json", "utf8"));
const h = (v) => "0x" + v.toString(16);
const byName = (name) => LAYOUT.blocks.find((block) => block.name === name);
const text = byName("text"), rodata = byName("rodata"), data = byName("data");
const BASE = Number(BigInt(text.start));
// The block between .rodata and .data: left out (the first two builds say so
// in `skipped`) or read through the endpoint (the third: the block `pointers`).
const [skipped] = LAYOUT.skipped || [];
const dumped = byName("pointers");
const gap = dumped ? {start: dumped.start,
    end: h(Number(BigInt(dumped.start)) + Number(BigInt(dumped.size)))} : skipped;
if (!gap) throw new Error(RUN + " neither skips nor holds the block between .rodata and .data");
const HAVE = Boolean(dumped);
const R0 = Number(BigInt(rodata.start)), R1 = R0 + Number(BigInt(rodata.size));
const G0 = Number(BigInt(gap.start)), G1 = Number(BigInt(gap.end));
const D0 = Number(BigInt(data.start));
// The .data/.bss bytes the dump holds: every block from .data up that was
// read. With a large window the walk finds several, with ranges RO refused
// between them (2026-11-26 21:16: six blocks). What lies between and above
// them is not in the dump.
const held = LAYOUT.blocks.filter((block) => /^data/.test(block.name))
    .map((block) => [Number(BigInt(block.start)), Number(BigInt(block.start)) + Number(BigInt(block.dumpSize))]);
const inHeld = (t) => held.some(([lo, hi]) => t >= lo && t < hi);

// The words of .text, decoded here: objdump leaves all-zero lines out of
// a listing, and the padding between functions is all zero.
const words = fs.readFileSync(RUN + "/text.bin");
if (words.length !== text.bytes) throw new Error("text.bin is " + words.length + " bytes, layout says " + text.bytes);
const ins = [];
for (let o = 0; o + 4 <= words.length; o += 4)
    ins.push({at: BASE + o, enc: words.readUInt32LE(o)});

// ADRP: op=1, immlo=2, 10000, immhi=19, Rd=5
const formed = [];
for (let i = 0; i < ins.length; i++) {
    const w = ins[i].enc;
    if ((w >>> 31) !== 1 || ((w >>> 24) & 0x1f) !== 0x10) continue;
    const imm = (((w >>> 5) & 0x7ffff) << 2) | ((w >>> 29) & 3);
    const signed = (imm & (1 << 20)) ? imm - (1 << 21) : imm;
    const reg = w & 31, pc = ins[i].at;
    const page = Math.floor(pc / 0x1000) * 0x1000 + signed * 0x1000;   // no 32-bit bitwise maths on addresses
    for (let j = i + 1; j < Math.min(i + 9, ins.length); j++) {
        const x = ins[j].enc, rn = (x >>> 5) & 31, rd = x & 31;
        if (rd !== reg) continue;                      // the register is not written yet
        let entry = null;
        // ADD (immediate), 64-bit, shift 0 or 12:   1 00 1000 sh imm12 Rn Rd
        if (((x & 0xff800000) >>> 0) === 0x91000000 || ((x & 0xff800000) >>> 0) === 0x91400000) {
            if (rn === reg) entry = {how: "adrp+add", target: page +
                (((x >>> 10) & 0xfff) << ((x & 0x00400000) ? 12 : 0))};
        // LDR (unsigned offset), 64-bit:            1 11 1100 01 imm12 Rn Rt
        } else if (((x & 0xffc00000) >>> 0) === 0xf9400000 && rn === reg)
            entry = {how: "adrp+ldr", target: page + (((x >>> 10) & 0xfff) << 3)};
        if (entry) { entry.at = pc; entry.use = ins[j].at; formed.push(entry); }
        break;
    }
}

const where = (t) => t >= BASE && t < R0 ? ".text" : t >= R0 && t < R1 ? ".rodata" :
    t >= G0 && t < G1 ? (HAVE ? "THE BLOCK" : "THE MISSING BLOCK") : t >= D0 && inHeld(t) ? ".data/.bss (window)" :
    t >= D0 && t < BASE + 0x1200000 ? ".bss past the window" : t < BASE ? "below the image" : "elsewhere";
const tally = {};
for (const f of formed) { const k = where(f.target) + "  (" + f.how + ")"; tally[k] = (tally[k] || 0) + 1; }
console.log("image", h(BASE), "| .text", h(BASE), "+0x" + (R0 - BASE).toString(16), "| .rodata", h(R0), "+0x" + (R1 - R0).toString(16),
    HAVE ? "| block" : "| missing", h(G0), "+0x" + (G1 - G0).toString(16), "| .data", h(D0));
console.log("\naddresses the code forms with adrp (+ add or ldr), by where they point:");
for (const [k, v] of Object.entries(tally).sort((a, b) => b[1] - a[1])) console.log(String(v).padStart(7), k);

for (const how of ["adrp+add", "adrp+ldr"]) {
    const into = formed.filter((f) => f.how === how && f.target >= G0 && f.target < G1);
    if (!into.length) continue;
    const targets = [...new Set(into.map((f) => f.target))].sort((a, b) => a - b);
    const lo = targets[0], hi = targets[targets.length - 1];
    console.log("\n" + how + " into the " + (HAVE ? "block" : "missing block") + ": " + into.length + " sites, " + targets.length + " distinct addresses");
    console.log("  from image +0x" + (lo - BASE).toString(16) + " (block +" + (lo - G0).toString(16) +
        ") to image +0x" + (hi - BASE).toString(16) + " (block +" + (hi - G0).toString(16) + ")");
    if (how === "adrp+add") {
        // Values stored into objects: vtable addresses. A vtable is referenced
        // at its first slot (Itanium ABI: the address stored is vtable + 0x10).
        // Distinct addresses are grouped while they are no further apart than
        // 0x48: neighbouring tables, or one table referenced at two slots.
        const groups = [];
        for (const t of targets) {
            const last = groups[groups.length - 1];
            if (last && t - last.max <= 0x48) { last.max = t; last.n++; }
            else groups.push({min: t, max: t, n: 1});
        }
        console.log("  groups of referenced addresses no further apart than 0x48: " + groups.length);
        console.log("  the first 12 groups, as block offsets and their referenced addresses:");
        for (const g of groups.slice(0, 12)) {
            const members = targets.filter((t) => t >= g.min && t <= g.max);
            console.log("    +0x" + (g.min - G0).toString(16).padStart(5, "0") + " .. +0x" + (g.max - G0).toString(16).padStart(5, "0") +
                " (" + String(g.n).padStart(2) + "): " + members.slice(0, 8).map((t) => "+" + (t - G0).toString(16)).join(" ") +
                (members.length > 8 ? " ..." : ""));
        }
        // How much of the block lies between the lowest and the highest table address.
        console.log("  span first..last referenced address: 0x" + (hi - lo).toString(16) + " of the block's 0x" + (G1 - G0).toString(16));
        // Every referenced address ends in 0, 8 or ... (slot alignment)
        const aligned = targets.filter((t) => (t & 7) === 0).length;
        console.log("  8-byte aligned: " + aligned + " of " + targets.length);
    } else {
        // GOT-style loads: ldr xN, [xN, #imm] on a page of the block.
        const pages = new Map();
        for (const t of targets) { const page = Math.floor(t / 0x1000) * 0x1000; pages.set(page, (pages.get(page) || 0) + 1); }
        console.log("  by page (block offset: distinct words loaded):");
        console.log("  " + [...pages].sort((a, b) => a[0] - b[0]).map(([p, n]) => "+0x" + (p - G0).toString(16).padStart(5, "0") + ":" + n).join("  "));
    }
}

const ro = fs.readFileSync(RUN + "/rodata.bin");
const mod0 = 0x1c;
const names = ["dynamic", "bss_start", "bss_end", "eh_frame_hdr", "eh_frame_hdr_end", "module_object"];
// MOD0's offsets count from MOD0, which is .rodata +0x1c (crt0 does the same).
const MOD0 = R0 + mod0;
const mod0At = (i) => MOD0 + ro.readUInt32LE(mod0 + 4 + 4 * i);
console.log("\nMOD0, at image +0x" + (MOD0 - BASE).toString(16) + " (its offsets count from MOD0, which is .rodata +0x1c):");
names.forEach((name, i) => {
    const at = mod0At(i);
    console.log("  " + name.padEnd(16) + " image +0x" + (at - BASE).toString(16) + (at >= G0 && at < G1 ? "   in the block" : ""));
});

// -- What the block holds, for a dump that has it ------------------------------
if (!dumped) {
    console.log("\nthis dump left the block out, so its words are not here to read");
} else {
    const ptr = fs.readFileSync(RUN + "/" + dumped.file);
    if (ptr.length !== Number(BigInt(dumped.size)))
        throw new Error(dumped.file + " is " + ptr.length + " bytes, layout says " + dumped.size);
    const flatFile = RUN + "/fs-flat.bin";
    const flat = fs.existsSync(flatFile) ? fs.readFileSync(flatFile) :
        Buffer.concat([words, ro, ptr, fs.readFileSync(RUN + "/" + data.file)]);
    const BASEB = BigInt(BASE);
    const B0 = G0 - BASE, B1 = G1 - BASE;               // the block, as image offsets
    const u64 = (o) => flat.readBigUInt64LE(o);
    const str = (o, max = 200) => {
        let e = o;
        while (e < flat.length && e - o < max && flat[e] !== 0) e++;
        return flat.subarray(o, e).toString("latin1");
    };
    const BSS0 = mod0At(1) - BASE, BSS1 = mod0At(2) - BASE;
    const place = (o) => "image +0x" + o.toString(16) +
        (o >= B0 && o < B1 ? " (block +0x" + (o - B0).toString(16) + ")" : "");
    // What a 64-bit word names.
    const kind = (v) => {
        if (v === 0n) return "zero";
        if (v >= 0x8000000000000000n) return "negative";
        if (v >= BASEB) {
            const o = Number(v - BASEB);
            if (o < R0 - BASE) return "function";
            if (o < B0) return "rodata";
            if (o < B1) return "block";
            return o < BSS1 ? "data/bss" : "past the image";
        }
        return "integer";
    };

    // .dynamic: Elf64_Dyn entries, a 64-bit tag and a 64-bit value, to the null tag.
    const DYN = mod0At(0) - BASE;
    const TAGS = new Map([[0x5, "DT_STRTAB"], [0x6, "DT_SYMTAB"], [0xa, "DT_STRSZ"], [0xb, "DT_SYMENT"],
        [0xc, "DT_INIT"], [0xd, "DT_FINI"], [0xe, "DT_SONAME"], [0x15, "DT_DEBUG"], [0x19, "DT_INIT_ARRAY"],
        [0x1a, "DT_FINI_ARRAY"], [0x1b, "DT_INIT_ARRAYSZ"], [0x1c, "DT_FINI_ARRAYSZ"], [0x1e, "DT_FLAGS"],
        [0x6ffffef5, "DT_GNU_HASH"], [0x6ffffffb, "DT_FLAGS_1"]]);
    const OFFSET_TAGS = new Set([0x5, 0x6, 0xc, 0xd, 0x19, 0x1a, 0x6ffffef5]);   // their value is an image offset
    const SIZE_TAGS = new Set([0xa, 0xb, 0x1b, 0x1c]);
    const entries = [];
    for (let o = DYN; o + 16 <= flat.length; o += 16) {
        const tag = u64(o);
        if (tag === 0n) break;
        entries.push([Number(tag), Number(u64(o + 8))]);
    }
    const dynEnd = DYN + 16 * (entries.length + 1);
    const value = (tag) => entries.find(([t]) => t === tag)?.[1];
    console.log("\n== the block, as .dynamic names it ==");
    console.log(".dynamic at " + place(DYN) + ": " + entries.length + " Elf64_Dyn entries to the null tag");
    const odd = entries.filter(([tag]) => tag === 0x23 || tag === 0x24 || tag === 0x25);
    for (const [tag, v] of entries) {
        if (odd.some(([t]) => t === tag)) continue;
        let note = "";
        if (OFFSET_TAGS.has(tag)) note = "  = " + place(v);
        else if (SIZE_TAGS.has(tag)) note = "  = " + v + " bytes";
        else if (tag === 0xe) note = "  = offset " + v + " in the string table";
        else if (tag === 0x1e) note = "  = 0x" + v.toString(16) + ((v & 8) ? " (BIND_NOW)" : "");
        else if (tag === 0x6ffffffb)
            note = "  = 0x" + v.toString(16) + ((v & 1) ? " (NOW)" : "") + ((v & 0x08000000) ? " (PIE)" : "");
        else if (tag === 0x15) note = "  (a dynamic linker fills this in; none runs here)";
        console.log("  " + (TAGS.get(tag) || "tag 0x" + tag.toString(16)).padEnd(16) + "0x" + v.toString(16) + note);
    }
    if (odd.length === 3) {
        const [table, size, unit] = [0x24, 0x23, 0x25].map((tag) => value(tag));
        const first = table + 8 <= flat.length ? u64(table) : null;
        console.log("  and three entries, (0x24, 0x" + table.toString(16) + "), (0x23, 0x" + size.toString(16) +
            "), (0x25, " + unit + "), which read the other way round: a table at image +0x" + table.toString(16) +
            ", 0x" + size.toString(16) + " bytes" + (first === null ? "" : ", whose first u64 is 0x" + first.toString(16) +
            (first === BigInt(B0) ? ", the block's start" : "")) + ". The bytes after it look like packed varints. Not decoded.");
    }
    const strtab = value(0x5), strsz = value(0xa), soname = value(0xe);
    if (strtab !== undefined && strsz)
        console.log("  the string table, " + strsz + " bytes: " +
            JSON.stringify(flat.subarray(strtab, strtab + strsz).toString("latin1")) +
            (soname !== undefined ? "; the module's name is " + JSON.stringify(str(strtab + soname)) : ""));

    const count = (a, b) => {
        const t = {};
        for (let o = a; o + 8 <= b; o += 8) { const c = kind(u64(o)); t[c] = (t[c] || 0) + 1; }
        return t;
    };
    const show = (t) => Object.entries(t).sort((x, y) => y[1] - x[1]).map(([c, n]) => n + " " + c).join(", ");
    const init = value(0x19), initSz = value(0x1b), fini = value(0x1a), finiSz = value(0x1c);
    if ([init, initSz, fini, finiSz].includes(undefined))
        throw new Error(".dynamic here has no init or fini array entries: the block's parts are not known for this module");
    const loads = formed.filter((f) => f.how === "adrp+ldr" && f.target >= G0 && f.target < G1)
        .map((f) => f.target - BASE).sort((x, y) => x - y);
    const got = loads.length ? loads[0] : B1, gotEnd = loads.length ? loads[loads.length - 1] + 8 : B1;
    const rest = Math.max(gotEnd, dynEnd);
    console.log("\nthe block, in parts:");
    const part = (name, a, b, what) => console.log("  " + name.padEnd(15) + "block +0x" + (a - B0).toString(16).padStart(5, "0") +
        "  0x" + (b - a).toString(16).padStart(5, "0") + "  " + what);
    part(".init_array", init, init + initSz, count(init, init + initSz).function + " functions");
    part(".fini_array", fini, fini + finiSz, finiSz ? count(fini, fini + finiSz).function + " functions" : "empty");
    part("vtables, types", fini + finiSz, DYN, "below");
    part(".dynamic", DYN, dynEnd, entries.length + " entries");
    part("pointer words", got, gotEnd, "the " + (new Set(loads).size) + " the code loads: " + show(count(got, gotEnd)));
    part("to the end", rest, B1, show(count(rest, B1)));

    // The block's words.
    const NW = ptr.length / 8;
    const w = new Array(NW);
    for (let i = 0; i < NW; i++) w[i] = ptr.readBigUInt64LE(8 * i);
    const k = w.map(kind);
    const lo = (fini + finiSz - B0) / 8, hi = Math.floor((DYN - B0) / 8);
    const isFn = (i) => i >= 0 && i < NW && k[i] === "function";
    // A table's first slot: a function word that follows [offset-to-top, type record]. The
    // offset-to-top is 0, or negative for the later tables of a class with several bases.
    const header = (i) => {
        if (i < lo + 2 || i >= hi || !isFn(i) || isFn(i - 1)) return null;
        const top = w[i - 2], info = w[i - 1];
        const topKind = top === 0n ? "0" :
            k[i - 2] === "negative" && BigInt.asIntN(64, top) >= -0x10000n ? "a negative offset" : null;
        const infoKind = info === 0n ? "0" : k[i - 1] === "block" ? "a type record" : null;
        return topKind && infoKind ? topKind + ", " + infoKind : null;
    };
    const slot = new Uint8Array(NW), shapes = {};
    let tables = 0, slots = 0;
    for (let i = lo; i < hi; i++) {
        if (!header(i)) continue;
        let e = i;
        while (isFn(e)) e++;
        tables++; slots += e - i;
        for (let j = i; j < e; j++) slot[j] = 1;
        shapes[header(i)] = (shapes[header(i)] || 0) + 1;
    }
    let outside = 0;
    for (let i = lo; i < hi; i++) if (isFn(i) && !slot[i]) outside++;
    const tops = {};
    for (let i = lo; i < hi; i++)
        if (header(i)?.startsWith("a negative")) { const t = BigInt.asIntN(64, w[i - 2]).toString(); tops[t] = (tops[t] || 0) + 1; }
    console.log("\n== the vtables: a run of function words after two header words ==");
    console.log("tables: " + tables + ", holding " + slots + " function words; function words outside every table: " + outside);
    for (const [s, n] of Object.entries(shapes).sort((x, y) => y[1] - x[1])) console.log("  " + String(n).padStart(4) + "  after (" + s + ")");
    if (Object.keys(tops).length)
        console.log("  the negative offset-to-top values: " + Object.entries(tops).sort((x, y) => y[1] - x[1]).map(([t, n]) => t + " ×" + n).join(", "));

    // A type record: a vtable pointer beside a pointer to a name in .rodata.
    const isName = (o) => o >= R0 - BASE && o < B0 && flat[o] >= 0x20 && flat[o] < 0x7f;
    const records = [];
    for (let i = lo; i < hi - 1; i++)
        if (k[i] === "block" && k[i + 1] === "rodata" && isName(Number(w[i + 1]) - BASE)) records.push(str(Number(w[i + 1]) - BASE));
    const named = [...new Set(records.filter((name) => /^N\d/.test(name)))].sort();
    const own = named.filter((name) => /^N\d+nn\d+(fssrv|fs|fssystem)\d/.test(name));
    console.log("\n== the type records: a vtable pointer beside a pointer to a mangled name in .rodata ==");
    console.log("records: " + records.length + ", with a name: " + records.filter((name) => /^N\d/.test(name)).length +
        ", distinct names: " + named.length + " | under nn::fs, nn::fssrv or nn::fssystem: " + own.length);
    console.log("  FS's own classes and interfaces:");
    for (const name of own) console.log("    " + name);
    if (process.argv.length !== args.length + 2) {
        console.log("  every name:");
        for (const name of named) console.log("    " + name);
    }

    // The code's adrp+add addresses against the tables.
    const adds = [...new Set(formed.filter((f) => f.how === "adrp+add" && f.target >= G0 && f.target < G1)
        .map((f) => f.target - BASE))].sort((x, y) => x - y);
    const idx = (o) => (o - B0) / 8;
    const atHead = adds.filter((o) => header(idx(o)) !== null).length;
    const inTable = adds.filter((o) => slot[idx(o)] === 1).length;
    console.log("\n== the code's adrp+add addresses against the tables ==");
    console.log("of " + adds.length + ": " + atHead + " are a table's first slot, " + (inTable - atHead) +
        " a slot further into a table, " + (adds.length - inTable) + " elsewhere" +
        (adds.length - inTable ? ": " + adds.filter((o) => !slot[idx(o)]).map((o) => "block +0x" + (o - B0).toString(16)).slice(0, 14).join(", ") : ""));
    // What live objects hold: pointers into the block from the .data/.bss
    // window, over every block of it the dump holds.
    let into = 0, live = 0, heldBytes = 0;
    for (const [lo, hi] of held) {
        const end = Math.min(hi, BASE + BSS1, BASE + flat.length) - BASE;
        if (end <= lo - BASE) continue;
        heldBytes += end - (lo - BASE);
        for (let o = lo - BASE; o + 8 <= end; o += 8) {
            const word = u64(o);
            if (kind(word) !== "block") continue;
            into++;
            if (header(idx(Number(word) - BASE)) !== null) live++;
        }
    }
    console.log("pointers into the block from the .data/.bss in the dump (0x" + heldBytes.toString(16) +
        " bytes): " + into + ", of which " + live + " name a table's first slot");
    // What those bytes hold: pages that are all zero, and what their words name.
    const namedWords = {};
    let zeroPages = 0, fullPages = 0;
    for (const [lo, hi] of held) {
        const end = Math.min(hi, BASE + BSS1, BASE + flat.length);
        for (let o = lo - BASE; o + 8 <= end - BASE; o += 8) { const c = kind(u64(o)); namedWords[c] = (namedWords[c] || 0) + 1; }
        for (let p = lo - BASE; p < end - BASE; p += 0x1000)
            if (flat.subarray(p, p + 0x1000).every((byte) => byte === 0)) zeroPages++; else fullPages++;
    }
    console.log("\n== the .data/.bss in the dump: " + held.length + " block" + (held.length === 1 ? "" : "s") +
        ", 0x" + heldBytes.toString(16) + " bytes ==");
    console.log("pages: " + (zeroPages + fullPages) + ": " + zeroPages + " all zero, " + fullPages + " with content");
    console.log("words by what they name (function: into .text; data/bss: into the module's .data/.bss; " +
        "past the image: from the image base up, outside the module's parts; integer: anything else below 2^63): " +
        show(namedWords));

    // (command id, handler) pairs: an integer word with a low u32 below 0x400 beside a function address.
    const low32 = (word) => Number(BigInt.asUintN(32, word));
    const pairs = (get, n, cls) => {
        let idFirst = 0, handlerFirst = 0;
        for (let i = 0; i + 1 < n; i++) {
            if (cls(i) === "integer" && low32(get(i)) < 0x400 && cls(i + 1) === "function") idFirst++;
            if (cls(i) === "function" && cls(i + 1) === "integer" && low32(get(i + 1)) < 0x400) handlerFirst++;
        }
        return [idFirst, handlerFirst];
    };
    const [bid, bhd] = pairs((i) => w[i], NW, (i) => k[i]);
    const roWord = (i) => u64(R0 - BASE + 8 * i), roCount = (B0 - (R0 - BASE)) / 8;
    const [rid, rhd] = pairs(roWord, roCount, (i) => kind(roWord(i)));
    console.log("\n== (command id, handler) pairs in adjacent words: an integer word with a low u32 below 0x400 beside a function address ==");
    console.log("in the block: " + bid + " id first, " + bhd + " handler first | in .rodata: " + rid + " and " + rhd);
}
