// The fake console the FS dump self-test runs against (tools/fsdump-selftest.mjs).
//
// Each case evaluates the REAL built payload (tools/bundle.mjs buildPayload,
// entry src/fsdump2.js, or src/fsdump3.js where a case says so) in a fresh
// vm context, the way the CivSwitch loader evaluates it on the console,
// against a fake game process: fake memory, a fake heap, the loader's socket
// primitives, and fake sm / PM / ro:dmnt services. The fake services follow
// the sources step by step: kaiHEN ro/source/fs_memory.cpp for ro:dmnt, the
// TIPC sm reply shape kaihen/wire.mjs tipcGetService checks, and PM's u64
// query. The FS image is laid out as the kit measured it on the console
// (KIT_SPANS).
// What reaches the sink is then checked byte for byte against the fake FS.
//
// Nothing here talks to a console.
import assert from "node:assert/strict";
import vm from "node:vm";
import net from "node:net";
import zlib from "node:zlib";
import path from "node:path";
import {fileURLToPath} from "node:url";
import esbuild from "esbuild";
import {buildPayload, loadCore, coreBindingNames, CORE_GLOBALS, ROOT} from "../bundle.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const FS_BASE = 0x2537800000n;
export const FS_PID = 8n;
// FS's image as the kit measured it on the console on 2026-11-11
// (civswitch-kit/port/engine/runs/switch2-xwxVsQ/switch2/process,
// *qualification*.json and *process-probe*.json): a span is
// [start, size, type, permission, attributes]. The third block is the
// relocated pointers, the vtables among them: permission-locked, which is
// what RO refuses, and where fsKaihen.domainLayout.rootVptr points.
// (FS_BASE is that boot's; the image is ASLR'd.) Only the last span's end is
// a guess: nothing measured how far .bss runs.
export const KIT_SPANS = [
    [FS_BASE, 0x24e000n, 3, 4, 0],                     // .text, execute-only
    [FS_BASE + 0x24e000n, 0x5a000n, 3, 1, 0],          // .rodata
    [FS_BASE + 0x2a8000n, 0x11000n, 4, 1, 0x10],       // relocated pointers, locked
    [FS_BASE + 0x2b9000n, 0x2000000n, 4, 3, 0]];       // .data + .bss
// Where the vtable (rootVptr) was: 0x2afd60 into the image, in the locked block.
export const ANCHOR_OFFSET = 0x2afd60n;
// The same four blocks, small, for every case that tests logic rather than
// the measured sizes. The vtable sits 2 pages into the 3-page locked block.
export const SMALL_SPANS = [
    [FS_BASE, 0x20000n, 3, 4, 0],                      // .text, 128 KiB
    [FS_BASE + 0x20000n, 0x8000n, 3, 1, 0],            // .rodata, 32 KiB
    [FS_BASE + 0x28000n, 0x3000n, 4, 1, 0x10],         // relocated pointers, locked
    [FS_BASE + 0x2b000n, 0x180000n, 4, 3, 0]];         // .data + .bss
const SMALL_ANCHOR = FS_BASE + 0x29d60n;
const SMALL_WINDOW = 0x10000;
// A kernel image starts with `bti c; sub sp, sp, #0x20; stp x29, x30, [sp, #0x10]`, which
// is what the kit read at image+0x1201b0.
export const BTI_PROLOGUE = [0x5f, 0x24, 0x03, 0xd5, 0xff, 0x83, 0x00, 0xd1,
    0xfd, 0x7b, 0x01, 0xa9, 0xfd, 0x43, 0x00, 0x91];
// The kernel's answer when it will not map a range (KERNELRESULT(PermissionDenied)).
const PERMISSION_DENIED = 0xd401;
// Number of frames of `frame` bytes that carry `size` bytes.
export const framesFor = (size, frame = 0x8000) => Math.ceil(Number(size) / frame);
const SDK = 0x7c00000000n;
const DISPATCHER = SDK + 0x14ba90n, CLOSE = SDK + 0x168be4n, BARE = SDK + 0x168c54n;
const BAD_REQUEST = 0x1759;

let payloadCache = new Map();

// The payload exactly as tools/fsdump.mjs will send it.
// The payload exactly as tools/fsdump.mjs will send it; a case that does not
// name an entry gets the second build's, whose dump the third build makes too.
export async function payload(entry = "src/fsdump2.js") {
    if (!payloadCache.has(entry))
        payloadCache.set(entry, (await buildPayload({entry: path.join(ROOT, entry)})).payload);
    return payloadCache.get(entry);
}

export function setPayload(key, source) {
    payloadCache.set(key, source);
}

// The same wrapper tools/bundle.mjs puts around the bundle (its makePayload
// and wrapBundle are not exported), around a bundle in which the entry's
// `import("./kaihen.js")` resolves to a stub instead: stub-chain.mjs for
// the second build (key STUB_CHAIN), stub-chain3.mjs for the third (key
// STUB_CHAIN3), which needs a fake console with the chain's endpoint
// (options.endpoint).
export const STUB_CHAIN = "stub-chain";
export const STUB_CHAIN3 = "stub-chain3";

export async function buildWithChainStub({entry = "src/fsdump2.js", stub = "stub-chain.mjs",
    key = STUB_CHAIN} = {}) {
    const stubPath = path.join(HERE, stub);
    const owner = "/src/" + path.basename(entry);
    const result = await esbuild.build({
        entryPoints: [path.join(ROOT, entry)], bundle: true, platform: "browser",
        format: "iife", globalName: "__CIVSWITCHFS_PAYLOAD__", target: ["es2020"],
        charset: "ascii", minifyWhitespace: true, minifyIdentifiers: true, minifySyntax: false,
        write: false, logLevel: "silent",
        plugins: [{name: "chain-stub", setup(build) {
            build.onResolve({filter: /[/\\]kaihen\.js$/}, (args) => {
                assert(args.importer.endsWith(owner), "only the entry imports kaihen.js: " + args.importer);
                return {path: stubPath};
            });
        }}]
    });
    const apiEntries = [...new Set([...coreBindingNames(), ...CORE_GLOBALS])]
        .map((name) => `${JSON.stringify(name)}: ${name}`).join(",\n");
    const source = `(async () => {\ntry {\n${loadCore()}\n\n` +
        `globalThis.__CIVSWITCH_CORE_API__ = {\n${apiEntries}\n};\ntry {\n` +
        `${result.outputFiles[0].text}\nawait __CIVSWITCHFS_PAYLOAD__.run();\n` +
        `} finally {\ndelete globalThis.__CIVSWITCH_CORE_API__;\n}\n` +
        `} catch (__e) {\nawait log("PAYLOAD ERROR: " + __e.message);\nawait log(__e.stack);\n}\n})()`;
    setPayload(key, source);
}

export async function runConsole(options = {}) {
    // ---- fake memory (64 KiB pages) ----
    const pages = new Map();
    let lastNumber = -1n, lastPage = null;
    const pageOf = (address) => {
        const number = address >> 16n;
        if (number === lastNumber) return lastPage;
        let page = pages.get(number);
        if (!page) { page = new Uint8Array(0x10000); pages.set(number, page); }
        lastNumber = number; lastPage = page;
        return page;
    };
    // Whole buffers in and out of the fake memory, a page at a time.
    const writeBulk = (address, buffer) => {
        let at = 0;
        while (at < buffer.length) {
            const from = address + BigInt(at);
            const offset = Number(from & 0xffffn);
            const count = Math.min(buffer.length - at, 0x10000 - offset);
            pageOf(from).set(buffer.subarray(at, at + count), offset);
            at += count;
        }
    };
    const readBulk = (address, length) => {
        const out = Buffer.alloc(Number(length));
        let at = 0n;
        while (at < length) {
            const from = address + at;
            const offset = Number(from & 0xffffn);
            const count = Math.min(Number(length - at), 0x10000 - offset);
            Buffer.from(pageOf(from).buffer, pageOf(from).byteOffset + offset, count)
                .copy(out, Number(at));
            at += BigInt(count);
        }
        return out;
    };
    const read8 = (a) => BigInt(pageOf(a)[Number(a & 0xffffn)]);
    const read32 = (a) => read8(a) | read8(a + 1n) << 8n | read8(a + 2n) << 16n | read8(a + 3n) << 24n;
    const write8 = (a, v) => { pageOf(a)[Number(a & 0xffffn)] = Number(v & 0xffn); };
    const write32 = (a, v) => { for (let i = 0n; i < 4n; i++) write8(a + i, v >> (8n * i)); };
    const u32 = (a) => Number(read32(a)) >>> 0;

    let heapTop = 0x2000000000n;
    const allocations = [];
    const malloc = (size) => {
        const bytes = BigInt(size);
        if (options.heapLimit !== undefined && bytes > options.heapLimit) return 0n;
        const at = heapTop;
        heapTop += (bytes + 0xfffn) & ~0xfffn;
        allocations.push({at, bytes, freed: false});
        return at;
    };
    const free = (a) => {
        const item = allocations.find((one) => one.at === a);
        assert(item, "free of a pointer malloc never returned: " + a);
        assert(!item.freed, "double free of " + a);
        item.freed = true;
    };
    const lines = [];
    const log = async (message) => {
        lines.push(String(message));
        // A case may react to a line (chain.test.mjs uses it to see the
        // prelude the chain was started with), and sees what the services
        // have been asked by then.
        if (options.onLog) await options.onLog(String(message), sandbox,
            {roRequests: stats.roRequests, pmRequests: stats.pmRequests, closes: stats.closes});
    };
    // kaihen/wire.mjs bareSendTransport verifies these bytes before using it.
    for (const [index, byte] of [0x41, 0x04, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6].entries())
        write8(BARE + BigInt(index), BigInt(byte));

    // ---- the FS process image ----
    const kit = options.kit === true;
    const spans = options.spans || (kit ? KIT_SPANS : SMALL_SPANS);
    const anchor = options.anchor || (kit ? FS_BASE + ANCHOR_OFFSET : SMALL_ANCHOR);
    // The image starts with a BTI prologue, unless a case says otherwise
    // (options.image "measured" starts it with the entry words instead).
    const prologue = new Map();
    if (!options.noBti && options.image !== "measured")
        BTI_PROLOGUE.forEach((byte, index) => prologue.set(spans[0][0] + BigInt(index), byte));
    // A vtable at the anchor: 16 function addresses into .text. On the
    // measured layout the anchor is in the locked block, where RO never reads.
    const vtable = new Map();
    if (!options.noVtable)
        for (let i = 0n; i < 16n; i++) {
            const target = (options.vtableTarget || (spans[0][0] + 0x1000n)) + i * 0x40n;
            for (let k = 0n; k < 8n; k++)
                vtable.set(anchor + i * 8n + k, (target >> (8n * k)) & 0xffn);
        }
    // Every byte of the fake FS is a function of its address.
    // options.image "measured" lays the first words of the measured image
    // under it (FINDINGS 2026-11-24 (b)): .text starts with `b .+12` over
    // two image offsets, the first naming MOD0, whose offsets count from
    // the start of .rodata. options.imageWords [[offset, u32], ...] come
    // last, for a case that makes one value differ. The offsets are the
    // measured image's own, so "measured" goes with the measured blocks
    // (options.kit, or spans of those sizes).
    const imageWords = new Map();
    if (options.image === "measured") {
        const put = (at, list) => list.forEach((word, index) =>
            imageWords.set(spans[0][0] + BigInt(at + 4 * index), word));
        put(0, [0x14000003, 0x24e01c, 0x24e050]);
        put(0x24e01c, [0x30444f4d, 0x6a4d4, 0x6bfe4, 0xfb07ec, 0x1ebc4, 0x2a790, 0x6bfe4]);
    }
    for (const [offset, word] of options.imageWords || [])
        imageWords.set(spans[0][0] + BigInt(offset), word);
    const fsImage = (start, length) => {
        const out = Buffer.alloc(Number(length));
        const base = Number(start - FS_BASE);
        for (let i = 0; i < out.length; i++) {
            const x = (base + i) >>> 0;
            out[i] = (Math.imul(x, 2654435761) ^ (x >>> 13) ^ Math.imul(x + 1, 0x9e3779b1)) & 0xff;
        }
        for (const [address, byte] of vtable)
            if (address >= start && address < start + length) out[Number(address - start)] = Number(byte);
        for (const [address, byte] of prologue)
            if (address >= start && address < start + length) out[Number(address - start)] = Number(byte);
        for (let at = start & ~3n; at < start + length; at += 4n) {
            const word = imageWords.get(at);
            if (word === undefined) continue;
            for (let k = 0n; k < 4n; k++)
                if (at + k >= start && at + k < start + length)
                    out[Number(at + k - start)] = (word >>> Number(8n * k)) & 0xff;
        }
        return out;
    };
    function fsQuery(address) {
        for (const [start, size, type, permission, attr = 0] of spans)
            if (address >= start && address < start + size)
                return {addr: start, size, type, permission, attr};
        return {addr: 0n, size: FS_BASE, type: 0, permission: 0, attr: 0};
    }
    // What fsKaihen.domainLayout names: the vtable, and the memory kaiHEN
    // reads through RO (its domain table and what surrounds it), which lies
    // in .data + .bss. A case may move or drop a field through options.controls.
    const dataStart = spans[spans.length - 1][0];
    const layout = {
        rootVptr: Number(anchor),
        table: dataStart + 0x1000n, entry: dataStart + 0x1030n,
        domain: dataStart + 0x2000n, manager: dataStart + 0x3000n,
        object: dataStart + 0x10000n,
        ...options.controls
    };

    // ---- handles and the fake services ----
    const handles = new Map();
    let nextHandle = 0x8040;
    const closed = [];
    const heapHandle = 0x7777;
    const fsProcess = 0x5151, smSession = 0x5252, pmShell = 0x5353, pmMonitor = 0x5454;
    if (!options.handleClosed)
        handles.set(fsProcess, {kind: "process", pid: FS_PID, program: 0x0400000000000000n});
    handles.set(smSession, {kind: "sm"});
    handles.set(pmShell, {kind: "pm:shell"});
    handles.set(pmMonitor, {kind: "pm:dmnt"});
    handles.set(heapHandle, {kind: "session"});
    // More open handles for a case that needs them ([handle, kind]).
    for (const [handle, kind] of options.extraHandles || []) handles.set(handle, {kind});

    // ---- the chain's endpoint: the candidate IStorage and the I/O cache the exploit owns ----
    // With options.endpoint the promotion's two-bucket layout is in the fake
    // FS (kaihen/endpoint.mjs): the owned cache array, its owner object, and
    // the candidate IStorage handle (fsKaihen.candidateHandle). Reading the
    // storage below 0x4000 is the control bucket, which is the array itself.
    // From 0x4000 up it is the data bucket: whatever address the data
    // descriptor at `dataEntry` names. That is the exploit's alias into FS's
    // memory, and a range of it that is not inside one mapped span of the FS
    // image faults FS: it is recorded in endpoint.faults, and, as on the
    // console, nothing works after it.
    const storageHandle = options.storageHandle ?? 0x6666;
    const write64 = (at, value) => { write32(at, value & 0xffffffffn); write32(at + 4n, value >> 32n); };
    const read64 = (at) => read32(at) | read32(at + 4n) << 32n;
    let endpoint = null;
    if (options.endpoint) {
        const given = typeof options.endpoint === "object" ? options.endpoint : {};
        const last = spans[spans.length - 1];
        const array = given.array ?? last[0] + (last[1] > 0x800000n ? 0x400000n : 0x80000n);
        const owner = given.owner ?? array + 0x10000n;
        const dataOffset = given.dataOffset ?? 0x4000;
        const dataEntry = given.dataEntryOffset ?? 0x90;
        endpoint = {array, owner, dataOffset, dataEntry, storageHandle, dead: false,
            backing: Buffer.alloc(2 * dataOffset), overlay: new Map(),
            // What was asked of the storage, in order: {op: "read" | "write" |
            // "invalidate", where: "control" | "data" | "file", offset, size,
            // address in FS, and for a write of 8 bytes to the pointer field
            // (control, offset dataEntry + 0x20) the pointer it wrote: value}.
            ops: [], faults: [], invalidates: 0, pointerAtInvalidate: null};
        write64(array, 0n);
        write64(array + 8n, BigInt(dataOffset));
        write64(array + BigInt(dataEntry), BigInt(dataOffset));
        write64(array + BigInt(dataEntry) + 8n, BigInt(dataOffset));
        write8(array + BigInt(dataEntry + 0x10), 1n);
        write8(array + BigInt(dataEntry + 0x11), 1n);
        write8(array + BigInt(dataEntry + 0x12), 1n);
        write64(array + BigInt(dataEntry) + 0x20n, array);
        write64(owner + 0x48n, array);
        write64(owner + 0x50n, 0x5a0n);
        write32(owner + 0x58n, 0n);
        write64(owner + 0x60n, 14n);
        handles.set(storageHandle, {kind: "storage"});
        // The exploit's own two objects are in the fake memory (the layout
        // words above were written there): the control bucket, and the owner
        // object, which the chain reads through the data bucket with the
        // pointer on the owner. Everything else is the FS image.
        const own = (at, size) =>
            (at >= array && at + size <= array + BigInt(dataOffset)) ||
            (at >= owner && at + size <= owner + 0x80n);
        const inside = (at, size) => {
            if (own(at, size)) return true;
            const info = fsQuery(at);
            return info.type !== 0 && at >= info.addr && at + size <= info.addr + info.size;
        };
        const entryPointer = () => read64(endpoint.array + BigInt(endpoint.dataEntry) + 0x20n);
        // IStorage on the candidate: Read (0), Write (1), OperateRange (5).
        // OperateRange with operation 2 is the chain's RETIRE: from then on
        // the storage is the file (endpoint.backing), and the alias is gone.
        endpoint.serve = (buf, meta) => {
            assert.equal(meta.type, 4, "a plain CMIF request on the IStorage");
            assert.equal(u32(meta.header), 0x49434653, "SFCI on the IStorage request");
            const command = u32(meta.header + 8n);
            const u64 = (at) => read32(meta.header + at) | read32(meta.header + at + 4n) << 32n;
            if (endpoint.faults.length)
                throw new Error("the fake FS is down: it faulted on 0x" +
                    endpoint.faults[0].address.toString(16));
            if (command === 5) {
                assert.equal(u32(meta.header + 16n), 2, "OperateRange: operation 2, invalidate");
                const op = {op: "invalidate", where: null, offset: u64(24n), size: u64(32n), address: null};
                endpoint.ops.push(op);
                endpoint.invalidates++;
                endpoint.pointerAtInvalidate = entryPointer();
                endpoint.dead = true;
                return writeReply(buf, 0), 0;
            }
            const read = command === 0;
            assert(read ? meta.numB === 1 && meta.numA === 0 : command === 1 && meta.numA === 1 && meta.numB === 0,
                "IStorage " + (read ? "Read with one B descriptor" : "Write with one A descriptor") +
                ", not command " + command);
            const buffer = (read ? meta.B : meta.A)[0];
            const offset = u64(16n), size = u64(24n);
            assert.equal(buffer.size, size, "descriptor and input agree on the size");
            let at = null, where;
            if (endpoint.dead) {
                assert(offset + size <= BigInt(endpoint.backing.length), "beyond the file");
                where = "file";
            } else if (offset < BigInt(dataOffset)) {
                assert(offset + size <= BigInt(dataOffset), "the control bucket is 0x4000 long");
                at = array + offset;
                where = "control";
            } else {
                const within = offset - BigInt(dataOffset);
                assert(within + size <= BigInt(dataOffset), "the data bucket is 0x4000 long");
                at = entryPointer() + within;
                where = "data";
            }
            const op = {op: read ? "read" : "write", where, offset, size, address: at};
            if (!read && where === "control" && offset === BigInt(dataEntry + 0x20) && size === 8n) {
                const written = readBulk(buffer.address, 8n);
                op.value = written.readBigUInt64LE(0);
            }
            endpoint.ops.push(op);
            if (endpoint.dead) {
                if (read) writeBulk(buffer.address, endpoint.backing.subarray(Number(offset), Number(offset + size)));
                else endpoint.backing.set(readBulk(buffer.address, size), Number(offset));
                return writeReply(buf, 0), 0;
            }
            if (!inside(at, size)) {
                endpoint.faults.push(op);
                throw new Error("the fake FS faulted: the storage was asked for 0x" + size.toString(16) +
                    " bytes at 0x" + at.toString(16) + ", which is not mapped");
            }
            // options.storageResult(op, number): a result instead of 0 for an
            // operation, number being its rank among the operations of the
            // same kind on the same bucket (the n-th control read, say), for
            // a case where the endpoint fails.
            if (options.storageResult) {
                const result = Number(options.storageResult(op, endpoint.ops.filter((one) =>
                    one.where === op.where && one.op === op.op).length, endpoint.ops)) >>> 0;
                if (result) return writeReply(buf, result), 0;
            }
            const owned = own(at, size);
            if (read) {
                const bytes = owned ? readBulk(at, size) : fsImage(at, size);
                for (let i = 0; i < bytes.length; i++) {
                    const overlaid = endpoint.overlay.get(at + BigInt(i));
                    if (overlaid !== undefined) bytes[i] = overlaid;
                }
                writeBulk(buffer.address, bytes);
            } else {
                const bytes = readBulk(buffer.address, size);
                if (owned) writeBulk(at, bytes);
                else for (let i = 0; i < bytes.length; i++) endpoint.overlay.set(at + BigInt(i), bytes[i]);
            }
            return writeReply(buf, 0), 0;
        };
    }
    const stats = {roRequests: 0, roCopies: 0, roRefused: 0, roFailed: 0, bytesCopied: 0n,
        largestSpan: 0n, smRequests: 0, pmRequests: 0, dispatcher: 0, bare: 0, closes: 0,
        rop: 0, ranges: [], asked: new Set()};

    const alignedData = (data, base) => base + ((data - base + 15n) & ~15n);
    // libounce hipcParseRequest: the layout is dense, data words last.
    function parse(buf) {
        const w0 = u32(buf), w1 = u32(buf + 4n);
        const meta = {type: w0 & 0xffff, numX: (w0 >>> 16) & 15, numA: (w0 >>> 20) & 15,
            numB: (w0 >>> 24) & 15, numC: (w0 >>> 28) & 15, dataWords: w1 & 0x3ff,
            recvStaticMode: (w1 >>> 16) & 15, hasSpecial: (w1 >>> 31) & 1};
        let at = 8n;
        if (meta.hasSpecial) {
            const sp = u32(buf + at); at += 4n;
            meta.sendPid = sp & 1; meta.numCopy = (sp >>> 1) & 15; meta.numMove = (sp >>> 5) & 15;
            if (meta.sendPid) { meta.pid = read32(buf + at) | read32(buf + at + 4n) << 32n; at += 8n; }
        } else { meta.sendPid = 0; meta.numCopy = 0; meta.numMove = 0; }
        meta.copyHandles = [];
        for (let i = 0; i < meta.numCopy; i++, at += 4n) meta.copyHandles.push(u32(buf + at));
        for (let i = 0; i < meta.numMove; i++, at += 4n) meta.copyHandles.push(u32(buf + at));
        at += 8n * BigInt(meta.numX);
        const descriptor = () => {
            const d = {size: read32(buf + at), low: u32(buf + at + 4n)};
            const w2 = u32(buf + at + 8n);
            d.mode = w2 & 3; d.high = (w2 >>> 2) & 0x3fffff; d.sizeHigh = (w2 >>> 24) & 0xf;
            d.mid = (w2 >>> 28) & 0xf;
            d.address = BigInt(d.low) | BigInt(d.mid) << 32n | BigInt(d.high) << 36n;
            d.size = d.size | BigInt(d.sizeHigh) << 32n;
            at += 16n; return d;
        };
        meta.A = []; for (let i = 0; i < meta.numA; i++) meta.A.push(descriptor());
        meta.B = []; for (let i = 0; i < meta.numB; i++) meta.B.push(descriptor());
        meta.C = []; for (let i = 0; i < meta.numC; i++) meta.C.push(descriptor());
        meta.data = buf + at;
        meta.end = meta.data + BigInt(meta.dataWords) * 4n;
        meta.header = alignedData(meta.data, buf);
        return meta;
    }
    // ro/source/wire.cpp roWriteReply: an out header and nothing else.
    function writeReply(buf, result, value) {
        for (let i = 0n; i < 0x100n; i += 8n) write32(buf + i, 0n), write32(buf + i + 4n, 0n);
        write32(buf, 0x10n);                 // data words
        write32(buf + 0x10n, 0x4f434653n);   // SFCO
        write32(buf + 0x14n, 1n);
        write32(buf + 0x18n, BigInt(result >>> 0));
        if (value !== undefined) { write32(buf + 0x20n, value & 0xffffffffn); write32(buf + 0x24n, value >> 32n); }
    }
    function serveRo(buf, meta) {
        // roFsMemoryDispatch -> runMemoryCommand.
        if (meta.end > buf + 0x100n) return writeReply(buf, BAD_REQUEST), 0;   // getHeader
        if (meta.type === 5) return writeReply(buf, BAD_REQUEST), 0;           // not QueryPointerBufferSize
        if (u32(meta.header) !== 0x49434653) return writeReply(buf, BAD_REQUEST), 0;
        const command = u32(meta.header + 8n);
        const read = command === 0x524f0016;
        if (!read && command !== 0x524f0017) return writeReply(buf, BAD_REQUEST), 0;
        const shape = meta.type === 4 && !meta.sendPid && meta.numCopy === 1 && meta.numMove === 0 &&
            meta.numX === 0 && meta.numA === (read ? 0 : 1) && meta.numB === (read ? 1 : 0) &&
            meta.numC === 0 && meta.recvStaticMode === 0;
        if (!shape) return writeReply(buf, BAD_REQUEST), 0;
        if (meta.header + 16n + 32n > meta.end) return writeReply(buf, BAD_REQUEST), 0;
        const process = meta.copyHandles[0];
        if (process === 0 || process === 0xffff8000n) return writeReply(buf, BAD_REQUEST), 0;
        const target = handles.get(process) || null;
        if (!target || target.kind !== "process") return writeReply(buf, 0xe401), 0;   // svcGetProcessId
        const pid = read32(meta.header + 0x10n) | read32(meta.header + 0x14n) << 32n;
        const address = read32(meta.header + 0x18n) | read32(meta.header + 0x1cn) << 32n;
        const size = read32(meta.header + 0x20n) | read32(meta.header + 0x24n) << 32n;
        const reserved = read32(meta.header + 0x28n) | read32(meta.header + 0x2cn) << 32n;
        const capacity = meta.B[0].size;
        // Every address asked of RO, answered or refused.
        stats.asked.add(address & ~0xfffn);
        // checkFsRequest
        if (target.program !== 0x0400000000000000n || pid !== target.pid || !size ||
                size > 0x400000n || size > capacity || address > (1n << 64n) - size) {
            stats.roRefused++;
            return writeReply(buf, BAD_REQUEST), 0;
        }
        // checkCodeBlock
        const info = fsQuery(address);
        const inside = address >= info.addr && size <= info.size && address - info.addr <= info.size - size;
        const code = info.type === 3 || info.type === 4;
        if (!inside || !code || info.attr) {
            stats.roRefused++;
            return writeReply(buf, BAD_REQUEST), 0;
        }
        assert.equal(read, true, "the dump must never send the write command");
        assert.equal(reserved, 0n);
        assert.equal(meta.B[0].mode, 1, "the proven caller's buffer mode");
        assert.equal(capacity % 0x1000n, 0n, "whole pages are asked for");
        assert(capacity >= size);
        // mapRange: the kernel's answer for a range it will not map. On the
        // measured console it maps .text, execute-only or not (the kit read,
        // patched and ran code there through this alias). options.refuseMapping
        // lists permissions it refuses; options.refuseMappingAbove a size in
        // bytes above which it refuses: for the cases it ever might.
        const mapping = capacity;
        if ((options.refuseMapping || []).includes(info.permission) ||
            (options.refuseMappingAbove !== undefined && mapping > BigInt(options.refuseMappingAbove))) {
            stats.roFailed++;
            return writeReply(buf, PERMISSION_DENIED), 0;
        }
        stats.roCopies++;
        stats.bytesCopied += size;
        stats.ranges.push({address, size, capacity});
        stats.largestSpan = capacity > stats.largestSpan ? capacity : stats.largestSpan;
        writeBulk(meta.B[0].address, fsImage(address, size));
        return writeReply(buf, 0), 0;
    }
    function dispatch(handle, buf) {
        const object = handles.get(Number(handle) >>> 0);
        if (!object) throw new Error("send on a handle that is not open: " + Number(handle).toString(16));
        if (object.kind === "sm") {
            // TIPC GetServiceHandle, as kaihen/wire.mjs tipcGetService sends and reads it.
            stats.smRequests++;
            assert.equal(u32(buf), 0x11); assert.equal(u32(buf + 4n), 2);
            let name = "";
            for (let i = 8n; ; i++) { const c = Number(read8(buf + i)); if (!c) break; name += String.fromCharCode(c); }
            assert.equal(name, "ro:dmnt");
            const status = options.smKnowsRo === false ? 0x615 : 0;
            const session = status ? 0 : (nextHandle += 4);
            if (!status) handles.set(session, {kind: "ro:dmnt"});
            for (let i = 0n; i < 0x80n; i += 8n) write32(buf + i, 0n), write32(buf + i + 4n, 0n);
            write32(buf, 0x11n); write32(buf + 4n, 0x80000001n); write32(buf + 8n, 0x20n);
            write32(buf + 12n, BigInt(session)); write32(buf + 16n, BigInt(status));
            return 0;
        }
        const meta = parse(buf);
        if (object.kind === "pm:shell" || object.kind === "pm:dmnt") {
            // One u64 in, one u64 out: what the chain's pmIpcU64 sends.
            stats.pmRequests++;
            assert.equal(meta.type, 4); assert.equal(meta.hasSpecial, 0);
            assert.equal(u32(meta.header), 0x49434653, "SFCI on the PM request");
            assert.equal(u32(meta.header + 8n), object.kind === "pm:shell" ? 12 : 2);
            assert.equal(read32(meta.header + 16n) | read32(meta.header + 20n) << 32n, 0x0400000000000000n);
            assert(meta.header + 16n + 8n <= meta.end, "input inside the data words");
            if (options.pmKnowsFs === false) return writeReply(buf, 0x3ff409), 0;
            // options.pmPid: what PM answers for FS, when it should be wrong.
            return writeReply(buf, 0, options.pmPid === undefined ? FS_PID : options.pmPid), 0;
        }
        if (object.kind === "ro:dmnt") {
            stats.roRequests++;
            return serveRo(buf, meta);
        }
        if (object.kind === "storage") {
            assert.equal(Number(handle) >>> 0, endpoint.storageHandle, "the candidate IStorage");
            return endpoint.serve(buf, meta);
        }
        throw new Error("unexpected service " + object.kind);
    }

    const call_rop = (address, ...args) => {
        stats.rop++;
        if (address === DISPATCHER) {
            assert.equal(args[2], 0x1000n);
            stats.dispatcher++;
            // The SDK dispatcher's refusal for a shape it does not like.
            if (options.dispatcherRefuses && handles.get(Number(args[0]) >>> 0)?.kind === "ro:dmnt")
                return 0x25a0bn;
            return BigInt(dispatch(args[0], args[1]));
        }
        if (address === BARE) {
            // S2 argument order: (buffer, size, handle).
            stats.bare++;
            assert.equal(args[1], 0x1000n);
            return BigInt(dispatch(args[2], args[0]));
        }
        if (address === CLOSE) {
            const handle = Number(args[0]) >>> 0;
            stats.closes++;
            if (!handles.delete(handle)) return 0xe401n;
            closed.push(handle);
            return 0n;
        }
        if (options.callRop) return options.callRop(address, args, {read8, write8, handles});
        throw new Error("call_rop to an unexpected address " + address.toString(16));
    };

    // ---- sockets (the CivSwitch loader's primitives) ----
    // With options.realSink the "console" really connects, over TCP to the
    // ip:port the payload was told to use: that is how tool.test.mjs runs
    // tools/fsdump.mjs end to end against the real payload.
    let nextFd = 3;
    const sink = [];
    let sinkPeer = null, socketsOpen = 0, sinkSent = 0n;
    const peers = new Map(), dead = new Set();
    const socket = () => { socketsOpen++; return BigInt(nextFd++); };
    const connect = (fd, sockaddr, length) => {
        assert.equal(length, 16n);
        assert.equal(read8(sockaddr), 16n); assert.equal(read8(sockaddr + 1n), 2n);
        const port = (Number(read8(sockaddr + 2n)) << 8) | Number(read8(sockaddr + 3n));
        const ip = [0, 1, 2, 3].map((i) => Number(read8(sockaddr + 4n + BigInt(i)))).join(".");
        assert.equal(read32(sockaddr + 8n) | read32(sockaddr + 12n) << 32n, 0n, "sin_zero is zeroed");
        if (options.connectFails) return -0x6dn;
        sinkPeer = ip + ":" + port;
        if (options.realSink) {
            const peer = net.connect(port, ip);
            // A dead peer reports an error to send(), as a real one would.
            peer.on("error", () => { dead.add(Number(fd)); });
            peers.set(Number(fd), peer);
        }
        return 0n;
    };
    const send = (fd, address, length, flags) => {
        assert.equal(flags, 0);
        if (options.stalledSink) return 0n;
        const whole = readBulk(address, length);
        if (options.realSink) {
            if (dead.has(Number(fd))) return -1n;
            const peer = peers.get(Number(fd));
            // options.sinkCutAfter: the stream dies after that many bytes.
            const cut = options.sinkCutAfter === undefined ? null : BigInt(options.sinkCutAfter);
            const part = cut !== null && sinkSent + length > cut ? cut - sinkSent : length;
            sinkSent += part;
            if (part === length) {
                peer.write(whole);
                return length;
            }
            dead.add(Number(fd));
            peer.end(whole.subarray(0, Number(part)));
            return -1n;
        }
        // A short write every other call, to exercise the send loop: what
        // is pushed is exactly what the return value says was accepted.
        const part = whole.length > 100 && sink.length % 2 === 0 ? whole.length - 7 : whole.length;
        sink.push(whole.subarray(0, part));
        return BigInt(part);
    };
    const close = (fd) => {
        socketsOpen--;
        if (options.realSink) peers.get(Number(fd))?.end();
        return 0n;
    };
    // ---- the payload, in its own context ----
    const sandbox = {
        read8, read32, read64: (a) => read32(a) | read32(a + 4n) << 32n, write8, write32,
        write64: (a, v) => { write32(a, v & 0xffffffffn); write32(a + 4n, v >> 32n); },
        malloc, free, log, call_rop, socket, connect, send, close, setTimeout,
        sdk_base: SDK, main_base: 0x7000000000n,
        sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
        // A copy of what the case passed: the chain adds the handles it
        // opens to this list (kaihen/state.mjs track), and a list a case
        // keeps has to stay what it wrote.
        __KH_TRACKED: (options.tracked || [
            {handle: heapHandle, label: "sdcard"},
            {handle: smSession, label: "export-FS sm session"},
            {handle: pmShell, label: "pm:shell"},
            {handle: pmMonitor, label: "pm:dmnt"},
            {handle: fsProcess, label: "export-FS process"}]).map((item) => ({...item}))
    };
    if (!options.noFsdump)
        sandbox.__FSDUMP = {pcIp: "10.1.2.3", pcPort: 39390, chain: false,
            dataWindow: kit ? undefined : SMALL_WINDOW, ...(options.fsdump || {})};
    // A case may add to, or override, what the promotion left behind (the real
    // chain's first stage reads fsKaihen.endpoint); the layout's other
    // addresses stay, as numbers.
    const extraState = options.fsKaihen && typeof options.fsKaihen === "object" ? options.fsKaihen : {};
    if (!options.noAnchor) {
        const numbers = (record) => Object.fromEntries(
            Object.entries(record).map(([key, value]) => [key, Number(value)]));
        // With an endpoint: the candidate IStorage, and the layout the chain's
        // first stage reads back (kaihen/endpoint.mjs armEndpoint:
        // fsKaihen.endpoint), as options.endpoint has it.
        sandbox.fsKaihen = {...(endpoint ? {candidateHandle: storageHandle,
            endpoint: {array: Number(endpoint.array), owner: Number(endpoint.owner),
                dataOffset: endpoint.dataOffset, dataEntryOffset: endpoint.dataEntry}} : {}),
            ...extraState,
            domainLayout: numbers({...layout, ...(extraState.domainLayout || {})})};
    }
    if (options.kh) sandbox.__KH = options.kh;
    if (options.extra) Object.assign(sandbox, options.extra);
    const context = vm.createContext(sandbox);
    let error = null;
    // options.runs: payloads sent one after another on the same boot. Between
    // them options.betweenRuns(sandbox, run) may change what the next one is
    // told (its __FSDUMP); what the earlier ones left on globalThis stays.
    const runs = options.runs ?? 1;
    // Where each payload's stream begins in the sink, in bytes: a second
    // payload starts its frame numbers again.
    const sinkMarks = [];
    try {
        for (let run = 1; run <= runs; run++) {
            if (run > 1 && options.betweenRuns) await options.betweenRuns(sandbox, run);
            sinkMarks.push(sink.reduce((sum, part) => sum + part.length, 0));
            await vm.runInContext(await payload(options.entry), context, {filename: "payload.js"});
        }
    } catch (e) { error = e; }
    const after = {
        kh: sandbox.__KH, tracked: sandbox.__KH_TRACKED, khMode: sandbox.__KH_MODE,
        khSkip: sandbox.__KH_SKIP, khManifest: !!sandbox.__KH_MANIFEST,
        hasCoreApi: Object.prototype.hasOwnProperty.call(sandbox, "__CIVSWITCH_CORE_API__")
    };
    return {error, lines, sink: Buffer.concat(sink), sinkPeer, stats, closed, handles,
        fsProcess, allocations, spans, anchor, fsImage, socketsOpen, after, sandbox, layout,
        endpoint, sinkMarks};
}

// Parse the NS2S stream the way the PC receiver does.
export function parseSink(data) {
    let at = 0, seq = 0;
    const frames = [];
    while (at < data.length) {
        assert(at + 20 <= data.length, "truncated header");
        const magic = data.readUInt32LE(at), tag = data.readUInt32LE(at + 4);
        const number = data.readUInt32LE(at + 8), len = data.readUInt32LE(at + 12);
        const crc = data.readUInt32LE(at + 16);
        assert.equal(magic, 0x4E533253, "magic"); assert.equal(number, seq, "seq");
        assert(len <= 0x10000, "len"); assert(at + 20 + len <= data.length, "truncated payload");
        const payload = data.subarray(at + 20, at + 20 + len);
        assert.equal(zlib.crc32(payload) >>> 0, crc, "crc of frame " + seq);
        frames.push({tag, seq, payload}); seq++; at += 20 + len;
    }
    return frames;
}

// The dump's frames: everything but the log frames. Returns [] when nothing
// was sent.
// The stream of one payload: the only one, or run N of options.runs.
export function runSink(h, run = 1) {
    return h.sink.subarray(h.sinkMarks[run - 1], h.sinkMarks[run]);
}

export function dumpFrames(h, data = h.sink) {
    return parseSink(data).filter((f) => f.tag !== 5);
}

// The lines the payload sent as log frames, in order.
export function sinkLog(h, data = h.sink) {
    return parseSink(data).filter((f) => f.tag === 5).map((f) => f.payload.toString("utf8"));
}

export function verifySink(h, data = h.sink) {
    const all = parseSink(data);
    const log = sinkLog(h, data);
    // Log frames sit anywhere, before the manifest included.
    const frames = all.filter((f) => f.tag !== 5);
    assert.equal(frames[0].tag, 2, "manifest first among the dump's frames");
    const manifest = JSON.parse(frames[0].payload.toString());
    const eof = frames[frames.length - 1];
    assert.equal(eof.tag, 3, "eof last: " + eof.tag);
    const summary = JSON.parse(eof.payload.toString());
    assert.equal(summary.ok, true);
    const dataFrames = frames.filter((f) => f.tag === 1);
    let cursor = 0;
    const files = {};
    for (const block of manifest.blocks) {
        const chunk = Buffer.concat(dataFrames.slice(cursor, cursor + block.frames).map((f) => f.payload));
        cursor += block.frames;
        assert.equal(chunk.length, Number(BigInt(block.dumpSize)), block.name + " length");
        files[block.name] = {chunk, block};
    }
    assert.equal(cursor, dataFrames.length);
    assert.equal(summary.frames, dataFrames.length);
    assert.equal(summary.bytes, "0x" + dataFrames.reduce((sum, f) => sum + f.payload.length, 0).toString(16));
    return {manifest, files, frames, summary, log};
}

// The reads behind a finished dump. The payload reads every piece of every
// block once before it announces anything (the dry pass), then again to send
// it (the send pass), N being the blocks' `reads` summed, and the two are
// the same sequence. Each pass must tile the blocks in order, exactly. The
// send pass is the last N successful reads and the dry pass the N before
// it; between the two, one read of 12 bytes or none: the first words of
// .text, for an image that starts with the measured branch (the third build,
// kaihen/fsdump3.mjs). What was read before the dry pass (the search's
// probes, and in --chain mode the read of the block RO refuses) is not this
// function's to say. `ranges` holds every successful read; matching a
// planned read by address alone would count a probe that equals it.
export function dumpReads(h, manifest) {
    // A block that came through the endpoint took no read through RO.
    const count = manifest.blocks.reduce((sum, block) =>
        sum + (block.source === "endpoint" ? 0 : block.reads || 1), 0);
    const ranges = h.stats.ranges;
    assert(ranges.length >= 2 * count, "at least the two passes among " + ranges.length + " reads");
    const sent = ranges.slice(-count);
    const earlier = ranges.slice(0, -count);
    // The read between the two passes, when there is one, is the last before
    // the send pass.
    const between = earlier.at(-1)?.size === 12n ? earlier.pop() : null;
    const dry = earlier.slice(-count);
    assert.deepEqual(dry, sent, "the dump sent what it had read before announcing it");
    const wantsEntryRead = manifest.version >= 3 &&
        manifest.blocks.some((block) => block.name === "text" && block.firstWord === "0x14000003");
    assert.equal(between !== null, wantsEntryRead, "a read of 12 bytes between the two passes, or none");
    if (between)
        assert.deepEqual(between, {address: BigInt(manifest.blocks[0].start), size: 12n, capacity: 0x1000n},
            "the first words of .text, read once");
    let index = 0;
    for (const block of manifest.blocks) {
        if (block.source === "endpoint") continue;
        const start = BigInt(block.start), dumpSize = BigInt(block.dumpSize);
        let at = 0n;
        for (let read = 0; read < (block.reads || 1); read++) {
            const range = sent[index++];
            assert.equal(range.address, start + at, block.name + ", read " + read + ": address");
            assert(range.size > 0n && range.size <= BigInt(manifest.readBytes), block.name + ": read size");
            assert.equal(range.capacity, ((range.size + 0xfffn) & ~0xfffn), "whole pages, and only those");
            at += range.size;
        }
        assert.equal(at, dumpSize, block.name + ": the reads cover it exactly");
    }
    return {count, dry, sent, total: ranges.length};
}

// Every dumped byte against the fake FS image; returns the byte count.
export function verifyBytes(h, files) {
    let checked = 0;
    for (const [name, {chunk, block}] of Object.entries(files)) {
        const want = h.fsImage(BigInt(block.start), BigInt(block.dumpSize));
        assert(chunk.equals(want), name + ": differs from the FS image at byte " +
            chunk.findIndex((byte, index) => byte !== want[index]));
        checked += chunk.length;
    }
    return checked;
}

// What a finished dump must leave behind: no socket, no extra handle, no
// buffer, and the core API object removed again (tools/bundle.mjs).
export function verifyClean(h, fsProcessAbsent = false) {
    assert.equal(h.socketsOpen, 0, "sockets left open");
    for (const item of h.allocations)
        assert.equal(item.freed, true, "buffer at " + item.at + " (" + item.bytes + " bytes) not freed");
    assert.equal(h.handles.has(h.fsProcess), !fsProcessAbsent, "the FS process handle was closed");
    assert(h.handles.has(0x5252) && h.handles.has(0x5353) && h.handles.has(0x5454) && h.handles.has(0x7777),
        "a handle the chain left was closed: " + [...h.handles.keys()].map((k) => k.toString(16)));
    assert.equal([...h.handles.values()].filter((v) => v.kind === "ro:dmnt").length, 0,
        "the ro:dmnt session was left open");
    assert.equal(h.after.hasCoreApi, false, "__CIVSWITCH_CORE_API__ was not removed");
}
