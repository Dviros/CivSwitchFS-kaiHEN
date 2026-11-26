// kaiHEN port — FS image dump, second build: read the FS process's code
// memory through kaiHEN RO's private ro:dmnt reader and stream it to the PC
// sink that src/fsdump2.js opened (tools/fsdump.mjs receives).
//
// Lineage: fsdump.mjs of the first build, which was fired on 2026-11-24 at
// 17:23 and stopped at "no process id below 64 goes with the FS process
// handle". That build tried the vtable address for 64 process ids and took
// RO's refusal every time for a wrong pid. The pid was right: the address
// was in the block RO refuses for its attributes, as the kit's probe of FS
// had shown (fsdump2-blocks.mjs has the measurements). The rules here follow
// from that, and are the difference between the builds:
//
//   1. The pid is established on an address kaiHEN itself reads through RO
//      on every boot, so that a refusal there does mean a wrong pid: FS's
//      domain table and what surrounds it (kaihen-src/common/domain_mount.hpp,
//      loader_gate.hpp and package.hpp, all on RetainedMemory<RoProcess>).
//      Exactly one pid reads it, and a wrong pid is refused before RO looks
//      at any address.
//   2. The dump starts from the first page at or below the vtable address
//      that RO reads, which is .rodata, and the blocks take their names from
//      their places around it. The vtables are in a block RO refuses, and
//      are recorded as not in the dump.
//   3. Nothing is announced before it has been read once. Every piece of
//      every block goes through RO before the manifest does. A piece the
//      kernel will not map at that size is halved, down to the size the
//      search has already read of that block; only a block that cannot be
//      read even so is left out, with RO's answer. (No read larger than one
//      page had been made through this command on the console before this
//      build: kaiHEN reads at most 256 bytes, the kit's probes one page.)
//
// Read-only towards the console. The only writes are to buffers this module
// allocates in the game's own heap and to the sink: the reader's write
// command is never built, and the SD card is not touched.
//
// Every request is built by the chain's builders (kaihen/wire.mjs), so the
// bytes on the wire are the ones the chain has already sent.

import coreRuntime, {waitMs} from "../core/runtime.mjs";
import {u64Bytes, readU64LE, readNative} from "./state.mjs";
import {bareSendTransport, buildCmif, tipcGetService} from "./wire.mjs";
import {FS_SM_LABEL, check, trackedHandle} from "./fsdump-handle.mjs";
import {
    DEFAULT_ANCHOR_SCAN, DEFAULT_DATA_WINDOW, DEFAULT_FRAME_BYTES, DEFAULT_PROBE_READ,
    FS_PROGRAM_ID, KERNEL_PERMISSION_DENIED, PAGE, RO_BAD_REQUEST, RO_MAX_READ, RO_READ_COMMAND,
    SINK, SINK_MAX_PAYLOAD, blockIndexAt, crcFinish, crcStart, crcUpdate, findAnchorPage, hex,
    isBtiInstruction, planFromAnchor, refusedPagesIn, walkBlocks
} from "./fsdump2-blocks.mjs";

const {log, malloc, free, closeHandle, sendIPC, cmifReply, read_bytes, read32} = coreRuntime;

// PM queries the chain itself sends (kaihen/pm.mjs): each takes a program
// id and answers with its process id. pm:shell's is the one every chain run
// makes. PM's answer is only a candidate: rule 1 decides.
const PM_QUERIES = [
    {label: "pm:shell", command: 12},
    {label: "pm:dmnt", command: 2}
];

// The fields of the promotion's layout record (core/promotion.mjs) that name
// memory kaiHEN reads through RO, in the order they are tried.
const CONTROL_FIELDS = ["table", "entry", "object", "domain", "manager"];

// RO's limit per read is 4 MiB. A game that cannot spare that gets a smaller
// buffer and more reads; the dump is the same either way.
const BUFFER_STEPS = [RO_MAX_READ, 0x100000n, 0x40000n];

// The smallest piece a block is read in when a larger one fails: what the
// search's accepted probes have already read of it (DEFAULT_PROBE_READ).
const MIN_PIECE = DEFAULT_PROBE_READ;

// The sink test's bound (CivSwitch/payloads/lp-g0-sinktest.js): a blocking
// send to a receiver that stopped reading would look like a frozen game, so
// past the budget the dump stops and says so.
const SEND_BUDGET_BASE_MS = 20000;
const SEND_BUDGET_PER_MIB_MS = 20000;
const CRC_SLICE = 0x4000n;
const PROBE_BYTES = 16n;

// -- Game-side buffers --------------------------------------------------------

// A page-aligned buffer of `bytes` bytes, as the chain's arena pages are.
function aligned(raw, bytes) {
    return {raw, page: (raw + 0xfffn) / 0x1000n * 0x1000n, bytes};
}

function allocate(bytes) {
    const raw = malloc(bytes + 0x2000n);
    check(Number(raw) !== 0, "malloc failed for " + hex(bytes) + " bytes");
    return aligned(raw, bytes);
}

function release(buffer) {
    if (buffer) free(buffer.raw);
}

// The first of BUFFER_STEPS the game's heap can still provide.
function largestBuffer() {
    for (const bytes of BUFFER_STEPS) {
        const raw = malloc(bytes + 0x2000n);
        if (Number(raw) !== 0) return aligned(raw, bytes);
    }
    check(false, "malloc failed even for " +
        hex(BUFFER_STEPS[BUFFER_STEPS.length - 1]) + " bytes");
}

// -- Requests -----------------------------------------------------------------

// One request through the game's SDK dispatcher, falling back to the bare
// svc wrapper the way the chain's cmifSend does.
function createSender() {
    const send = (handle, packet) => {
        let transport = Number(sendIPC(handle, packet)) >>> 0;
        if (transport === 0) return 0;
        send.fallbacks++;
        send.lastDispatcher = transport;
        transport = bareSendTransport(handle, packet);
        send.lastBare = transport;
        return transport;
    };
    send.fallbacks = 0;
    return send;
}

// A result the way the logs name it.
function resultLabel(result) {
    if (result === RO_BAD_REQUEST) return "0x1759 (RO's refusal)";
    if (result === 0xe401) return "0xe401 (kernel: invalid handle)";
    if (result === KERNEL_PERMISSION_DENIED) return "0xd401 (kernel: permission denied)";
    return hex(result);
}

// kaiHEN RO's reader (ro/source/fs_memory.cpp): a COPY of the FS process
// handle, {FS pid, address, size, 0}, and one out buffer of at least `size`
// bytes. RO answers 0, or a result, and on a result it touches nothing.
function createReader(send, session, process, packet, data, capacity) {
    let probes = 0;

    function request(address, size, processId) {
        check(size > 0n && size <= capacity, "read size out of RO's range");
        // RO maps whole pages; ask for this read's pages only, so a 16-byte
        // probe costs one page and not the whole buffer.
        const span = ((size + PAGE - 1n) / PAGE) * PAGE;
        buildCmif(packet, {
            cmd: RO_READ_COMMAND,
            input: [...u64Bytes(processId), ...u64Bytes(address),
                ...u64Bytes(size), ...u64Bytes(0n)],
            b: [{addr: data, size: span}],
            copies: [process]
        });
        probes++;
        const transport = send(session, packet);
        check(transport === 0, "ro:dmnt transport failed with " + hex(transport) +
            " (is kaiHEN's RO running?)");
        return cmifReply(packet).result >>> 0;
    }

    return {
        get probes() { return probes; },
        result: request,
        read(address, size, processId) {
            const result = request(address, size, processId);
            check(result === 0, "RO could not read " + hex(size) + " bytes at " +
                hex(address) + ": " + resultLabel(result));
        }
    };
}

// FS's process id from PM, or 0n when no PM session answers.
function pmProcessId(send, packet) {
    for (const query of PM_QUERIES) {
        const session = trackedHandle(query.label);
        if (!session) continue;
        buildCmif(packet, {cmd: query.command, input: u64Bytes(FS_PROGRAM_ID),
            rawWords: 10});
        if (send(session, packet) !== 0) continue;
        const reply = cmifReply(packet);
        if (reply.result !== 0) continue;
        const pid = readU64LE(readNative(packet + BigInt(reply.data), 8), 0);
        if (pid > 0n && pid < 0x1000000n) return pid;
    }
    return 0n;
}

// Where to look: the vtable address, and the addresses kaiHEN reads.
function whereToLook() {
    const state = globalThis.fsKaihen;
    const layout = state && state.domainLayout;
    check(layout, "fsKaihen.domainLayout is missing");
    const inImage = (value) => Number.isSafeInteger(value) && value >= 0x100000000 &&
        value < 0x8000000000;
    const vtable = Number(layout.rootVptr);
    check(inImage(vtable), "fsKaihen.domainLayout.rootVptr is missing");
    const controls = [];
    for (const name of CONTROL_FIELDS) {
        const value = Number(layout[name]);
        if (inImage(value)) controls.push({name, at: BigInt(value) & ~0xfn});
    }
    check(controls.length > 0, "fsKaihen.domainLayout names none of what kaiHEN reads (" +
        CONTROL_FIELDS.join(", ") + ")");
    return {vtable: BigInt(vtable), controls};
}

// FS's process id as RO sees it through the FS process handle: the one pid
// that reads an address kaiHEN reads. On each address PM's answer is tried
// first, then every pid below 64 (FS was 8 on the measured boot). Only RO's
// refusal is a wrong pid. Any other answer is a dead handle or a handle that
// is not FS's process, and stops the dump at the request that got it.
function findFsPid(reader, controls, send, packet) {
    const fromPm = pmProcessId(send, packet);
    for (const control of controls) {
        const candidates = [];
        if (fromPm !== 0n) candidates.push({pid: fromPm, by: "pm"});
        for (let pid = 1n; pid < 0x40n; pid++)
            if (pid !== fromPm) candidates.push({pid, by: "trial"});
        for (const candidate of candidates) {
            const result = reader.result(control.at, PROBE_BYTES, candidate.pid);
            check(result === 0 || result === RO_BAD_REQUEST,
                "RO could not read " + control.name + " at " + hex(control.at) + ": " +
                resultLabel(result) + " (the FS process handle is closed, or is" +
                " not FS's process)");
            if (result === 0)
                return {pid: candidate.pid, by: candidate.by, control, fromPm};
        }
    }
    check(false, "no process id below 64 reads any FS address through the FS " +
        "process handle (RO refused " + reader.probes + " reads): the handle is " +
        "not FS's process");
}

// Reads [at, at + size) of `item` once, and remembers it in item.pieces. A
// range the kernel will not map at that size is halved (in whole pages, each
// half at least MIN_PIECE) and both halves are tried; when a range that
// cannot be halved fails, item.leftOut says where and with what answer, and
// no piece after it is read.
function readOnce(reader, pid, item, at, size, data) {
    const result = reader.result(item.start + at, size, pid);
    if (result === 0) {
        // With the first piece in the buffer: the block's first word.
        if (at === 0n) item.firstWord = read32(data.page);
        item.pieces.push({at, size});
        return true;
    }
    const half = size / 2n / PAGE * PAGE;
    if (half >= MIN_PIECE)
        return readOnce(reader, pid, item, at, half, data) &&
            readOnce(reader, pid, item, at + half, size - half, data);
    item.leftOut = {result, at, size};
    return false;
}

// The CRC of `length` bytes at `address`, a slice at a time with a yield in
// between: no long synchronous stretch on the game's thread.
async function crcOf(address, length) {
    let state = crcStart();
    for (let at = 0n; at < length; at += CRC_SLICE) {
        const count = length - at < CRC_SLICE ? length - at : CRC_SLICE;
        state = crcUpdate(state, read_bytes(address + at, Number(count)));
        if (at + count < length) await waitMs(0);
    }
    return crcFinish(state);
}

// -- The dump -----------------------------------------------------------------

export async function dumpFsImage(options) {
    const started = Date.now();
    const sink = options.sink;
    check(sink && sink.alive, "the sink is not connected");
    // A sink that already stopped taking log lines would stop here too.
    check(sink.failure === null, sink.failure);
    const frameBytes = BigInt(options.frameBytes ?? DEFAULT_FRAME_BYTES);
    check(frameBytes > 0n && frameBytes <= BigInt(SINK_MAX_PAYLOAD) &&
        frameBytes % PAGE === 0n,
        "frame size must be whole pages, at most 64 KiB");
    const dataWindow = BigInt(options.dataWindow ?? DEFAULT_DATA_WINDOW);
    check(dataWindow > 0n && dataWindow <= 0x1000000n,
        "the data window must be between 1 byte and 16 MiB");
    const process = Number(options.process) >>> 0;
    const sm = trackedHandle(FS_SM_LABEL);
    check(process !== 0, "no FS process handle is open on this boot");
    check(sm !== 0, "FS's sm: session is not open on this boot; start kaiHEN first");

    const packet = allocate(0x1000n);
    let data = null;
    let session = 0;
    let frames = 0;
    let bytes = 0n;
    try {
        const lookup = tipcGetService(sm, "ro:dmnt", packet.page);
        check(lookup.handle !== 0, "sm refused ro:dmnt with " + hex(lookup.result) +
            " (is kaiHEN's RO running?)");
        session = lookup.handle;

        const send = createSender();
        data = largestBuffer();
        const reader = createReader(send, session, process, packet.page,
            data.page, data.bytes);

        // 1. The pid, on memory kaiHEN reads through RO on every boot.
        const {vtable, controls} = whereToLook();
        const found = findFsPid(reader, controls, send, packet.page);
        const pid = found.pid;
        await log("FSD: FS pid " + pid + " (from " + found.by + "): RO read " +
            found.control.name + " at " + hex(found.control.at) +
            (found.fromPm !== 0n && found.by === "trial" ?
                "; PM had said " + found.fromPm : ""));

        // RO's refusal is the one answer that means "no block here": the
        // range is unmapped, or in a block with attributes. Any other failure
        // is a range the kernel would not map: remembered, because such a
        // block exists and is not in the dump. The pages refused are kept, to
        // say of each gap in the dump whether RO refused all of them.
        const failures = new Map();
        const refused = new Set();
        const ok = (address, size) => {
            const result = reader.result(address, size, pid);
            if (result === RO_BAD_REQUEST) {
                refused.add((address & ~(PAGE - 1n)) / PAGE);
            } else if (result !== 0) {
                const seen = failures.get(result) || {count: 0, first: address};
                seen.count++;
                failures.set(result, seen);
            }
            return result === 0;
        };

        // 2. The first page RO reads at or below the vtable address, and the
        // blocks around it. Small probes only, none larger than the buffer;
        // the window is how far into a block above it RO is asked to look
        // (fsdump2-blocks.mjs walkBlocks).
        const anchor = findAnchorPage(ok, vtable);
        check(anchor !== null, "RO reads no page within " + hex(DEFAULT_ANCHOR_SCAN) +
            " pages at or below the vtable address " + hex(vtable) +
            " (RO refuses all of the FS image there)");
        await log(anchor.steps === 0n ?
            "FSD: the vtable address " + hex(vtable) + " is in a block RO reads" :
            "FSD: RO refuses the vtable address " + hex(vtable) + " and the " +
            anchor.steps + " pages above " + hex(anchor.page) + ": reading from there");
        const blocks = walkBlocks(ok, anchor.page, {window: dataWindow,
            maxRead: DEFAULT_PROBE_READ < data.bytes ? DEFAULT_PROBE_READ : data.bytes});
        if (send.fallbacks > 0)
            await log("FSD: the SDK dispatcher refused " + send.fallbacks +
                " requests (" + hex(send.lastDispatcher) + "); the bare svc" +
                " send answered " + hex(send.lastBare));
        const plan = planFromAnchor(blocks, blockIndexAt(blocks, anchor.page), {dataWindow});

        // 3. Every piece of every block is read once before anything is
        // announced (readOnce).
        for (const item of plan) {
            item.pieces = [];
            let at = 0n;
            while (at < item.dumpSize && item.leftOut === undefined) {
                const size = item.dumpSize - at < data.bytes ? item.dumpSize - at : data.bytes;
                if (readOnce(reader, pid, item, at, size, data)) at += size;
            }
        }

        const warnings = [];
        const sending = [];
        for (let index = 0; index < plan.length; index++) {
            const item = plan[index];
            const gap = blocks[index].gapBelow;
            if (item.leftOut !== undefined) {
                warnings.push(item.role + " is not in the dump: RO answered " +
                    resultLabel(item.leftOut.result) + " for " + hex(item.leftOut.size) +
                    " bytes at " + hex(item.start + item.leftOut.at));
                continue;
            }
            sending.push(item);
            const extent = item.size === null ?
                "(end not followed: at least " + hex(dataWindow) + " long)" : "+" + hex(item.size);
            await log("FSD: " + item.role + " " + hex(item.start) + " " + extent +
                (gap ? " (gap " + hex(gap) + " below)" : "") +
                (item.dumpSize === item.size ? "" : ", dumping " + hex(item.dumpSize)) +
                (item.pieces.length > 1 ? ", in " + item.pieces.length + " reads" : ""));
        }

        // What the name .text rests on. The block under .rodata is called
        // .text for its place; a kernel image starts with a BTI instruction,
        // which is the one check RO's answer cannot make.
        const text = sending.find((item) => item.role === "text");
        let textConfirmed = null;
        if (text) {
            textConfirmed = isBtiInstruction(text.firstWord);
            if (textConfirmed)
                await log("FSD: text starts with " + hex(text.firstWord) + ", a BTI instruction");
            else
                warnings.push("the block under .rodata starts with " + hex(text.firstWord) +
                    ", not a BTI instruction: 'text' is its place's name, not a measurement");
        }

        // What lies between the blocks, and is not in the dump.
        const skipped = [];
        let vtableSkipped = false;
        for (let index = 1; index < blocks.length; index++) {
            const gap = blocks[index].gapBelow;
            if (gap === 0n) continue;
            const start = blocks[index - 1].end, end = blocks[index].start;
            const pages = Number(gap / PAGE);
            const pagesRefused = refusedPagesIn(refused, start, end);
            skipped.push({start: hex(start), end: hex(end), bytes: hex(gap), pages, pagesRefused});
            const holdsVtable = vtable >= start && vtable < end;
            vtableSkipped = vtableSkipped || holdsVtable;
            await log("FSD: not in the dump: " + hex(gap) + " bytes from " + hex(start) +
                " to " + hex(end) + " (" + (pagesRefused === pages ?
                    "RO refused every page" : "RO refused " + pagesRefused + " of its " +
                    pages + " pages; the rest were not asked about") + ")" +
                (holdsVtable ? "; the vtables are among them" : ""));
        }
        for (const item of plan)
            if (item.leftOut !== undefined)
                skipped.push({start: hex(item.start + item.leftOut.at),
                    bytes: hex(item.dumpSize - item.leftOut.at),
                    reason: "RO answered " + hex(item.leftOut.result)});
        if (anchor.steps > 0n && vtableSkipped)
            warnings.push("the vtables are not in the dump: RO refuses the block " +
                "that holds " + hex(vtable) + " for its attributes (the kit measured " +
                "MemAttr_IsPermissionLocked there), and the kernel lets no other " +
                "process map it");
        for (const [result, seen] of failures)
            warnings.push("RO answered " + resultLabel(result) + " for " + seen.count +
                " reads (first at " + hex(seen.first) + "): a code block it could" +
                " not map there is not in the dump");
        for (const warning of warnings)
            await log("FSD: WARNING: " + warning);

        const manifest = {
            tool: "civswitchfs-fsdump",
            version: 2,
            programId: hex(FS_PROGRAM_ID),
            processId: Number(pid),
            pidSource: found.by,
            pmProcessId: found.fromPm === 0n ? null : Number(found.fromPm),
            control: {name: found.control.name, address: hex(found.control.at)},
            vtable: hex(vtable),
            vtableInDump: anchor.steps === 0n,
            anchor: hex(anchor.page),
            anchorSteps: Number(anchor.steps),
            frameBytes: Number(frameBytes),
            readBytes: hex(data.bytes),
            roles: "position",
            textConfirmed,
            blocks: sending.map((item) => ({
                name: item.role,
                start: hex(item.start),
                // null for a block whose end was not followed: it reaches
                // at least `dataWindow` past its start.
                size: item.size === null ? null : hex(item.size),
                dumpSize: hex(item.dumpSize),
                gapBelow: hex(blocks[plan.indexOf(item)].gapBelow),
                firstWord: item.firstWord === undefined ? null : hex(item.firstWord),
                // The reads it took: more than one when RO would not map it whole.
                reads: item.pieces.length,
                // A frame never spans two reads, so the count comes from the
                // pieces, not from the block's size.
                frames: item.pieces.reduce((sum, piece) =>
                    sum + Number((piece.size + frameBytes - 1n) / frameBytes), 0)
            })),
            skipped,
            warnings
        };
        sink.sendText(SINK.TAG_MANIFEST, JSON.stringify(manifest));

        const sendStarted = Date.now();
        const budget = SEND_BUDGET_BASE_MS +
            SEND_BUDGET_PER_MIB_MS * Number(sending.reduce((sum, item) => sum + item.dumpSize, 0n) >> 20n);
        for (const item of sending) {
            // The same reads that succeeded before the manifest, in the same
            // pieces.
            for (const piece of item.pieces) {
                reader.read(item.start + piece.at, piece.size, pid);
                for (let offset = 0n; offset < piece.size; offset += frameBytes) {
                    const length = piece.size - offset < frameBytes ?
                        piece.size - offset : frameBytes;
                    const crc = await crcOf(data.page + offset, length);
                    sink.sendFrame(SINK.TAG_DATA, data.page + offset, length, crc);
                    frames++;
                    bytes += length;
                    check(Date.now() - sendStarted <= budget,
                        "the sink fell behind: " + frames + " frames in " +
                        ((Date.now() - sendStarted) / 1000).toFixed(1) + " s");
                    // A frame of the game's own between sends.
                    await waitMs(0);
                }
            }
            await log("FSD: " + item.role + " sent, " + frames + " frames, " +
                hex(bytes) + " bytes");
        }
        const seconds = (Date.now() - started) / 1000;
        sink.sendText(SINK.TAG_EOF, JSON.stringify({
            ok: true, frames, bytes: hex(bytes), seconds, probes: reader.probes
        }));
        if (sink.failure !== null)
            await log("FSD: WARNING: " + sink.failure);
        await log("FSD: DUMP COMPLETE " + frames + " frames, " + hex(bytes) +
            " bytes, " + reader.probes + " RO requests, " + seconds.toFixed(1) + " s");
        return {blocks: sending, manifest, frames, bytes, warnings};
    } catch (error) {
        // Tell the receiver this is a payload-side stop, not a crash.
        try {
            sink.sendText(SINK.TAG_ABORT, JSON.stringify({
                ok: false, frames, bytes: hex(bytes),
                error: String(error && error.message ? error.message : error)
            }));
        } catch (ignored) { /* the receiver reports the short stream */ }
        throw error;
    } finally {
        if (session) {
            const result = Number(closeHandle(session)) >>> 0;
            if (result !== 0)
                await log("FSD: closing the ro:dmnt session answered " + hex(result));
        }
        release(data);
        release(packet);
    }
}
