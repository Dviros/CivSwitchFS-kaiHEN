// kaiHEN port — FS image dump, third build: the second build's dump, and
// the block RO refuses read through the chain's own endpoint before the
// chain retires it. tools/fsdump.mjs receives what src/fsdump3.js streams.
//
// Lineage: fsdump2.mjs of the second build, fired on 2026-11-24 at 18:57
// (CivSwitchFS/fsdumps/20261124-185708) and left as it was fired. That dump
// is whole except for one block of 0x11000 bytes between .rodata and .data:
// the relocated pointers, with the vtables, .dynamic and the GOT. RO refuses
// it for its attributes and the kernel lets no other process map it, so no
// reader through RO can have it.
//
// The chain has a reader of another kind, kaihen/endpoint.mjs readFs: the
// candidate IStorage's cache descriptor is pointed at an address, and FS
// itself copies from there. It is armed at the chain's endpoint stage and
// retired in the chain's finally, so it exists only while the chain runs.
// src/fsdump3.js wraps the chain's log. The line the chain logs right after
// its bootstrap stage is awaited by the chain, and in that pause
// stashRefusedBlock (below) reads the block and keeps the bytes on
// globalThis.__FSDUMP_STASH. dumpFsImage sends them as a block of their own,
// where it lies, and the image has no hole.
//
// readFs is FS dereferencing a pointer this code chooses, so the range is
// not open to argument: fsdump3-blocks.mjs measuredRefusedBlock admits one
// range, and only for the image that was measured (MEASURED there: every
// value of the layout that RO can read must match). For any other image the
// block stays out of the dump and the log says which value differed. RO's
// refusal is the same for a block with attributes and for memory that is
// not mapped, so this is what the rule rests on, and a hole inside a gap
// that looks like the measured one would be read (gap.test.mjs says so).
//
// The chain's descriptor is left as the chain had it: its pointer is read
// first and put back last, and if the read itself fails nothing more is
// asked of the endpoint. The chain asks nothing of it between that line and
// its RETIRE, whose own write is to the control bucket.
//
// Two smaller changes from the second build, from what its run showed:
//   - a failure is logged before the stop frame is sent. The stop frame
//     ends the sink's stream, and the loader's log returned nothing on
//     either console run, so the reason did not reach the PC.
//   - the start of .text is also taken for an entry when it is `b .+12`
//     over two image offsets into .rodata, which is how the measured image
//     begins. The second build expects a BTI instruction there, and warned.
//
// Towards the console: RO's reader is only asked to read. The endpoint is
// asked to read the block, and its control bucket is written as the chain's
// own reader writes it: the data descriptor's pointer, moved for each piece
// and put back at the end (kaihen/endpoint.mjs setPointer does the same for
// every read the chain makes). The other writes are to buffers this module
// allocates in the game's own heap, and to the sink.
//
// What the pause costs: a survey through RO where the second build made one
// (the dump makes its own after the chain), in a buffer of 0x40000 bytes
// that is released; the 0x11000 bytes of the block, kept on the boot until
// the dump has sent them; and, as with every IStorage call the chain makes,
// the packet the core's helpers keep for each of the 23 storage operations
// (core/memory.js allocPage): 0x5c000 bytes on the game's heap that nothing
// releases.
//
// Every request is built by the chain's builders (kaihen/wire.mjs), so the
// bytes on the wire are the ones the chain has already sent.

import coreRuntime, {waitMs} from "../core/runtime.mjs";
import {bytesEqual, u64Bytes, readU64LE, readU32LE, readNative, writeNative} from "./state.mjs";
import {bareSendTransport, buildCmif, tipcGetService} from "./wire.mjs";
import {FS_PROCESS_LABEL, FS_SM_LABEL, check, trackedHandle} from "./fsdump-handle.mjs";
import {
    DEFAULT_ANCHOR_SCAN, DEFAULT_DATA_WINDOW, DEFAULT_FRAME_BYTES, DEFAULT_PROBE_READ,
    FS_PROGRAM_ID, KERNEL_PERMISSION_DENIED, PAGE, RO_BAD_REQUEST, RO_MAX_READ, RO_READ_COMMAND,
    SINK, SINK_MAX_PAYLOAD, blockIndexAt, crcFinish, crcStart, crcUpdate, findAnchorPage, hex,
    isBtiInstruction, planFromAnchor, refusedPagesIn, walkBlocks
} from "./fsdump2-blocks.mjs";
import {
    MEASURED, REFUSED_ROLE, entryKind, gapsBetween, measuredRefusedBlock, mod0OffsetFrom,
    stashCovers
} from "./fsdump3-blocks.mjs";
import {sayWhy} from "./fsdump3-why.mjs";

const {log, malloc, free, closeHandle, sendIPC, cmifReply, read_bytes, read32}
    = coreRuntime;

// PM queries the chain itself sends (kaihen/pm.mjs): each takes a program
// id and answers with its process id. pm:shell's is the one every chain run
// makes. PM's answer is only a candidate: rule 1 of the second build decides.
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

// The survey needs no more than its largest probe: this is the buffer
// stashRefusedBlock asks the game's heap for while the chain's own
// allocations are still live.
const SURVEY_BYTES = DEFAULT_PROBE_READ;

// The sink test's bound (CivSwitch/payloads/lp-g0-sinktest.js): a blocking
// send to a receiver that stopped reading would look like a frozen game, so
// past the budget the dump stops and says so.
const SEND_BUDGET_BASE_MS = 20000;
const SEND_BUDGET_PER_MIB_MS = 20000;
const CRC_SLICE = 0x4000n;
const PROBE_BYTES = 16n;

// Where stashRefusedBlock leaves what it read, for dumpFsImage in this
// payload or a later one on the same boot.
const STASH_GLOBAL = "__FSDUMP_STASH";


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


// -- The survey ----------------------------------------------------------------
//
// Opens kaiHEN RO's reader and finds what has to be known before a byte is
// read: the pid, the first page RO reads at or below the vtable address,
// the blocks around it, and what to take from each. Nothing is logged: the
// dump logs it as the second build did, and stashRefusedBlock keeps quiet.
// `buffer` is "largest" for the largest the game's heap can give (as the
// dump wants), null for one of SURVEY_BYTES (as stashRefusedBlock wants,
// while the chain's own allocations are live), or an allocated buffer
// (allocate) of at least SURVEY_BYTES that the caller frees itself. Nothing
// is allocated before the checks. The session and the buffers stay open for
// `reader` until close(), which the caller must call.
async function survey({process, buffer, dataWindow}) {
    const sm = trackedHandle(FS_SM_LABEL);
    check(process !== 0, "no FS process handle is open on this boot");
    check(sm !== 0, "FS's sm: session is not open on this boot; start kaiHEN first");
    const packet = allocate(0x1000n);
    let data = null;
    let ownData = false;
    let session = 0;
    const close = async () => {
        try {
            if (session) {
                const result = Number(closeHandle(session)) >>> 0;
                if (result !== 0)
                    await log("FSD: closing the ro:dmnt session answered " + hex(result));
            }
        } finally {
            session = 0;
            if (ownData) release(data);
            ownData = false;
            release(packet);
        }
    };
    try {
        const lookup = tipcGetService(sm, "ro:dmnt", packet.page);
        check(lookup.handle !== 0, "sm refused ro:dmnt with " + hex(lookup.result) +
            " (is kaiHEN's RO running?)");
        session = lookup.handle;

        const send = createSender();
        if (buffer === "largest") data = largestBuffer();
        else if (buffer) data = buffer;
        else data = allocate(SURVEY_BYTES);
        // What was made here is released by close().
        ownData = buffer === "largest" || !buffer;
        const reader = createReader(send, session, process, packet.page, data.page, data.bytes);

        // 1. The pid, on memory kaiHEN reads through RO on every boot.
        const {vtable, controls} = whereToLook();
        const found = findFsPid(reader, controls, send, packet.page);

        // RO's refusal is the one answer that means "no block here": the
        // range is unmapped, or in a block with attributes. Any other failure
        // is a range the kernel would not map: remembered, because such a
        // block exists and is not in the dump. The pages refused are kept, to
        // say of each gap in the dump whether RO refused all of them.
        const failures = new Map();
        const refused = new Set();
        const ok = (address, size) => {
            const result = reader.result(address, size, found.pid);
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
        const blocks = walkBlocks(ok, anchor.page, {window: dataWindow,
            maxRead: DEFAULT_PROBE_READ < data.bytes ? DEFAULT_PROBE_READ : data.bytes});
        const anchorIndex = blockIndexAt(blocks, anchor.page);
        return {packet, data, reader, send, vtable, found, failures, refused, anchor, blocks,
            anchorIndex, plan: planFromAnchor(blocks, anchorIndex, {dataWindow}), close};
    } catch (error) {
        await close();
        throw error;
    }
}

// -- The block RO refuses, through the chain's endpoint -------------------------

// An error's text, without the prefix of the module that raised it (the
// chain's checks say "KH: ").
const why = (error) => String(error && error.message ? error.message : error).replace(/^(FSD|KH): /, "");

// What stashRefusedBlock left on this boot, or null.
export function takeStash() {
    const stash = globalThis[STASH_GLOBAL];
    return stash && typeof stash === "object" ? stash : null;
}

// readFs (kaihen/endpoint.mjs) on [start, start + size): the chain's own
// reader, on the endpoint the chain has armed, with its checks of the
// descriptor's shape and of its own writes. It moves the descriptor's
// pointer, so the pointer is read first and put back last, by the chain's
// own two steps for that (endpoint.mjs setPointer: a control write and its
// readback) without the data read that follows them there. Nothing in FS
// is dereferenced but [start, start + size). The chain goes on to retire
// the endpoint, and finds it as it left it. Returns {bytes, previous,
// restored, pieces}; throws when the endpoint did not answer a whole read,
// and then nothing more has been asked of it.
async function readThroughEndpoint({start, size}) {
    const {liveEndpoint, readFs} = await import("./endpoint.mjs");
    // The endpoint the chain's own readFs would use (armedEndpoint: the pin
    // beats the flip). Nothing is asked of an endpoint that is not armed.
    const ep = liveEndpoint();
    check(ep && ep.armed === true, "the chain's endpoint is not armed");
    const entry = await ep.storageRead(ep.dataEntryOffset, 0x30, "fsdump descriptor");
    const value = readU64LE(entry, 0x20);
    check(value >= 0x100000000n && value < 0x8000000000n,
        "the chain's data descriptor names " + hex(value) + ", not an address of FS's " +
        "address space, so its pointer could not be put back");
    const previous = Number(value);
    // If this throws, nothing more is asked of the endpoint: it has just
    // failed, and the chain retires it as it is.
    const bytes = await readFs({ep}, Number(start), Number(size));
    check(Array.isArray(bytes) && bytes.length === Number(size),
        "the endpoint answered " + (Array.isArray(bytes) ? bytes.length : "?") +
        " bytes for " + hex(size));
    const outcome = {bytes, previous, restored: false,
        pieces: Math.ceil(Number(size) / ep.dataOffset)};
    if (ep.pointer === previous) {
        outcome.restored = true;
        return outcome;
    }
    try {
        const target = u64Bytes(BigInt(previous));
        await ep.storageWrite(ep.dataEntryOffset + 0x20, target, "fsdump restore");
        const observed = await ep.storageRead(ep.dataEntryOffset + 0x20, 8,
            "fsdump restore readback");
        check(bytesEqual(observed, target), "its field reads back " + hex(readU64LE(observed, 0)));
        ep.pointer = previous;
        outcome.restored = true;
    } catch (error) {
        await log("FSD: WARNING: the endpoint's pointer was not put back on " +
            hex(previous) + ": " + why(error));
    }
    return outcome;
}

// Reads the block RO refuses through the chain's endpoint, while the chain
// is paused on a log line (src/fsdump3.js), and leaves what was read for
// dumpFsImage: {start, end, bytes, source}. Returns it, or null when the
// block is not the one measured (after saying why on the log). Throws when
// it could not be looked for or read; the hook that calls it says so and
// lets the chain go on, to retire its endpoint.
export async function stashRefusedBlock() {
    const process = Number(trackedHandle(FS_PROCESS_LABEL)) >>> 0;
    const state = globalThis.fsKaihen || {};
    const storage = Number(state.candidateHandle) >>> 0;
    let looked = null;
    try {
        check(storage !== 0, "fsKaihen.candidateHandle is missing: there is no IStorage to read through");
        looked = await survey({process, buffer: null, dataWindow: DEFAULT_DATA_WINDOW});
        const {blocks, anchorIndex, vtable, refused, reader, data} = looked;
        const found = findMeasuredRefusedBlock({blocks, anchorIndex, vtable, refused, reader, data,
            pid: looked.found.pid});
        if (found.start === null) {
            await log("FSD: the block RO refuses is not read through the chain's endpoint: " +
                found.reason);
            return null;
        }
        await log("FSD: RO refuses " + hex(found.size) + " bytes at " + hex(found.start) +
            ", between .rodata and the block above it, and the image is the measured one: " +
            "reading it through the chain's endpoint");
        const {bytes, previous, restored, pieces} = await readThroughEndpoint({
            start: found.start, size: found.size});
        const stash = {start: hex(found.start), end: hex(found.end), bytes,
            source: "endpoint", previous, restored, at: Date.now()};
        globalThis[STASH_GLOBAL] = stash;
        await log("FSD: read " + hex(found.size) + " bytes through the chain's endpoint in " +
            pieces + " pieces, first word " + hex(readU32LE(bytes, 0)) +
            "; the endpoint's pointer is " + (restored ? "back on " : "NOT back on ") +
            hex(previous));
        return stash;
    } finally {
        if (looked) await looked.close();
    }
}

// What RO reads of the image, gathered for measuredRefusedBlock
// (fsdump3-blocks.mjs): the first words of the block under .rodata, and
// the module header they name when it lies where one can.
function findMeasuredRefusedBlock({blocks, anchorIndex, vtable, refused, reader, data, pid}) {
    const rodata = blocks[anchorIndex];
    const text = blocks[anchorIndex - 1];
    let entryWords = null;
    let mod0Words = null;
    // Both ends are known, or nothing is read: a block whose end the survey
    // did not follow has no size to compare.
    if (text && text.end !== null && rodata.end !== null &&
            text.gapBelow === 0n && text.end === rodata.start) {
        const textSize = text.end - text.start;
        const rodataSize = rodata.end - rodata.start;
        reader.read(text.start, 12n, pid);
        entryWords = [read32(data.page), read32(data.page + 4n), read32(data.page + 8n)];
        const mod0At = mod0OffsetFrom(entryWords, textSize, rodataSize);
        if (mod0At !== null) {
            reader.read(text.start + mod0At, 16n, pid);
            mod0Words = [0n, 4n, 8n, 12n].map((at) => read32(data.page + at));
        }
    }
    return measuredRefusedBlock({blocks, anchorIndex, vtable, refused, entryWords, mod0Words});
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

    let looked = null;
    let frames = 0;
    let bytes = 0n;
    try {
        looked = await survey({process, buffer: "largest", dataWindow});
        const {reader, data, send, vtable, found, failures, refused, anchor, blocks, plan} = looked;
        const pid = found.pid;
        await log("FSD: FS pid " + pid + " (from " + found.by + "): RO read " +
            found.control.name + " at " + hex(found.control.at) +
            (found.fromPm !== 0n && found.by === "trial" ?
                "; PM had said " + found.fromPm : ""));
        await log(anchor.steps === 0n ?
            "FSD: the vtable address " + hex(vtable) + " is in a block RO reads" :
            "FSD: RO refuses the vtable address " + hex(vtable) + " and the " +
            anchor.steps + " pages above " + hex(anchor.page) + ": reading from there");
        if (send.fallbacks > 0)
            await log("FSD: the SDK dispatcher refused " + send.fallbacks +
                " requests (" + hex(send.lastDispatcher) + "); the bare svc" +
                " send answered " + hex(send.lastBare));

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

        // What was read through the chain's endpoint, if anything
        // (stashRefusedBlock): it goes into the dump where it lies.
        const stash = takeStash();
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
            item.gap = gap;
            sending.push(item);
            const extent = item.size === null ?
                "(end not followed: at least " + hex(dataWindow) + " long)" : "+" + hex(item.size);
            await log("FSD: " + item.role + " " + hex(item.start) + " " + extent +
                (gap === 0n ? "" : stashCovers(stash, {start: item.start - gap, end: item.start, size: gap}) ?
                    " (" + hex(gap) + " below it, in the dump: read through the chain's endpoint)" :
                    " (gap " + hex(gap) + " below)") +
                (item.dumpSize === item.size ? "" : ", dumping " + hex(item.dumpSize)) +
                (item.pieces.length > 1 ? ", in " + item.pieces.length + " reads" : ""));
        }

        // What the name .text rests on. The block under .rodata is called
        // .text for its place; an image starts with an entry, which is the
        // one check RO's answer cannot make.
        const text = sending.find((item) => item.role === "text");
        const rodata = sending.find((item) => item.role === "rodata");
        let textConfirmed = null;
        if (text) {
            let words = [text.firstWord];
            if (!isBtiInstruction(text.firstWord) &&
                    (Number(text.firstWord) >>> 0) === MEASURED.entry[0]) {
                // The first three words: the branch says nothing on its own.
                reader.read(text.start, 12n, pid);
                words = [0n, 4n, 8n].map((at) => read32(data.page + at));
            }
            const kind = entryKind(words, text.size,
                rodata && rodata.size !== null ? rodata.size : 0n);
            textConfirmed = kind === "bti" || kind === "crt0";
            if (kind === "bti")
                await log("FSD: text starts with " + hex(text.firstWord) + ", a BTI instruction");
            else if (kind === "crt0")
                await log("FSD: text starts with " + hex(words[0]) + ", a branch over the image " +
                    "offsets " + hex(words[1]) + " and " + hex(words[2]) + ": the entry of a " +
                    "module whose headers are in .rodata");
            else
                warnings.push("the block under .rodata starts with " + hex(text.firstWord) +
                    ", not a BTI instruction: 'text' is its place's name, not a measurement");
        }

        // 4. What lies between the blocks RO reads. One of those gaps may
        // have been read through the chain's endpoint (stashRefusedBlock):
        // it goes into the dump where it lies. The others are not in the
        // dump, and each is described.
        const through = [];
        const skipped = [];
        let vtableInDump = anchor.steps === 0n;
        let vtableSkipped = false;
        for (const gap of gapsBetween(blocks)) {
            const {start, end, size} = gap;
            const holdsVtable = vtable >= start && vtable < end;
            const from = stashCovers(stash, gap) ? stash : null;
            if (from) {
                const item = {role: REFUSED_ROLE, start, end, size, dumpSize: size, gap: 0n,
                    pieces: [{at: 0n, size}], bytes: from.bytes, source: "endpoint",
                    firstWord: readU32LE(from.bytes, 0)};
                through.push(item);
                vtableInDump = vtableInDump || holdsVtable;
                await log("FSD: " + item.role + " " + hex(start) + " +" + hex(size) +
                    " (the block RO refuses for its attributes, read through the chain's endpoint)");
                continue;
            }
            const pages = Number(size / PAGE);
            const pagesRefused = refusedPagesIn(refused, start, end);
            skipped.push({start: hex(start), end: hex(end), bytes: hex(size), pages, pagesRefused});
            vtableSkipped = vtableSkipped || holdsVtable;
            await log("FSD: not in the dump: " + hex(size) + " bytes from " + hex(start) +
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
        if (stash && through.length === 0)
            warnings.push("the block read through the chain's endpoint (" + hex(stash.start) +
                " +" + hex(stash.bytes.length) + ") is not a gap of this dump: it is not sent");
        for (const [result, seen] of failures)
            warnings.push("RO answered " + resultLabel(result) + " for " + seen.count +
                " reads (first at " + hex(seen.first) + "): a code block it could" +
                " not map there is not in the dump");
        for (const warning of warnings)
            await log("FSD: WARNING: " + warning);

        // Bottom-up, the blocks RO reads and the ones read through the
        // endpoint together.
        const ordered = [...sending, ...through].sort((a, b) =>
            a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
        const manifest = {
            tool: "civswitchfs-fsdump",
            version: 3,
            programId: hex(FS_PROGRAM_ID),
            processId: Number(pid),
            pidSource: found.by,
            pmProcessId: found.fromPm === 0n ? null : Number(found.fromPm),
            control: {name: found.control.name, address: hex(found.control.at)},
            vtable: hex(vtable),
            vtableInDump,
            anchor: hex(anchor.page),
            anchorSteps: Number(anchor.steps),
            frameBytes: Number(frameBytes),
            readBytes: hex(data.bytes),
            roles: "position",
            textConfirmed,
            blocks: ordered.map((item) => ({
                name: item.role,
                start: hex(item.start),
                // null for a block whose end was not followed: it reaches
                // at least `dataWindow` past its start.
                size: item.size === null ? null : hex(item.size),
                dumpSize: hex(item.dumpSize),
                // How much RO refuses between this block and the one under it.
                gapBelow: hex(item.gap),
                firstWord: item.firstWord === undefined ? null : hex(item.firstWord),
                // The reads through RO it took: more than one when RO would
                // not map it whole, none for a block read through the
                // endpoint.
                reads: item.source === "endpoint" ? 0 : item.pieces.length,
                // A frame never spans two reads, so the count comes from the
                // pieces, not from the block's size.
                frames: item.pieces.reduce((sum, piece) =>
                    sum + Number((piece.size + frameBytes - 1n) / frameBytes), 0),
                source: item.source || "ro"
            })),
            skipped,
            warnings
        };
        sink.sendText(SINK.TAG_MANIFEST, JSON.stringify(manifest));

        const sendStarted = Date.now();
        const budget = SEND_BUDGET_BASE_MS +
            SEND_BUDGET_PER_MIB_MS * Number(ordered.reduce((sum, item) => sum + item.dumpSize, 0n) >> 20n);
        const sendPiece = async (address, length) => {
            for (let offset = 0n; offset < length; offset += frameBytes) {
                const count = length - offset < frameBytes ? length - offset : frameBytes;
                const crc = await crcOf(address + offset, count);
                sink.sendFrame(SINK.TAG_DATA, address + offset, count, crc);
                frames++;
                bytes += count;
                check(Date.now() - sendStarted <= budget,
                    "the sink fell behind: " + frames + " frames in " +
                    ((Date.now() - sendStarted) / 1000).toFixed(1) + " s");
                // A frame of the game's own between sends.
                await waitMs(0);
            }
        };
        for (const item of ordered) {
            if (item.source === "endpoint") {
                // What stashRefusedBlock read, copied into one buffer.
                const buffer = allocate(BigInt(item.bytes.length));
                try {
                    writeNative(buffer.page, item.bytes);
                    await sendPiece(buffer.page, BigInt(item.bytes.length));
                } finally {
                    release(buffer);
                }
            } else {
                // The same reads that succeeded before the manifest, in the
                // same pieces.
                for (const piece of item.pieces) {
                    reader.read(item.start + piece.at, piece.size, pid);
                    await sendPiece(data.page, piece.size);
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
        return {blocks: ordered, manifest, frames, bytes, warnings};
    } catch (error) {
        // Say why before the stop frame: the frame ends the sink's stream.
        try {
            await sayWhy(log, error);
            if (error && typeof error === "object") error.fsdumpSaidWhy = true;
        } catch (ignored) { /* nothing more can be said */ }
        // Tell the receiver this is a payload-side stop, not a crash.
        try {
            sink.sendText(SINK.TAG_ABORT, JSON.stringify({
                ok: false, frames, bytes: hex(bytes),
                error: String(error && error.message ? error.message : error)
            }));
        } catch (ignored) { /* the receiver reports the short stream */ }
        throw error;
    } finally {
        if (looked) await looked.close();
    }
}
