// kaiHEN port — FS image dump: read the FS process's code memory through
// kaiHEN RO's private ro:dmnt reader and stream it to a PC sink
// (tools/fsdump.mjs receives).
//
// Read-only towards the console. The only writes are to buffers this module
// allocates in the game's own heap and to one socket: the reader's write
// command is never built, and the SD card is not touched.
//
// Why this needs no key: TZ decrypts package2 at boot and the kernel maps
// the decompressed FS image into the FS process, where .text/.rodata/.data
// are ordinary code blocks. kaiHEN's RO has a command that copies such
// blocks out; kaiHEN's own code sends it on every boot.
//
// Every request is built by the chain's builders (kaihen/wire.mjs), so the
// bytes on the wire are the ones the chain has already sent.

import coreRuntime, {waitMs} from "../core/runtime.mjs";
import {u64Bytes, readU64LE, readNative} from "./state.mjs";
import {bareSendTransport, buildCmif, tipcGetService} from "./wire.mjs";
import {FS_SM_LABEL, check, trackedHandle} from "./fsdump-handle.mjs";
import {
    DEFAULT_DATA_WINDOW, DEFAULT_FRAME_BYTES, FS_PROGRAM_ID, PAGE,
    RO_BAD_REQUEST, RO_MAX_READ, RO_READ_COMMAND, SINK, SINK_MAX_PAYLOAD,
    crcFinish, crcStart, crcUpdate, frameHeaderWords, hex, locateText,
    planDump, walkBlocks
} from "./fsdump-blocks.mjs";

const {log, malloc, free, closeHandle, sendIPC, cmifReply, read_bytes,
    write_bytes, write8, write32, write64} = coreRuntime;

// PM queries the chain itself sends (kaihen/pm.mjs): each takes FS's program
// id and answers with a process id. pm:shell's is the one every chain run
// makes; pm:dmnt's is the same command on the other session.
const PM_QUERIES = [
    {label: "pm:shell", command: 12},
    {label: "pm:dmnt", command: 2}
];

// RO's limit per read is 4 MiB. A game that cannot spare that gets a smaller
// buffer and more reads; the dump is the same either way.
const BUFFER_STEPS = [RO_MAX_READ, 0x100000n, 0x40000n];

// The sink test's bound (CivSwitch/payloads/lp-g0-sinktest.js): a blocking
// send to a receiver that stopped reading would look like a frozen game, so
// past the budget the dump stops and says so.
const SEND_BUDGET_BASE_MS = 20000;
const SEND_BUDGET_PER_MIB_MS = 20000;
const CRC_SLICE = 0x4000n;
const VTABLE_ENTRIES = 16;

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

// The pid RO accepts for the FS process handle. PM's answer first; a wrong
// pid is only refused, so the candidates below 64 are tried when PM is
// silent. Any other answer on the anchor page is a dead handle or a block RO
// cannot map, and that is reported rather than retried 63 times.
function findFsPid(reader, anchor, packet, send) {
    const page = anchor & ~(PAGE - 1n);
    const acceptable = (result) => result === 0 || result === RO_BAD_REQUEST;
    const fromPm = pmProcessId(send, packet);
    if (fromPm !== 0n) {
        const result = reader.result(page, 16n, fromPm);
        check(acceptable(result), "RO could not read the anchor page: " +
            resultLabel(result) + " (the FS process handle is closed, or RO" +
            " cannot map FS code memory)");
        if (result === 0) return {pid: fromPm, by: "pm"};
    }
    for (let candidate = 1n; candidate < 0x40n; candidate++) {
        const result = reader.result(page, 16n, candidate);
        check(acceptable(result), "RO could not read the anchor page: " +
            resultLabel(result));
        if (result === 0) return {pid: candidate, by: "trial"};
    }
    check(false, "no process id below 64 goes with the FS process handle " +
        "(the handle is closed, or the anchor is not FS code memory)");
}

// -- The sink (same framing as CivSwitch/payloads/lp-g0-sinktest.js) --------
//
// socket/connect/send/close are the CivSwitch loader's own functions: it
// evaluates payloads in their scope.

export function sinkConnect(ip, port) {
    const parts = ip.split(".").map(Number);
    check(parts.length === 4 && parts.every((value) =>
        Number.isInteger(value) && value >= 0 && value <= 255),
        "bad sink address: " + ip);
    const address = malloc(16);
    check(Number(address) !== 0, "malloc failed for a sockaddr");
    try {
        write64(address, 0n);
        write64(address + 8n, 0n);
        write8(address, 16n);                               // length
        write8(address + 1n, 2n);                           // AF_INET
        write8(address + 2n, BigInt((port >> 8) & 0xff));   // port, network order
        write8(address + 3n, BigInt(port & 0xff));
        write32(address + 4n, BigInt(parts[0] + parts[1] * 0x100 +
            parts[2] * 0x10000 + parts[3] * 0x1000000));
        const fd = socket(2n, 1n, 0n);
        check(fd >= 0n, "socket() failed: " + fd);
        const result = connect(fd, address, 16n);
        if (result !== 0n) {
            close(fd);
            check(false, "connect to " + ip + ":" + port + " failed: " + result +
                " (is tools/fsdump.mjs listening?)");
        }
        return fd;
    } finally {
        free(address);
    }
}

function sinkSendAll(fd, address, length) {
    let sent = 0n;
    while (sent < length) {
        const count = send(fd, address + sent, length - sent, 0);
        check(count > 0n, "sink send failed: " + count);
        sent += count;
    }
}

// One frame: the 20-byte header from `header`, then `length` bytes that
// already sit in game memory at `payload`.
function sinkSendFrame(fd, header, tag, seq, payload, length, crc) {
    const words = frameHeaderWords(tag, seq, length, crc);
    for (let i = 0; i < 3; i++)
        write64(header + BigInt(i * 8), words[i]);
    sinkSendAll(fd, header, 20n);
    if (length > 0n) sinkSendAll(fd, payload, length);
}

function textBytes(text) {
    const out = [];
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        check(code < 0x80, "non-ASCII text in a frame");
        out.push(code);
    }
    return out;
}

function sinkSendText(fd, header, tag, seq, text) {
    const bytes = textBytes(text);
    const buffer = malloc(bytes.length + 8);
    check(Number(buffer) !== 0, "malloc failed for a frame of " + bytes.length + " bytes");
    try {
        write_bytes(buffer, bytes);
        sinkSendFrame(fd, header, tag, seq, buffer, BigInt(bytes.length),
            crcFinish(crcUpdate(crcStart(), bytes)));
    } finally {
        free(buffer);
    }
}

// -- The dump -----------------------------------------------------------------

// Where to start looking: the vtable address of the game's fsp-srv root
// object, which the promotion left on globalThis (core/promotion.mjs). It is
// a vtable, so it lies in FS's image.
function anchorAddress() {
    const state = globalThis.fsKaihen;
    const value = state && state.domainLayout ?
        Number(state.domainLayout.rootVptr) : 0;
    check(Number.isSafeInteger(value) && value >= 0x100000000 &&
        value < 0x8000000000, "fsKaihen.domainLayout.rootVptr is missing");
    return BigInt(value);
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

// The function addresses in the vtable at the anchor, clamped to its block.
function vtablePointers(reader, pid, anchor, blocks, data) {
    // An open block (end null) is known to hold everything up to its window.
    const block = blocks.find((item) => anchor >= item.start &&
        (item.end === null || anchor < item.end));
    check(block, "the anchor is not inside a block");
    const at = anchor & ~7n;
    check(at >= block.start, "the anchor is not inside a block");
    let length = BigInt(VTABLE_ENTRIES) * 8n;
    if (block.end !== null && block.end - at < length)
        length = (block.end - at) & ~7n;
    if (length < 8n) return [];
    reader.read(at, length, pid);
    const words = read_bytes(data, Number(length));
    const pointers = [];
    for (let offset = 0; offset + 8 <= words.length; offset += 8)
        pointers.push(readU64LE(words, offset));
    return pointers;
}

export async function dumpFsImage(options) {
    const started = Date.now();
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
    check(typeof socket === "function" && typeof connect === "function" &&
        typeof send === "function" && typeof close === "function",
        "the loader's socket functions are not in scope");

    const packet = allocate(0x1000n);
    const header = allocate(0x1000n);
    let data = null;
    let fd = null;
    let session = 0;
    let frames = 0;
    let bytes = 0n;
    let seq = 0;
    const warnings = [];
    try {
        // First, so that a missing receiver is the one thing that fails
        // before anything is asked of RO.
        fd = sinkConnect(options.pcIp, options.pcPort);

        const lookup = tipcGetService(sm, "ro:dmnt", packet.page);
        check(lookup.handle !== 0, "sm refused ro:dmnt with " + hex(lookup.result) +
            " (is kaiHEN's RO running?)");
        session = lookup.handle;

        const send = createSender();
        data = largestBuffer();
        const reader = createReader(send, session, process, packet.page,
            data.page, data.bytes);
        const anchor = anchorAddress();
        const {pid, by} = findFsPid(reader, anchor, packet.page, send);
        await log("FSD: FS pid " + pid + " (from " + by + "), anchor " + hex(anchor));

        // RO's refusal is the one answer that means "no block here". Any
        // other failure is a block RO could not map: remembered, because
        // such a block exists and is not in the dump.
        const failures = new Map();
        const ok = (address, size) => {
            const result = reader.result(address, size, pid);
            if (result !== 0 && result !== RO_BAD_REQUEST) {
                const seen = failures.get(result) || {count: 0, first: address};
                seen.count++;
                failures.set(result, seen);
            }
            return result === 0;
        };
        // Small probes only; the window is how far into a block above the
        // anchor RO is asked to look (fsdump-blocks.mjs walkBlocks).
        const blocks = walkBlocks(ok, anchor, {window: dataWindow});
        if (send.fallbacks > 0)
            await log("FSD: the SDK dispatcher refused " + send.fallbacks +
                " requests (" + hex(send.lastDispatcher) + "); the bare svc" +
                " send answered " + hex(send.lastBare));

        // The vtable at the anchor says which block is .text.
        const pointers = vtablePointers(reader, pid, anchor, blocks, data.page);
        const where = locateText(blocks, pointers);
        const plan = planDump(blocks, {dataWindow, pointers});
        for (let index = 0; index < blocks.length; index++) {
            const item = plan[index];
            const gap = blocks[index].gapBelow;
            const extent = item.size === null ?
                "(end not followed: at least " + hex(dataWindow) + " long)" : "+" + hex(item.size);
            await log("FSD: " + item.role + " " + hex(item.start) + " " + extent +
                (gap ? " (gap " + hex(gap) + " below)" : "") +
                (item.dumpSize === item.size ? "" : ", dumping " + hex(item.dumpSize)));
        }
        await log("FSD: vtable at the anchor: " + pointers.length + " entries, " +
            where.inside + " into the block named text, " + where.below +
            " under the lowest block");
        if (where.missing)
            warnings.push("the vtable at the anchor points under the lowest block: " +
                ".text is not in the dump (RO could not map it)");
        else if (where.guess)
            warnings.push("the vtable at the anchor identified no block: " +
                "the roles are a positional guess");
        for (const [result, seen] of failures)
            warnings.push("RO answered " + resultLabel(result) + " for " + seen.count +
                " reads (first at " + hex(seen.first) + "): a code block it could" +
                " not map there is not in the dump");
        for (const warning of warnings)
            await log("FSD: WARNING: " + warning);

        const manifest = {
            tool: "civswitchfs-fsdump",
            version: 1,
            programId: hex(FS_PROGRAM_ID),
            processId: Number(pid),
            pidSource: by,
            anchor: hex(anchor),
            frameBytes: Number(frameBytes),
            readBytes: hex(data.bytes),
            roles: where.missing ? "text missing" : where.guess ? "guess" : "vtable",
            blocks: plan.map((item, index) => ({
                name: item.role,
                start: hex(item.start),
                // null for a block whose end was not followed: it reaches
                // at least `dataWindow` past its start.
                size: item.size === null ? null : hex(item.size),
                dumpSize: hex(item.dumpSize),
                gapBelow: hex(blocks[index].gapBelow),
                frames: Number((item.dumpSize + frameBytes - 1n) / frameBytes)
            })),
            warnings
        };
        sinkSendText(fd, header.page, SINK.TAG_MANIFEST, seq++, JSON.stringify(manifest));

        const sendStarted = Date.now();
        const budget = SEND_BUDGET_BASE_MS +
            SEND_BUDGET_PER_MIB_MS * Number(plan.reduce((sum, item) => sum + item.dumpSize, 0n) >> 20n);
        for (const item of plan) {
            for (let at = 0n; at < item.dumpSize; at += data.bytes) {
                const piece = item.dumpSize - at < data.bytes ?
                    item.dumpSize - at : data.bytes;
                reader.read(item.start + at, piece, pid);
                for (let offset = 0n; offset < piece; offset += frameBytes) {
                    const length = piece - offset < frameBytes ?
                        piece - offset : frameBytes;
                    const crc = await crcOf(data.page + offset, length);
                    sinkSendFrame(fd, header.page, SINK.TAG_DATA, seq++,
                        data.page + offset, length, crc);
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
        sinkSendText(fd, header.page, SINK.TAG_EOF, seq++, JSON.stringify({
            ok: true, frames, bytes: hex(bytes), seconds, probes: reader.probes
        }));
        close(fd);
        fd = null;
        await log("FSD: DUMP COMPLETE " + frames + " frames, " + hex(bytes) +
            " bytes, " + reader.probes + " RO requests, " + seconds.toFixed(1) + " s");
        return {blocks: plan, manifest, frames, bytes, warnings};
    } catch (error) {
        // Tell the receiver this is a payload-side stop, not a crash.
        if (fd !== null) {
            try {
                sinkSendText(fd, header.page, SINK.TAG_ABORT, seq, JSON.stringify({
                    ok: false, frames, bytes: hex(bytes),
                    error: String(error && error.message ? error.message : error)
                }));
            } catch (ignored) { /* the receiver reports the short stream */ }
        }
        throw error;
    } finally {
        if (fd !== null) close(fd);
        if (session) {
            const result = Number(closeHandle(session)) >>> 0;
            if (result !== 0)
                await log("FSD: closing the ro:dmnt session answered " + hex(result));
        }
        release(data);
        release(header);
        release(packet);
    }
}
