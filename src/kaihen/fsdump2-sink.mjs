// kaiHEN port — FS image dump, second build: the sink, and the log that
// travels on it.
//
// Lineage: the sink half of fsdump.mjs (first build, fired on 2026-11-24 at
// 17:23), moved into a file of its own so that the entry (src/fsdump2.js)
// can open it before anything else runs.
//
// It imports nothing from the chain. Every kaiHEN module takes closeHandle
// and log from the core runtime object when it is first evaluated, so in
// --chain mode this file has to be evaluated before any of them, ahead of
// the handle retainer and of the log mirror below. It uses only what the
// CivSwitch loader keeps in scope for a payload: socket, connect, send,
// close, malloc, free and the memory writers.
//
// Read-only towards the console: the only writes are to buffers this file
// allocates in the game's own heap and to one socket.
import {check} from "./fsdump-handle.mjs";
import {SINK, SINK_MAX_PAYLOAD, crcFinish, crcStart, crcUpdate, frameHeaderWords}
    from "./fsdump2-blocks.mjs";

// A logged line longer than this many code points is cut, so that its UTF-8
// always fits one frame (4 bytes per code point at most).
const LOG_POINTS = SINK_MAX_PAYLOAD / 4 - 1;

// UTF-8 of a string without TextEncoder (the loader's engine is not assumed
// to have one): one code point at a time. A lone surrogate is written as
// U+FFFD, as TextEncoder writes it, so that what goes on the wire is always
// valid UTF-8.
export function utf8Bytes(text) {
    const out = [];
    for (const symbol of text) {
        const point = symbol.codePointAt(0);
        if (point >= 0xd800 && point <= 0xdfff) out.push(0xef, 0xbf, 0xbd);
        else if (point < 0x80) out.push(point);
        else if (point < 0x800) out.push(0xc0 | point >> 6, 0x80 | point & 0x3f);
        else if (point < 0x10000)
            out.push(0xe0 | point >> 12, 0x80 | point >> 6 & 0x3f, 0x80 | point & 0x3f);
        else out.push(0xf0 | point >> 18, 0x80 | point >> 12 & 0x3f,
            0x80 | point >> 6 & 0x3f, 0x80 | point & 0x3f);
    }
    return out;
}

// Opens the sink: {sink} when the PC is listening, otherwise {error} with
// what the connect answered. A payload that cannot dump then still says so
// on the loader's log, and starts nothing.
//
// The sink takes the sequence numbers of every frame it sends, dump frames
// and log frames alike, and keeps them in order.
export function createSink(ip, port) {
    check(typeof socket === "function" && typeof connect === "function" &&
        typeof send === "function" && typeof close === "function",
        "the loader's socket functions are not in scope");
    const shut = close;
    const parts = ip.split(".").map(Number);
    check(parts.length === 4 && parts.every((value) =>
        Number.isInteger(value) && value >= 0 && value <= 255),
        "bad sink address: " + ip);
    const address = malloc(16);
    check(Number(address) !== 0, "malloc failed for a sockaddr");
    let fd;
    try {
        write64(address, 0n);
        write64(address + 8n, 0n);
        write8(address, 16n);                               // length
        write8(address + 1n, 2n);                           // AF_INET
        write8(address + 2n, BigInt((port >> 8) & 0xff));   // port, network order
        write8(address + 3n, BigInt(port & 0xff));
        write32(address + 4n, BigInt(parts[0] + parts[1] * 0x100 +
            parts[2] * 0x10000 + parts[3] * 0x1000000));
        fd = socket(2n, 1n, 0n);
        check(fd >= 0n, "socket() failed: " + fd);
        const result = connect(fd, address, 16n);
        if (result !== 0n) {
            shut(fd);
            return {sink: null, error: "connect to " + ip + ":" + port + " failed: " +
                result + " (is tools/fsdump.mjs listening?)"};
        }
    } finally {
        free(address);
    }
    const header = malloc(24);
    check(Number(header) !== 0, "malloc failed for a frame header");

    const sink = {
        peer: ip + ":" + port,
        seq: 0,               // sequence number of the next frame
        fd,                   // null once closed
        failure: null,        // why the log switched itself off
        get alive() { return sink.fd !== null; },
        // A frame of `length` bytes that already sit in game memory at
        // `payload`, with the CRC already computed over them.
        sendFrame(tag, payload, length, crc) {
            check(sink.fd !== null, "the sink is closed");
            const words = frameHeaderWords(tag, sink.seq, length, crc);
            for (let i = 0; i < 3; i++)
                write64(header + BigInt(i * 8), words[i]);
            sinkSendAll(sink, header, 20n);
            if (length > 0n) sinkSendAll(sink, payload, length);
            sink.seq++;
        },
        // A frame whose payload is `text`, as UTF-8.
        sendText(tag, text) {
            const bytes = utf8Bytes(text);
            check(bytes.length <= SINK_MAX_PAYLOAD, "a frame of " + bytes.length +
                " bytes is over the limit");
            const buffer = malloc(bytes.length + 8);
            check(Number(buffer) !== 0, "malloc failed for a frame of " + bytes.length + " bytes");
            try {
                for (let i = 0; i < bytes.length; i++)
                    write8(buffer + BigInt(i), BigInt(bytes[i]));
                sink.sendFrame(tag, buffer, BigInt(bytes.length),
                    crcFinish(crcUpdate(crcStart(), bytes)));
            } finally {
                free(buffer);
            }
        },
        // One logged line for the PC, ahead of the loader's own log. Never
        // throws: after the first failure the lines simply stop going there.
        log(message) {
            if (sink.fd === null || sink.failure !== null) return;
            try {
                const text = String(message);
                const points = Array.from(text);
                sink.sendText(SINK.TAG_LOG, points.length > LOG_POINTS ?
                    points.slice(0, LOG_POINTS).join("") + "…" : text);
            } catch (error) {
                sink.failure = "the sink stopped taking log lines: " +
                    String(error && error.message ? error.message : error).replace(/^FSD: /, "");
            }
        },
        close() {
            if (sink.fd === null) return;
            shut(sink.fd);
            sink.fd = null;
            free(header);
        }
    };
    return {sink, error: null};
}

function sinkSendAll(sink, address, length) {
    let sent = 0n;
    while (sent < length) {
        const count = send(sink.fd, address + sent, length - sent, 0);
        check(count > 0n, "sink send failed: " + count);
        sent += count;
    }
}

// A stand-in for core.log that gives each line to the PC first and then to
// the original. The loader's own log reaches the PC through a send on the
// loader's socket that fails silently, and returned nothing for the whole
// of the first build's run. Every kaiHEN module takes log from the core
// runtime object when it is first evaluated, so this has to be on that
// object before any of them is.
export function logMirror(core, sink) {
    const original = core.log;
    if (!sink) return {original, restore() {}};
    const log = async function (message) {
        // Whatever happens on the sink, the line still goes to the original.
        try {
            sink.log(message);
        } catch (error) { /* nothing to do: the sink's own log says why */ }
        return original(message);
    };
    core.log = log;
    return {original, log, restore: () => { core.log = original; }};
}
