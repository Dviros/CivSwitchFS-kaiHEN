// FS image dump, PC side: send the dump payload to a running CivSwitch
// Remote JS Loader, receive the dump it streams back, and write it out.
//
// What it gets is the live FS process's code memory: .text, .rodata, the
// block between .rodata and .data that kaiHEN's RO refuses (the relocated
// pointers, with the vtables), and the first part of .data + .bss. RO reads
// all but the refused block. That one is read through the kaiHEN chain's own
// endpoint, while the chain runs and is paused on a log line, and only when
// everything RO can read says it is the image that was measured on
// 2026-11-24 (src/fsdump3.js; the rule is src/kaihen/fsdump3-blocks.mjs).
// The first two builds stay in the tree as they were fired (src/fsdump.js,
// src/fsdump2.js).
//
// Nothing is written to the console's storage: the payload only reads.
//
// Output, in fsdumps/<date-time>/ (or --out DIR): one .bin per block
// (pointers.bin for the one read through the endpoint),
// fs-flat.bin (the dumped ranges at their addresses, gaps zeroed),
// manifest.json (from the console), layout.json, console.log and sink.log.
// A dump that did not finish is written under partial/. Exit status 0 only
// for a complete dump.
//
// Two logs reach this tool. The loader streams its own log back on the
// connection that carried the payload (console.log). The payload also sends
// every line it logs as a frame on the dump connection (sink.log): the
// loader's log returned nothing for the whole of the first run, and the sink
// is the channel a dump cannot do without. When the loader's log is empty,
// console.log is written from sink.log, so that file always has the log.

import fs from "node:fs";
import fsp from "node:fs/promises";
import net from "node:net";
import dgram from "node:dgram";
import path from "node:path";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";
import {confirmBrickRisk} from "./confirm-brick-risk.mjs";
import {buildPayload, ROOT} from "./bundle.mjs";
import {SINK, SINK_HEADER_BYTES, SINK_MAX_PAYLOAD, DEFAULT_FRAME_BYTES,
    DEFAULT_DATA_WINDOW, PAGE} from "../src/kaihen/fsdump2-blocks.mjs";

// The payload entry: the third build. The first two (src/fsdump.js,
// src/fsdump2.js) stay in the tree as they were fired.
export const ENTRY = "src/fsdump3.js";

// Whole-payload timeout. --chain runs the kaiHEN chain first, which takes
// about half a minute with the files staged; raise through the environment
// if needed.
const TIMEOUT_MS = Number(process.env.CIVSWITCHFS_FSDUMP_TIMEOUT_MS) || 900_000;
// How long to wait for the dump stream once the payload's log has ended.
const SINK_GRACE_MS = 5000;
const DEFAULT_SINK_PORT = 39390;
const MAX_DATA_WINDOW = 0x1000000;
// How many blocks the payload's walk collects at most, .text and .rodata among
// them (kaihen/fsdump2-blocks.mjs, walkBlocks: maxBlocks). At that number it
// stops, and nothing above the last block is asked about. A block read through
// the chain's endpoint is not one of them.
const WALK_BLOCK_LIMIT = 8;

const USAGE = `Usage: node tools/fsdump.mjs CONSOLE-IP [options]

  --port N          loader port (default 9026)
  --sink-port N     PC port the console sends the dump to (default 39390; 0 picks a free one)
  --pc-ip IP        the address the console should connect to (default: this host's address
                    on the way to the console)
  --out DIR         output directory (default: fsdumps/<date-time>/)
  --frame-bytes N   bytes per frame: whole pages, at most 64 KiB (default ${DEFAULT_FRAME_BYTES})
  --data-window N   bytes to take from .data onward (default ${DEFAULT_DATA_WINDOW}, at most 16 MiB)
  --chain           start kaiHEN first, keeping its FS process handle, then dump
  --skip A,B        chain stages to skip with --chain (default: dx,probes)
  --yes, -y         confirm the brick-risk warning without prompting (--chain)

--chain needs a boot that has not launched kaiHEN yet, with the kaiHEN files
staged on the SD card (node tools/kaihen.mjs CONSOLE-IP --status-only).
Without --chain the dump needs a chain that kept that handle, which only
--chain does: the plain chain (tools/kaihen.mjs) closes it when it ends.

With --chain, the block RO refuses is read through the chain's own endpoint
while the chain is paused, so the dump's one gap, the 0x11000 bytes between
.rodata and .data, is filled. That read is FS dereferencing an address the
payload chooses, so it is made only when the image is, by every value RO
can read, the one measured on 2026-11-24. For any other image the block is
left out, the log says which value differed, and the dump is the second
build's.

What reaches the PC is .text, .rodata, that block, and --data-window bytes
of .data/.bss. The module's .bss is 15.3 MiB, so the default window leaves
most of it out.`;

// -- Arguments -----------------------------------------------------------------

function usage(code) {
    (code ? console.error : console.log)(USAGE);
    process.exit(code);
}

function size(text, what) {
    if (!/^(0x[0-9a-f]+|\d+)$/i.test(text)) throw new Error(what + ": not a number: " + text);
    const value = Number(BigInt(text));
    if (value <= 0) throw new Error(what + " must be positive");
    return value;
}

export function parseArgs(argv) {
    const options = {port: 9026, sinkPort: DEFAULT_SINK_PORT, out: null,
        frameBytes: null, dataWindow: null, chain: false, skip: null, yes: false};
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        const value = () => {
            if (++index === argv.length) throw new Error("Missing value for " + arg);
            return argv[index];
        };
        if (arg === "--help" || arg === "-h") usage(0);
        else if (arg === "--port") options.port = Number(value());
        else if (arg === "--sink-port") options.sinkPort = Number(value());
        else if (arg === "--pc-ip") options.pcIp = value();
        else if (arg === "--out") options.out = path.resolve(value());
        else if (arg === "--frame-bytes") options.frameBytes = size(value(), "--frame-bytes");
        else if (arg === "--data-window") options.dataWindow = size(value(), "--data-window");
        else if (arg === "--chain") options.chain = true;
        else if (arg === "--skip") options.skip = value().split(",").map((name) => name.trim()).filter(Boolean);
        else if (arg === "--yes" || arg === "-y") options.yes = true;
        else if (!arg.startsWith("-") && !options.console && /^\d+\.\d+\.\d+\.\d+$/.test(arg))
            options.console = arg;
        else throw new Error("Unknown argument: " + arg);
    }
    if (!options.console) throw new Error("Missing console IP");
    for (const [name, port] of [["--port", options.port], ["--sink-port", options.sinkPort]])
        if (!Number.isInteger(port) || port < 0 || port > 65535)
            throw new Error(name + ": not a port: " + port);
    if (options.frameBytes !== null && (options.frameBytes % Number(PAGE) !== 0 ||
            options.frameBytes > SINK_MAX_PAYLOAD))
        throw new Error("--frame-bytes must be whole pages, at most 65536");
    if (options.dataWindow !== null && options.dataWindow > MAX_DATA_WINDOW)
        throw new Error("--data-window must be at most 16 MiB");
    if (options.pcIp && !/^\d+\.\d+\.\d+\.\d+$/.test(options.pcIp))
        throw new Error("--pc-ip: not an IPv4 address: " + options.pcIp);
    if (options.skip !== null && !options.chain) throw new Error("--skip goes with --chain");
    return options;
}

// The globals the payload reads (src/fsdump3.js run(); the second build read the same).
export function preludeSource(config) {
    return "globalThis.__FSDUMP = " + JSON.stringify(config) + ";\n";
}

// -- The dump stream -----------------------------------------------------------

const CRC_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        table[n] = c >>> 0;
    }
    return table;
})();

export function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
}

// Checks an NS2S stream as it arrives (the framing of
// CivSwitch/sink_receiver.py): magic, length, CRC and sequence of every
// frame. The first bad frame stops the check; `error` says which and why.
// The eof or abort frame ends the stream; nothing after it is looked at.
// `onLog(line)` is called for each log frame as it passes.
export function createStreamCheck(onLog = () => {}) {
    const frames = [];
    let pending = Buffer.alloc(0);
    let error = null;
    let terminal = null;
    return {
        frames,
        get error() { return error; },
        get terminal() { return terminal; },
        get bytes() { return frames.reduce((sum, frame) => sum + frame.payload.length, 0); },
        push(chunk) {
            if (error || terminal) return;
            pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
            for (;;) {
                if (pending.length < SINK_HEADER_BYTES) return;
                const magic = pending.readUInt32LE(0), tag = pending.readUInt32LE(4);
                const seq = pending.readUInt32LE(8), len = pending.readUInt32LE(12);
                const crc = pending.readUInt32LE(16);
                const fail = (why) => {
                    error = new Error("dump stream, frame " + frames.length + ": " + why);
                };
                if (magic !== SINK.MAGIC) return fail("bad magic 0x" + magic.toString(16));
                if (len > SINK_MAX_PAYLOAD) return fail("length " + len + " is over the limit");
                if (pending.length < SINK_HEADER_BYTES + len) return;
                const payload = Buffer.from(pending.subarray(SINK_HEADER_BYTES, SINK_HEADER_BYTES + len));
                if (crc32(payload) !== crc)
                    return fail("CRC 0x" + crc.toString(16) + " does not match the payload");
                if (seq !== frames.length)
                    return fail("sequence " + seq + " where " + frames.length + " was expected");
                frames.push({tag, seq, payload});
                pending = pending.subarray(SINK_HEADER_BYTES + len);
                if (tag === SINK.TAG_LOG) onLog(payload.toString("utf8"));
                if (tag === SINK.TAG_EOF || tag === SINK.TAG_ABORT) {
                    terminal = frames[frames.length - 1];
                    return;
                }
            }
        }
    };
}

// What the frames add up to. Never throws for a short or stopped stream:
// `problems` lists what is wrong with it, and `complete` is true only for a
// manifest, every announced frame, and an eof frame that says ok. The lines
// the payload logged are in `log`, wherever their frames sat.
export function assembleDump(frames) {
    const dump = {manifest: null, blocks: [], eof: null, abort: null, log: [],
        problems: [], complete: false};
    const problems = dump.problems;
    const json = (frame) => {
        try { return JSON.parse(frame.payload.toString("utf8")); }
        catch (error) { problems.push("frame " + frame.seq + " is not JSON: " + error.message); return null; }
    };
    // A log frame can sit anywhere, before the manifest included.
    const stream = frames.filter((frame) => frame.tag !== SINK.TAG_LOG);
    dump.log = frames.filter((frame) => frame.tag === SINK.TAG_LOG)
        .map((frame) => frame.payload.toString("utf8"));
    const last = stream[stream.length - 1];
    // The payload's own stop: its reason when it gave one.
    const stopped = (frame, when) => {
        dump.abort = json(frame);
        problems.push(dump.abort && typeof dump.abort.error === "string" ?
            "the payload stopped the dump" + when + ": " + dump.abort.error :
            "the payload stopped the dump" + when + " without saying why: " +
            frame.payload.toString("utf8").slice(0, 200));
    };
    if (!stream.length) {
        problems.push(dump.log.length ? "only log lines arrived: no dump was announced" : "no frames arrived");
        return dump;
    }
    // A stop that came before anything else is the whole story of the run.
    if (stream.length === 1 && last.tag === SINK.TAG_ABORT) {
        stopped(last, " before announcing anything");
        return dump;
    }
    if (stream[0].tag !== SINK.TAG_MANIFEST) {
        problems.push("the first frame is not the manifest");
        if (last.tag === SINK.TAG_ABORT) stopped(last, "");
        return dump;
    }
    dump.manifest = json(stream[0]);
    if (!dump.manifest || !Array.isArray(dump.manifest.blocks)) {
        problems.push("the manifest has no block list");
        if (last.tag === SINK.TAG_ABORT) stopped(last, "");
        return dump;
    }
    const data = stream.filter((frame) => frame.tag === SINK.TAG_DATA);
    const other = stream.filter((frame) => frame.tag !== SINK.TAG_DATA &&
        frame.tag !== SINK.TAG_MANIFEST && frame !== last);
    if (other.length) problems.push(other.length + " frames of unexpected tag " + other[0].tag);
    let cursor = 0;
    dump.manifest.blocks.forEach((block, index) => {
        const name = typeof block.name === "string" && /^[A-Za-z0-9._-]+$/.test(block.name) ?
            block.name : "block" + index;
        const mine = data.slice(cursor, cursor + block.frames);
        cursor += block.frames;
        const chunk = Buffer.concat(mine.map((frame) => frame.payload));
        dump.blocks.push({...block, name, chunk});
        if (mine.length !== block.frames)
            problems.push(name + ": " + mine.length + " of " + block.frames + " frames arrived");
        else if (chunk.length !== Number(BigInt(block.dumpSize)))
            problems.push(name + ": " + chunk.length + " bytes, " + block.dumpSize + " announced");
    });
    if (cursor < data.length) problems.push(data.length - cursor + " data frames belong to no block");
    // How the stream ended, said after what is missing from it.
    if (last.tag === SINK.TAG_EOF) {
        dump.eof = json(last);
        if (!dump.eof || dump.eof.ok !== true)
            problems.push("the eof frame does not say ok: " + last.payload.toString("utf8").slice(0, 200));
    } else if (last.tag === SINK.TAG_ABORT) stopped(last, "");
    else problems.push("the stream ended without an eof frame");
    dump.complete = problems.length === 0 && dump.eof !== null;
    return dump;
}

// -- Writing it out ------------------------------------------------------------

const hex = (value) => "0x" + value.toString(16);

// One .bin per block, fs-flat.bin, manifest.json, layout.json and the two
// logs. A dump that did not finish goes under partial/, with what did arrive.
export async function writeDump(directory, dump, details = {}) {
    const complete = dump.complete;
    const subdir = complete ? directory : path.join(directory, "partial");
    await fsp.mkdir(subdir, {recursive: true});
    const manifest = dump.manifest;
    const layout = {
        tool: "civswitchfs-fsdump",
        // 3: each block says where it came from (source) and how many reads
        // through RO it took (reads), and fs-flat.bin says what of it stands
        // for nothing (flat.zeroed).
        version: 3,
        createdAt: new Date().toISOString(),
        complete,
        console: details.console || null,
        payload: details.payload || null,
        problems: dump.problems,
        // How the payload ended the stream: its own reason when it stopped
        // the dump, or its eof frame (frame count, RO requests, seconds).
        abort: dump.abort || null,
        eof: dump.eof || null,
        log: {
            // Bytes the loader's log delivered on the eval connection.
            loaderBytes: details.loaderLog ? Buffer.byteLength(details.loaderLog, "utf8") : 0,
            // Lines that arrived as log frames on the dump connection.
            sinkLines: dump.log.length,
            // false when the tool gave up on the loader: the payload had not
            // returned, or the loader was silent.
            loaderHungUp: details.loaderHungUp !== false,
            // Which of the two console.log was written from.
            consoleLogFrom: details.loaderLog ? "loader" : dump.log.length ? "sink" : "neither"
        },
        // The manifest's own version, for what its blocks say about themselves.
        manifestVersion: manifest ? manifest.version : null,
        warnings: manifest ? manifest.warnings || [] : [],
        roles: manifest ? manifest.roles : null,
        programId: manifest ? manifest.programId : null,
        processId: manifest ? manifest.processId : null,
        pidSource: manifest ? manifest.pidSource : null,
        anchor: manifest ? manifest.anchor : null,
        vtable: manifest ? manifest.vtable : null,
        vtableInDump: manifest ? manifest.vtableInDump : null,
        textConfirmed: manifest ? manifest.textConfirmed : null,
        skipped: manifest ? manifest.skipped || [] : [],
        blocks: [],
        flat: null
    };
    let low = null, high = null;
    for (const block of dump.blocks) {
        const file = path.join(subdir, block.name + ".bin");
        await fsp.writeFile(file, block.chunk);
        const start = BigInt(block.start);
        if (low === null || start < low) low = start;
        const end = start + BigInt(block.dumpSize);
        if (high === null || end > high) high = end;
        layout.blocks.push({
            name: block.name,
            start: block.start,
            // null when the console did not follow the block to its end
            size: block.size === undefined ? null : block.size,
            dumpSize: block.dumpSize,
            gapBelow: block.gapBelow === undefined ? null : block.gapBelow,
            firstWord: block.firstWord === undefined ? null : block.firstWord,
            // From the third build on: "endpoint" for the block RO refuses,
            // read through the chain's own endpoint, "ro" for the rest, and
            // the reads through RO the block took (none for that one).
            source: block.source === undefined ? "ro" : block.source,
            reads: block.reads === undefined ? null : block.reads,
            file: path.relative(directory, file),
            bytes: block.chunk.length,
            sha256: crypto.createHash("sha256").update(block.chunk).digest("hex")
        });
    }
    if (dump.blocks.length) {
        // The dumped ranges at their addresses, lowest to highest.
        const image = Buffer.alloc(Number(high - low));
        for (const block of dump.blocks)
            block.chunk.copy(image, Number(BigInt(block.start) - low));
        const file = path.join(directory, "fs-flat.bin");
        await fsp.writeFile(file, image);
        // What stands for nothing in it: whatever of the image, from its
        // lowest dumped address to its highest, no written block covers. The
        // blocks say that themselves, whatever the manifest listed. Empty
        // when no range of the dump is left out.
        const written = dump.blocks.map((block) => [BigInt(block.start), BigInt(block.start) +
            BigInt(block.chunk.length)]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
        const zeroed = [];
        let at = low;
        for (const [start, end] of written) {
            if (start > at) zeroed.push({start: hex(at), end: hex(start)});
            if (end > at) at = end;
        }
        if (at < high) zeroed.push({start: hex(at), end: hex(high)});
        layout.flat = {file: path.relative(directory, file), base: hex(low), size: hex(high - low),
            sha256: crypto.createHash("sha256").update(image).digest("hex"), zeroed};
    }
    if (manifest)
        await fsp.writeFile(path.join(directory, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
    await fsp.writeFile(path.join(directory, "layout.json"), JSON.stringify(layout, null, 2) + "\n");
    const sinkLog = dump.log.length ? dump.log.join("\n") + "\n" : null;
    if (sinkLog !== null) await fsp.writeFile(path.join(directory, "sink.log"), sinkLog);
    await fsp.writeFile(path.join(directory, "console.log"), details.loaderLog || sinkLog || "");
    return {directory, subdir, layout};
}

// -- Console-side transport ----------------------------------------------------

// This host's address on the way to the console.
export function localAddressFor(host) {
    return new Promise((resolve, reject) => {
        const socket = dgram.createSocket("udp4");
        socket.once("error", (error) => { socket.close(); reject(error); });
        socket.connect(500, host, () => {
            const {address} = socket.address();
            socket.close();
            resolve(address);
        });
    });
}

// Sends one eval to the loader and resolves with everything it streams back.
// Sends the payload the way send_js.py does: one write, then a half-close, and
// reads the loader's own log until the loader hangs up, which it does once the
// payload has returned. `done` settles with that log when the loader hangs up,
// and rejects when the loader is silent for TIMEOUT_MS or the connection fails.
// `stop()` gives up on the loader: `done` then settles with whatever arrived.
export function sendLoader(host, port, code, onText = () => {}) {
    let socket = null;
    let settled = false;
    const done = new Promise((resolve, reject) => {
        socket = net.createConnection({host, port}, () => {
            socket.write(code, () => socket.end());
        });
        const decoder = new TextDecoder();
        let text = "";
        const finish = (error) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            if (error) reject(error);
            else resolve(text);
        };
        socket.setTimeout(TIMEOUT_MS);
        socket.on("data", (chunk) => {
            const piece = decoder.decode(chunk, {stream: true});
            text += piece;
            onText(piece);
        });
        socket.on("end", () => finish());
        // A socket the caller destroyed: the log is over, with what arrived.
        socket.on("close", () => finish());
        socket.on("timeout", () => finish(new Error("the loader stopped answering for " +
            TIMEOUT_MS / 1000 + " s")));
        socket.on("error", (error) => finish(new Error("loader connection: " + error.message)));
    });
    return {
        done,
        get settled() { return settled; },
        stop() { socket.destroy(); }
    };
}

// Whether the sink's stream is over: it failed, or it ended in an eof or a stop
// frame and the console hung up, or SINK_GRACE_MS passed after that frame.
// `cancel()` ends the watch from outside, once it is no longer wanted.
function watchStreamEnd(sink) {
    let cancelled = false;
    const done = (async () => {
        let overAt = null;
        while (!cancelled) {
            if (sink.check.error) return;
            if (sink.check.terminal) {
                if (sink.ended) return;
                overAt ??= Date.now();
                if (Date.now() - overAt >= SINK_GRACE_MS) return;
            }
            await delay(25);
        }
    })();
    return {done, cancel() { cancelled = true; }};
}

// Listens for the one connection the payload makes, and checks what it sends.
function listenForSink(port, onLog) {
    const check = createStreamCheck(onLog);
    const sink = {check, port: null, connected: false, ended: false, socket: null};
    const server = net.createServer((socket) => {
        if (sink.connected) { socket.destroy(); return; }
        sink.connected = true;
        sink.socket = socket;
        const ended = () => { sink.ended = true; };
        socket.on("data", (chunk) => check.push(chunk));
        socket.on("end", ended);
        socket.on("close", ended);
        socket.on("error", ended);
    });
    sink.listen = () => new Promise((resolve, reject) => {
        const failed = (error) => { reject(error); };
        server.once("error", failed);
        server.listen(port, "0.0.0.0", () => {
            server.removeListener("error", failed);
            sink.port = server.address().port;
            resolve(sink.port);
        });
    });
    sink.close = async () => {
        sink.socket?.destroy();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    return sink;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Waits for the stream to finish: until the payload's last frame has arrived
// and it hung up, for at most SINK_GRACE_MS once the payload's log has ended
// — or, when the loader timed out and the payload may still be running,
// for as long as the stream keeps going.
async function waitForSink(sink, patient) {
    const started = Date.now();
    for (;;) {
        if (sink.check.error || (sink.check.terminal && sink.ended)) return;
        if (!patient && Date.now() - started >= SINK_GRACE_MS) return;
        if (patient && sink.connected && sink.ended) return;
        await delay(25);
    }
}

// -- Main ----------------------------------------------------------------------

function timestamp() {
    const pad = (value, width = 2) => String(value).padStart(width, "0");
    const now = new Date();
    return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-` +
        `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
}

const kib = (bytes) => (Number(bytes) / 1024).toFixed(0) + " KiB";

function report(dump, written, notes = {}) {
    console.log("");
    if (dump.complete) {
        // The eof frame's own account. The payload logs the same numbers
        // after it sent that frame, which is past the end of the stream:
        // when the loader's log is dead too, the frame is the only record.
        const counted = [];
        if (dump.eof.frames !== undefined) counted.push(dump.eof.frames + " frames");
        if (dump.eof.probes !== undefined) counted.push(dump.eof.probes + " RO requests");
        console.log(`-- dump complete: ${dump.blocks.length} blocks, ` +
            kib(dump.blocks.reduce((sum, block) => sum + BigInt(block.dumpSize), 0n)) +
            (dump.eof.seconds !== undefined ? ` in ${Number(dump.eof.seconds).toFixed(1)} s` : "") +
            (counted.length ? " (" + counted.join(", ") + ")" : "") + " --");
    } else
        console.log("-- THE DUMP DID NOT COMPLETE --");
    for (const block of dump.blocks) {
        const size = block.size === null || block.size === undefined ?
            "at least +" + block.dumpSize : "+" + block.size;
        const arrived = Number(BigInt(block.dumpSize)) - block.chunk.length;
        const short = arrived <= 0 ? "" : block.chunk.length === 0 ?
            "  (NONE OF IT ARRIVED)" : `  (ONLY ${kib(block.chunk.length)} OF IT ARRIVED)`;
        // partial/ for a dump that did not finish; the files of a whole one
        // sit in the directory itself.
        const where = path.relative(written.directory, written.subdir);
        console.log(`   ${block.name.padEnd(12)} ${String(block.start).padEnd(14)} ${size.padEnd(20)}` +
            `${where ? where + "/" : ""}${block.name}.bin` +
            (block.source === "endpoint" ? "  (read through the chain's endpoint)" : "") + short);
    }
    if (written.layout.flat) {
        const flat = written.layout.flat;
        console.log(`   ${"fs-flat.bin".padEnd(12)} ${flat.base.padEnd(14)} +${flat.size}` +
            (flat.zeroed.length ? "" : "  (whole: no range of it left out)"));
    }
    for (const gap of written.layout.skipped) {
        if (gap.end === undefined) continue;
        const here = written.layout.vtableInDump === false &&
            BigInt(written.layout.vtable) >= BigInt(gap.start) &&
            BigInt(written.layout.vtable) < BigInt(gap.end);
        console.log(`   ${"(not in dump)".padEnd(12)} ${gap.start.padEnd(14)} ${("+" + gap.bytes).padEnd(20)}` +
            (gap.pagesRefused === gap.pages ? "RO refused every page" :
                `RO refused ${gap.pagesRefused} of ${gap.pages} pages`) +
            (here ? "; the vtables are here" : ""));
    }
    // A dump at the walk's limit says so. The last block's end is then where
    // the questions stopped, not where the image does (2026-11-26 21:16: the
    // window of 16 MiB ended at image+0x11f7000 with .bss not at its end).
    const walked = dump.blocks.filter((block) => block.source !== "endpoint");
    const top = walked[walked.length - 1];
    if (walked.length >= WALK_BLOCK_LIMIT && top && top.size !== null && top.size !== undefined) {
        const lowest = walked.reduce((min, block) => BigInt(block.start) < min ? BigInt(block.start) : min,
            BigInt(walked[0].start));
        console.log("   note: the payload's walk stops at " + WALK_BLOCK_LIMIT + " blocks and this dump has " +
            walked.length + ": what lies above image+0x" +
            (BigInt(top.start) + BigInt(top.size) - lowest).toString(16) + " was not asked about");
    }
    for (const warning of written.layout.warnings)
        console.log("   WARNING: " + warning);
    for (const problem of dump.problems)
        console.log("   problem: " + problem);
    if (notes.loaderLogEmpty) {
        console.log(`   note: the loader's log did not arrive (0 bytes on the eval connection)` +
            (dump.log.length ? `; ${dump.log.length} lines came through the dump sink instead` +
                " (printed above, saved as sink.log)" : ""));
    }
    if (notes.loaderLeftOpen)
        console.log("   note: the loader had not hung up when the dump's stream ended, and the tool " +
            "stopped waiting for it: its payload had not returned on the console");
    console.log(`\n-- written to ${path.relative(process.cwd(), written.directory)} --`);
}

export async function run(options) {
    const pcIp = options.pcIp || await localAddressFor(options.console);
    // The payload's log lines are shown as they arrive on the sink for as
    // long as the loader's own log has delivered nothing.
    let loaderBytes = 0;
    const sink = listenForSink(options.sinkPort, (line) => {
        if (loaderBytes === 0) process.stdout.write(line + "\n");
    });
    try {
        await sink.listen();
    } catch (error) {
        throw new Error("cannot listen on sink port " + (options.sinkPort || "<any>") + ": " + error.message);
    }
    const outDirectory = options.out || path.join(ROOT, "fsdumps", timestamp());
    const built = await buildPayload({entry: path.join(ROOT, ENTRY)});
    const payload = {entry: ENTRY, bytes: Buffer.byteLength(built.payload, "utf8"),
        sha256: crypto.createHash("sha256").update(built.payload).digest("hex")};
    const config = {pcIp, pcPort: sink.port, chain: options.chain};
    if (options.frameBytes !== null) config.frameBytes = options.frameBytes;
    if (options.dataWindow !== null) config.dataWindow = options.dataWindow;
    if (options.skip !== null) config.skip = options.skip;

    console.log(`-- FS dump: ${options.console}:${options.port} sends to ${pcIp}:${sink.port} --`);
    console.log(`-- payload: ${payload.entry}, ${payload.bytes} bytes, sha256 ${payload.sha256.slice(0, 12)}` +
        `${options.chain ? " (--chain: kaiHEN is started first)" : ""} --`);

    const log = [];
    let loaderError = null;
    const loader = sendLoader(options.console, options.port, preludeSource(config) + built.payload,
        (piece) => {
            loaderBytes += Buffer.byteLength(piece, "utf8");
            process.stdout.write(piece);
            log.push(piece);
        });
    // The dump comes on the sink. A loader hangs up when its payload has
    // returned, which ends this wait. A loader that keeps its connection open
    // after the sink's stream is over is not waited for: everything the dump
    // has to give is here by then.
    const streamEnd = watchStreamEnd(sink);
    const first = await Promise.race([
        loader.done.then(() => "loader", () => "loader"),
        streamEnd.done.then(() => "sink")]);
    streamEnd.cancel();
    const loaderLeftOpen = first === "sink" && !loader.settled;
    if (loaderLeftOpen) loader.stop();
    try {
        await loader.done;
    } catch (error) {
        loaderError = error;
        console.error("\n-- " + error.message + " --");
    }
    // A loader that timed out may have a payload still running: keep
    // receiving for as long as the stream keeps going.
    await waitForSink(sink, loaderError !== null);
    await sink.close();

    const stream = assembleDump(sink.check.frames);
    if (sink.check.error) stream.problems.push(sink.check.error.message);
    if (loaderError) stream.problems.push(loaderError.message);
    if (!sink.connected) stream.problems.push("the console never connected to the sink");
    const loaderLog = log.join("");
    await fsp.mkdir(outDirectory, {recursive: true});
    const written = await writeDump(outDirectory, stream,
        {console: options.console, loaderLog, payload,
            loaderHungUp: !loaderLeftOpen && !loaderError});
    report(stream, written, {loaderLogEmpty: loaderLog.length === 0, loaderLeftOpen});
    stream.exitCode = stream.complete ? 0 : 1;
    return stream;
}

async function main() {
    const options = parseArgs(process.argv.slice(2));
    if (options.chain && !(await confirmBrickRisk(options.yes,
        "FS dump tool (--chain starts the kaiHEN chain)"))) {
        process.exitCode = 1;
        return;
    }
    const stream = await run(options);
    process.exitCode = stream.exitCode;
}

// Run when started from the command line; the self-test imports the pieces.
function invokedDirectly() {
    if (!process.argv[1]) return false;
    try {
        return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
    } catch (error) {
        return false;
    }
}

if (invokedDirectly()) {
    main().catch((error) => {
        console.error(error.stack || error.message);
        process.exitCode = 1;
    });
}
