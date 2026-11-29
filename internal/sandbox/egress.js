// This program runs in the broker container. Its only listener is a Unix
// socket shared with the isolated workload through a read-only volume.
'use strict';

const dns = require('node:dns').promises;
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');

const socketPath = '/saferun-egress/proxy.sock';
const allowed = JSON.parse(process.argv[1]);
const events = new Set();
const deniedAddresses = new net.BlockList();
for (const [address, bits] of [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
    ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
    ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16],
    ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['224.0.0.0', 3],
]) {
    deniedAddresses.addSubnet(address, bits, 'ipv4');
}
const globalIPv6 = new net.BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');
for (const [address, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16]]) {
    deniedAddresses.addSubnet(address, bits, 'ipv6');
}

function publicAddress({ address, family }) {
    const type = family === 6 ? 'ipv6' : 'ipv4';
    return (family === 4 || globalIPv6.check(address, type)) &&
        !deniedAddresses.check(address, type);
}

function record(host, denied) {
    const key = `${denied}:${host}`;
    if (events.has(key)) return;
    if (events.size < 256) {
        events.add(key);
        console.log(JSON.stringify({ host, denied }));
    } else if (denied && !events.has('additional-denials')) {
        events.add('additional-denials');
        console.log(JSON.stringify({ host: 'additional denied requests', denied }));
    }
}

function permitted(host) {
    return allowed.some(pattern => pattern === host ||
        (pattern.startsWith('*.') && host.endsWith(pattern.slice(1))));
}

// Require a clear-text TLS ClientHello for the requested name before dialing.
// Bound inspection to one TLS record and reject encrypted server names.
function validClientHello(record, host) {
    try {
        if (record[0] !== 22 || record[1] !== 3 || record[5] !== 1) return false;
        const end = 9 + record.readUIntBE(6, 3);
        if (end !== record.length) return false;
        let offset = 43;
        offset += 1 + record.readUInt8(offset); // session ID
        offset += 2 + record.readUInt16BE(offset); // cipher suites
        offset += 1 + record.readUInt8(offset); // compression
        const length = record.readUInt16BE(offset);
        offset += 2;
        if (offset + length !== end) return false;

        let name = '';
        while (offset < end) {
            const type = record.readUInt16BE(offset);
            const size = record.readUInt16BE(offset + 2);
            offset += 4;
            if (offset + size > end || type === 0xfe0d || type === 0xffce) return false;
            if (type === 0) {
                if (name || size < 5 || record.readUInt16BE(offset) !== size - 2 ||
                    record[offset + 2] !== 0 || record.readUInt16BE(offset + 3) !== size - 5) {
                    return false;
                }
                name = record.toString('latin1', offset + 5, offset + size).toLowerCase();
            }
            offset += size;
        }
        return name === host;
    } catch {
        return false;
    }
}

function firstRecord(client, head) {
    return new Promise((resolve, reject) => {
        let buffer = head;
        function cleanup() {
            client.removeListener('data', receive);
            client.removeListener('close', closed);
            clearTimeout(timer);
        }
        function closed() {
            cleanup();
            reject(new Error('connection closed before TLS hello'));
        }
        function receive(chunk) {
            buffer = Buffer.concat([buffer, chunk]);
            if (buffer.length < 5) return;
            const length = 5 + buffer.readUInt16BE(3);
            if (length <= 5 || length > 16389) return closed();
            if (buffer.length < length) return;
            client.pause();
            cleanup();
            resolve([buffer.subarray(0, length), buffer]);
        }
        const timer = setTimeout(closed, 5000);
        client.on('data', receive);
        client.once('close', closed);
        receive(Buffer.alloc(0));
    });
}

function connect(host, addresses) {
    return new Promise((resolve, reject) => {
        const upstream = net.connect({
            host,
            port: 443,
            lookup: (_name, _options, callback) => callback(null, addresses),
            autoSelectFamily: true,
        });
        upstream.setTimeout(15000, () => upstream.destroy(new Error('upstream timed out')));
        upstream.on('error', reject);
        upstream.once('connect', () => resolve(upstream));
    });
}

const server = http.createServer({ maxHeaderSize: 4096 }, (_req, res) => {
    record('non-CONNECT request', true);
    res.writeHead(405, { Connection: 'close' }).end();
});
server.maxConnections = 64;
server.headersTimeout = 5000;
server.requestTimeout = 10000;
server.on('connect', async (req, client, head) => {
    client.on('error', () => client.destroy());
    const match = /^((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?):443$/i.exec(req.url);
    const host = match?.[1].toLowerCase();
    if (!host || host.length > 253 || !permitted(host) || net.isIP(host)) {
        record(host || 'invalid HTTPS destination', true);
        client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        return;
    }

    let upstream;
    try {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        const [hello, buffered] = await firstRecord(client, head);
        if (!validClientHello(hello, host)) {
            record(host, true);
            client.destroy();
            return;
        }
        const addresses = (await dns.lookup(host + '.', { all: true })).filter(publicAddress);
        if (!addresses.length) {
            record(host, true);
            client.destroy();
            return;
        }
        if (client.destroyed) return;
        upstream = await connect(host, addresses);
        if (client.destroyed) {
            upstream.destroy();
            return;
        }
        record(host, false);
        client.on('close', () => upstream.destroy());
        upstream.on('close', () => client.destroy());
        upstream.write(buffered);
        client.pipe(upstream).pipe(client);
        client.resume();
    } catch {
        client.destroy();
        upstream?.destroy();
    }
});
server.listen(socketPath, () => {
    fs.chmodSync(socketPath, 0o666);
    console.log('ready');
});
