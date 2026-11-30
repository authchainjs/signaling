/**
 * Zero-dependency PKZIP archive builder using node:zlib
 * @license The MIT License (MIT)
 */

const fs = require('node:fs')
const path = require('node:path')
const zlib = require('node:zlib')

const CRC_TABLE = (() => {
    const table = new Uint32Array(256)
    for (let n = 0; n < 256; n++) {
        let c = n
        for (let k = 0; k < 8; k++) {
            c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
        }
        table[n] = c >>> 0
    }
    return table
})()

function crc32(buf) {
    let crc = 0xffffffff
    for (let i = 0; i < buf.length; i++) {
        crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8)
    }
    return (crc ^ 0xffffffff) >>> 0
}

function dosTimeDate(date = new Date()) {
    const year = Math.max(1980, date.getFullYear())
    const dosTime = ((date.getHours() & 0x1f) << 11) | ((date.getMinutes() & 0x3f) << 5) | ((date.getSeconds() >> 1) & 0x1f)
    const dosDate = (((year - 1980) & 0x7f) << 9) | (((date.getMonth() + 1) & 0x0f) << 5) | (date.getDate() & 0x1f)
    return { dosTime, dosDate }
}

function buildZipBuffer(entries) {
    const localChunks = []
    const centralChunks = []
    let offset = 0

    for (const entry of entries) {
        const nameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8')
        const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data)
        const compressed = zlib.deflateRawSync(rawBuf)
        const useDeflate = compressed.length < rawBuf.length
        const payload = useDeflate ? compressed : rawBuf
        const method = useDeflate ? 8 : 0
        const crc = crc32(rawBuf)
        const { dosTime, dosDate } = dosTimeDate(entry.mtime || new Date())

        // Local file header (30 bytes + filename)
        const localHeader = Buffer.alloc(30)
        localHeader.writeUInt32LE(0x04034b50, 0)
        localHeader.writeUInt16LE(20, 4) // version needed
        localHeader.writeUInt16LE(0x0800, 6) // UTF-8 filename flag
        localHeader.writeUInt16LE(method, 8)
        localHeader.writeUInt16LE(dosTime, 10)
        localHeader.writeUInt16LE(dosDate, 12)
        localHeader.writeUInt32LE(crc, 14)
        localHeader.writeUInt32LE(payload.length, 18)
        localHeader.writeUInt32LE(rawBuf.length, 22)
        localHeader.writeUInt16LE(nameBuf.length, 26)
        localHeader.writeUInt16LE(0, 28)

        localChunks.push(localHeader, nameBuf, payload)

        // Central directory header (46 bytes + filename)
        const centralHeader = Buffer.alloc(46)
        centralHeader.writeUInt32LE(0x02014b50, 0)
        centralHeader.writeUInt16LE(20, 4)
        centralHeader.writeUInt16LE(20, 6)
        centralHeader.writeUInt16LE(0x0800, 8)
        centralHeader.writeUInt16LE(method, 10)
        centralHeader.writeUInt16LE(dosTime, 12)
        centralHeader.writeUInt16LE(dosDate, 14)
        centralHeader.writeUInt32LE(crc, 16)
        centralHeader.writeUInt32LE(payload.length, 20)
        centralHeader.writeUInt32LE(rawBuf.length, 24)
        centralHeader.writeUInt16LE(nameBuf.length, 28)
        centralHeader.writeUInt16LE(0, 30)
        centralHeader.writeUInt16LE(0, 32)
        centralHeader.writeUInt16LE(0, 34)
        centralHeader.writeUInt16LE(0, 36)
        centralHeader.writeUInt32LE(0, 38)
        centralHeader.writeUInt32LE(offset, 42)

        centralChunks.push(centralHeader, nameBuf)
        offset += localHeader.length + nameBuf.length + payload.length
    }

    const centralDir = Buffer.concat(centralChunks)
    const eocd = Buffer.alloc(22)
    eocd.writeUInt32LE(0x06054b50, 0)
    eocd.writeUInt16LE(0, 4)
    eocd.writeUInt16LE(0, 6)
    eocd.writeUInt16LE(entries.length, 8)
    eocd.writeUInt16LE(entries.length, 10)
    eocd.writeUInt32LE(centralDir.length, 12)
    eocd.writeUInt32LE(offset, 16)
    eocd.writeUInt16LE(0, 20)

    return Buffer.concat([...localChunks, centralDir, eocd])
}

function collectDirectoryEntries(baseDir, prefix = '', excludeNames = new Set()) {
    const entries = []
    if (!fs.existsSync(baseDir)) {
        return entries
    }
    const items = fs.readdirSync(baseDir, { withFileTypes: true })
    for (const item of items) {
        if (excludeNames.has(item.name)) {
            continue
        }
        const fullPath = path.join(baseDir, item.name)
        const relName = prefix ? `${prefix}/${item.name}` : item.name
        if (item.isDirectory()) {
            entries.push(...collectDirectoryEntries(fullPath, relName, excludeNames))
        } else if (item.isFile()) {
            const stat = fs.statSync(fullPath)
            entries.push({
                name: relName,
                data: fs.readFileSync(fullPath),
                mtime: stat.mtime
            })
        }
    }
    return entries
}

module.exports = {
    buildZipBuffer,
    collectDirectoryEntries
}
