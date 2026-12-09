/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

const fs = require('node:fs')
const path = require('node:path')
const { PassThrough } = require('node:stream')
const UTILS = require('../utils/')

const BLOCK_SIZE = 258

function writeJsonAtomic(filePath, data) {
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 4), 'utf8')
    fs.renameSync(tmpPath, filePath)
}

async function writeJsonAtomicAsync(filePath, data) {
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`
    await fs.promises.writeFile(tmpPath, JSON.stringify(data, null, 4), 'utf8')
    await fs.promises.rename(tmpPath, filePath)
}

class BlockStore {
    constructor(ledgerdir = false, options = {}) {
        if (!ledgerdir || !UTILS.isString(ledgerdir)) {
            throw new Error('Failed initialize class "BlockStore" ... missing or invalid "ledger directory"')
        }
        if (!options || !('genesishash' in options) || !UTILS.isString(options.genesishash) || options.genesishash.length !== 64) {
            throw new Error('Failed initialize class "BlockStore" ... missing or invalid "Genesis block hash"')
        }

        this.ledgers = []
        this.genesishash = options.genesishash
        this.ledgerdir = ledgerdir.endsWith('/') ? ledgerdir : ledgerdir + '/'
        this.breakpiece = ('breakpiece' in options && UTILS.isNumber(options.breakpiece)) ? options.breakpiece : 100000
        this.config = null
        this.length = 0

        fs.mkdirSync(this.ledgerdir, { recursive: true })

        const entries = fs.readdirSync(this.ledgerdir, {
            withFileTypes: true,
            encoding: 'utf8'
        })

        for (const item of entries) {
            if (item.isFile()) {
                if (item.name === 'config.json') {
                    try {
                        this.config = JSON.parse(fs.readFileSync(path.join(this.ledgerdir, item.name), 'utf8'))
                    } catch (_) {
                        this.config = null
                    }
                } else if (/^ledger-\d+\.db$/.test(item.name)) {
                    this.ledgers.push(item.name)
                }
            }
        }

        this.ledgers.sort((a, b) => {
            const na = Number(a.match(/^ledger-(\d+)\.db$/)[1])
            const nb = Number(b.match(/^ledger-(\d+)\.db$/)[1])
            return na - nb
        })

        if (this.ledgers.length === 0) {
            fs.writeFileSync(path.join(this.ledgerdir, 'ledger-1.db'), '', 'utf8')
            this.ledgers.push('ledger-1.db')
        }

        if (this.config === null) {
            this.config = {
                breakpiece: this.breakpiece,
                lastBlock: null,
                length: this.length
            }
            writeJsonAtomic(path.join(this.ledgerdir, 'config.json'), this.config)
        } else if (UTILS.isNumber(this.config.breakpiece)) {
            this.breakpiece = this.config.breakpiece
        }

        const lastLedgerPath = path.join(this.ledgerdir, this.ledgers[this.ledgers.length - 1])
        const fileSize = fs.statSync(lastLedgerPath).size

        if (this.ledgers.length === 1) {
            this.length = Math.floor(fileSize / BLOCK_SIZE)
        } else {
            this.length = (this.ledgers.length - 1) * this.breakpiece + Math.floor(fileSize / BLOCK_SIZE)
        }
        this.config.length = this.length

        if (fileSize >= BLOCK_SIZE) {
            const fd = fs.openSync(lastLedgerPath, 'r')
            try {
                const buf = Buffer.alloc(BLOCK_SIZE)
                fs.readSync(fd, buf, 0, BLOCK_SIZE, fileSize - BLOCK_SIZE)
                this.config.lastBlock = buf.toString('utf8')
            } finally {
                fs.closeSync(fd)
            }
            writeJsonAtomic(path.join(this.ledgerdir, 'config.json'), this.config)
        }
    }

    getBlockSync(index) {
        const idx = Number(index)
        if (!Number.isInteger(idx) || idx < 1 || idx > this.length) {
            return false
        }
        const ledgerIdx = Math.floor((idx - 1) / this.breakpiece)
        const ledgerName = this.ledgers[ledgerIdx]
        if (!ledgerName) {
            return false
        }
        const ledgerPath = path.join(this.ledgerdir, ledgerName)
        const fileSize = fs.statSync(ledgerPath).size
        const offset = ((idx - 1) % this.breakpiece) * BLOCK_SIZE
        if (offset + BLOCK_SIZE > fileSize) {
            return false
        }
        const fd = fs.openSync(ledgerPath, 'r')
        try {
            const buf = Buffer.alloc(BLOCK_SIZE)
            fs.readSync(fd, buf, 0, BLOCK_SIZE, offset)
            return buf.toString('utf8')
        } finally {
            fs.closeSync(fd)
        }
    }

    async getBlock(index) {
        const idx = Number(index)
        if (!Number.isInteger(idx) || idx < 1 || idx > this.length) {
            return false
        }
        const ledgerIdx = Math.floor((idx - 1) / this.breakpiece)
        const ledgerName = this.ledgers[ledgerIdx]
        if (!ledgerName) {
            return false
        }
        const ledgerPath = path.join(this.ledgerdir, ledgerName)
        const stat = await fs.promises.stat(ledgerPath)
        const offset = ((idx - 1) % this.breakpiece) * BLOCK_SIZE
        if (offset + BLOCK_SIZE > stat.size) {
            return false
        }
        const fh = await fs.promises.open(ledgerPath, 'r')
        try {
            const buf = Buffer.alloc(BLOCK_SIZE)
            await fh.read(buf, 0, BLOCK_SIZE, offset)
            return buf.toString('utf8')
        } finally {
            await fh.close()
        }
    }

    getBlocksRange(fromIndex = 1, limit = 1000) {
        const start = Math.max(1, Number(fromIndex) || 1)
        const maxCount = Math.max(0, Number(limit) || 0)
        if (start > this.length || maxCount === 0) {
            return []
        }
        const end = Math.min(this.length, start + maxCount - 1)
        const blocks = []
        let idx = start
        while (idx <= end) {
            const ledgerIdx = Math.floor((idx - 1) / this.breakpiece)
            const ledgerName = this.ledgers[ledgerIdx]
            if (!ledgerName) {
                break
            }
            const ledgerPath = path.join(this.ledgerdir, ledgerName)
            const fileSize = fs.statSync(ledgerPath).size
            const firstInFile = ledgerIdx * this.breakpiece + 1
            const lastInFile = Math.min(end, firstInFile + Math.floor(fileSize / BLOCK_SIZE) - 1)
            if (lastInFile < idx) {
                break
            }
            const countInFile = lastInFile - idx + 1
            const offset = (idx - firstInFile) * BLOCK_SIZE
            const bytesToRead = countInFile * BLOCK_SIZE
            const fd = fs.openSync(ledgerPath, 'r')
            try {
                const buf = Buffer.alloc(bytesToRead)
                const bytesRead = fs.readSync(fd, buf, 0, bytesToRead, offset)
                for (let pos = 0; pos + BLOCK_SIZE <= bytesRead; pos += BLOCK_SIZE) {
                    blocks.push(buf.toString('utf8', pos, pos + BLOCK_SIZE))
                }
            } finally {
                fs.closeSync(fd)
            }
            idx = lastInFile + 1
        }
        return blocks
    }

    async getBlocksRangeAsync(fromIndex = 1, limit = 1000) {
        const start = Math.max(1, Number(fromIndex) || 1)
        const maxCount = Math.max(0, Number(limit) || 0)
        if (start > this.length || maxCount === 0) {
            return []
        }
        const end = Math.min(this.length, start + maxCount - 1)
        const blocks = []
        let idx = start
        while (idx <= end) {
            const ledgerIdx = Math.floor((idx - 1) / this.breakpiece)
            const ledgerName = this.ledgers[ledgerIdx]
            if (!ledgerName) {
                break
            }
            const ledgerPath = path.join(this.ledgerdir, ledgerName)
            const stat = await fs.promises.stat(ledgerPath)
            const firstInFile = ledgerIdx * this.breakpiece + 1
            const lastInFile = Math.min(end, firstInFile + Math.floor(stat.size / BLOCK_SIZE) - 1)
            if (lastInFile < idx) {
                break
            }
            const countInFile = lastInFile - idx + 1
            const offset = (idx - firstInFile) * BLOCK_SIZE
            const bytesToRead = countInFile * BLOCK_SIZE
            const fh = await fs.promises.open(ledgerPath, 'r')
            try {
                const buf = Buffer.alloc(bytesToRead)
                const { bytesRead } = await fh.read(buf, 0, bytesToRead, offset)
                for (let pos = 0; pos + BLOCK_SIZE <= bytesRead; pos += BLOCK_SIZE) {
                    blocks.push(buf.toString('utf8', pos, pos + BLOCK_SIZE))
                }
            } finally {
                await fh.close()
            }
            idx = lastInFile + 1
        }
        return blocks
    }

    getLastBlock() {
        return this.config ? this.config.lastBlock : null
    }

    getAllBlocks() {
        const blocks = []
        for (const ledgerName of this.ledgers) {
            const content = fs.readFileSync(path.join(this.ledgerdir, ledgerName), 'utf8')
            for (let i = 0; i + BLOCK_SIZE <= content.length; i += BLOCK_SIZE) {
                blocks.push(content.slice(i, i + BLOCK_SIZE))
            }
        }
        return blocks
    }

    getChain(returnStreamOrCallback) {
        const ledgerPaths = this.ledgers.map(name => path.join(this.ledgerdir, name))
        const isStream = returnStreamOrCallback && UTILS.isStreamObj(returnStreamOrCallback)
        const isCallback = returnStreamOrCallback && UTILS.isFunction(returnStreamOrCallback)

        if (!isStream && !isCallback) {
            return
        }

        const outStream = isStream ? returnStreamOrCallback : new PassThrough({ encoding: 'utf8' })
        let collected = ''
        if (isCallback) {
            outStream.on('data', chunk => {
                collected += chunk
            })
            outStream.on('end', () => {
                returnStreamOrCallback(collected)
            })
        }

        let fileIdx = 0
        const pumpNext = () => {
            if (fileIdx >= ledgerPaths.length) {
                if (isStream) {
                    outStream.end()
                } else {
                    outStream.end()
                }
                return
            }
            const readStream = fs.createReadStream(ledgerPaths[fileIdx], {
                start: 0,
                highWaterMark: BLOCK_SIZE,
                encoding: 'utf8'
            })
            fileIdx += 1
            readStream.on('end', pumpNext)
            readStream.on('error', err => outStream.destroy(err))
            readStream.pipe(outStream, { end: false })
        }
        pumpNext()
    }

    addBlock(block) {
        try {
            const currentLedgerPath = path.join(this.ledgerdir, this.ledgers[this.ledgers.length - 1])
            const fileSize = fs.statSync(currentLedgerPath).size

            if ((fileSize / BLOCK_SIZE) + 1 > this.breakpiece) {
                const nextLedgerName = `ledger-${this.ledgers.length + 1}.db`
                fs.writeFileSync(path.join(this.ledgerdir, nextLedgerName), block, 'utf8')
                this.ledgers.push(nextLedgerName)
            } else {
                fs.appendFileSync(currentLedgerPath, block, 'utf8')
            }

            this.length = Number(block.slice(0, 13))
            this.config.lastBlock = block
            this.config.length = this.length

            writeJsonAtomic(path.join(this.ledgerdir, 'config.json'), {
                breakpiece: this.breakpiece,
                lastBlock: block,
                length: this.length
            })

            return true
        } catch (e) {
            return false
        }
    }

    async addBlockAsync(block) {
        try {
            const currentLedgerPath = path.join(this.ledgerdir, this.ledgers[this.ledgers.length - 1])
            const stat = await fs.promises.stat(currentLedgerPath)

            if ((stat.size / BLOCK_SIZE) + 1 > this.breakpiece) {
                const nextLedgerName = `ledger-${this.ledgers.length + 1}.db`
                await fs.promises.writeFile(path.join(this.ledgerdir, nextLedgerName), block, 'utf8')
                this.ledgers.push(nextLedgerName)
            } else {
                await fs.promises.appendFile(currentLedgerPath, block, 'utf8')
            }

            this.length = Number(block.slice(0, 13))
            this.config.lastBlock = block
            this.config.length = this.length

            await writeJsonAtomicAsync(path.join(this.ledgerdir, 'config.json'), {
                breakpiece: this.breakpiece,
                lastBlock: block,
                length: this.length
            })

            return true
        } catch (e) {
            return false
        }
    }

    replaceAllBlocks(blocks = []) {
        const tmpFiles = []
        try {
            const nextLedgers = []
            if (blocks.length === 0) {
                const targetName = 'ledger-1.db'
                const tmpPath = path.join(this.ledgerdir, `.${targetName}.${process.pid}.tmp`)
                fs.writeFileSync(tmpPath, '', 'utf8')
                tmpFiles.push({ tmpPath, finalPath: path.join(this.ledgerdir, targetName), name: targetName })
                nextLedgers.push(targetName)
            } else {
                for (let i = 0; i < blocks.length; i += this.breakpiece) {
                    const chunk = blocks.slice(i, i + this.breakpiece).join('')
                    const targetName = `ledger-${nextLedgers.length + 1}.db`
                    const tmpPath = path.join(this.ledgerdir, `.${targetName}.${process.pid}.tmp`)
                    fs.writeFileSync(tmpPath, chunk, 'utf8')
                    tmpFiles.push({ tmpPath, finalPath: path.join(this.ledgerdir, targetName), name: targetName })
                    nextLedgers.push(targetName)
                }
            }

            const previousLedgers = [...this.ledgers]
            for (const entry of tmpFiles) {
                fs.renameSync(entry.tmpPath, entry.finalPath)
            }

            for (const oldName of previousLedgers) {
                if (!nextLedgers.includes(oldName)) {
                    const oldPath = path.join(this.ledgerdir, oldName)
                    if (fs.existsSync(oldPath)) {
                        fs.unlinkSync(oldPath)
                    }
                }
            }

            this.ledgers = nextLedgers
            if (blocks.length === 0) {
                this.length = 0
                this.config = {
                    breakpiece: this.breakpiece,
                    lastBlock: null,
                    length: 0
                }
            } else {
                const lastBlock = blocks[blocks.length - 1]
                this.length = blocks.length
                this.config = {
                    breakpiece: this.breakpiece,
                    lastBlock,
                    length: this.length
                }
            }

            writeJsonAtomic(path.join(this.ledgerdir, 'config.json'), this.config)
            return true
        } catch (e) {
            for (const entry of tmpFiles) {
                try {
                    if (fs.existsSync(entry.tmpPath)) {
                        fs.unlinkSync(entry.tmpPath)
                    }
                } catch (_) {}
            }
            return false
        }
    }

    static BlockLength(ledgerPath) {
        try {
            const normalized = ledgerPath.endsWith('/') ? ledgerPath : ledgerPath + '/'
            const configData = JSON.parse(fs.readFileSync(path.join(normalized, 'config.json'), 'utf8'))
            return Number(configData.length) || 0
        } catch (e) {
            return 0
        }
    }
}

module.exports = BlockStore
