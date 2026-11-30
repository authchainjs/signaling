/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const fs = require('node:fs')
const path = require('node:path')
const UTILS = require('../utils/')

const BLOCK_SIZE = 258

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
            fs.writeFileSync(path.join(this.ledgerdir, 'config.json'), JSON.stringify(this.config, null, 4), 'utf8')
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
            fs.writeFileSync(path.join(this.ledgerdir, 'config.json'), JSON.stringify(this.config, null, 4), 'utf8')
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
        return this.getBlockSync(index)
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
        const lastLedgerPath = path.join(this.ledgerdir, this.ledgers[this.ledgers.length - 1])
        const readStream = fs.createReadStream(lastLedgerPath, {
            start: 0,
            highWaterMark: BLOCK_SIZE,
            encoding: 'utf8'
        })

        if (returnStreamOrCallback && UTILS.isStreamObj(returnStreamOrCallback)) {
            readStream.pipe(returnStreamOrCallback)
        } else if (returnStreamOrCallback && UTILS.isFunction(returnStreamOrCallback)) {
            let chain = ''
            readStream.on('data', chunk => {
                chain += chunk
            })
            readStream.on('end', () => {
                returnStreamOrCallback(chain)
            })
        } else {
            readStream.destroy()
        }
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

            this.length = Number(block.substr(0, 13))
            this.config.lastBlock = block
            this.config.length = this.length

            fs.writeFileSync(path.join(this.ledgerdir, 'config.json'), JSON.stringify({
                breakpiece: this.breakpiece,
                lastBlock: block,
                length: this.length
            }, null, 4), 'utf8')

            return true
        } catch (e) {
            return false
        }
    }

    replaceAllBlocks(blocks = []) {
        try {
            // Remove existing ledger files
            for (const ledgerName of this.ledgers) {
                const p = path.join(this.ledgerdir, ledgerName)
                if (fs.existsSync(p)) {
                    fs.unlinkSync(p)
                }
            }

            this.ledgers = []
            if (blocks.length === 0) {
                fs.writeFileSync(path.join(this.ledgerdir, 'ledger-1.db'), '', 'utf8')
                this.ledgers.push('ledger-1.db')
                this.length = 0
                this.config = {
                    breakpiece: this.breakpiece,
                    lastBlock: null,
                    length: 0
                }
            } else {
                for (let i = 0; i < blocks.length; i += this.breakpiece) {
                    const chunk = blocks.slice(i, i + this.breakpiece).join('')
                    const ledgerName = `ledger-${this.ledgers.length + 1}.db`
                    fs.writeFileSync(path.join(this.ledgerdir, ledgerName), chunk, 'utf8')
                    this.ledgers.push(ledgerName)
                }
                const lastBlock = blocks[blocks.length - 1]
                this.length = blocks.length
                this.config = {
                    breakpiece: this.breakpiece,
                    lastBlock,
                    length: this.length
                }
            }

            fs.writeFileSync(path.join(this.ledgerdir, 'config.json'), JSON.stringify(this.config, null, 4), 'utf8')
            return true
        } catch (e) {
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
