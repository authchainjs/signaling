/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

const path = require('node:path')
const { Worker } = require('node:worker_threads')
const BlockStore = require('../blockstore/')
const UTILS = require('../utils/')
const SHA256 = require('../sha256/')


/**
 * GenesisBlock
 * @type {String} - 242 chars
 */
const GenesisBlock = '0000000000000816534932c2b7154836da6afc367695e6337db8a921823784c14378abed4f7d7AuthChainJS Genesis Block [By Subversivo58 - https://subversivo58.github.io]1970-01-01T00:00:00Z020082700f58b7038feb67f4420d93bf87f6347ccacfe7d36bc0f75532d3166c04dd798'

const BASE64URL_43_RE = /^[A-Za-z0-9_-]{43}$/
const ISO_TS_24_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const HEX_64_RE = /^[0-9a-f]{64}$/

const DateAdjust = function (minEpochMs = 0) {
    const now = Date.now()
    const target = minEpochMs > now ? minEpochMs : now
    return new Date(target).toISOString()
}

const parseRawBlock = (rawBlock) => {
    if (!UTILS.isString(rawBlock) || rawBlock.length !== 258) {
        return null
    }
    const index = rawBlock.slice(0, 13)
    const previousHash = rawBlock.slice(13, 77)
    const x = rawBlock.slice(77, 120)
    const y = rawBlock.slice(120, 163)
    const timestamp = rawBlock.slice(163, 187)
    const level = rawBlock.slice(187, 189)
    const nonce = rawBlock.slice(189, 194)
    const hash = rawBlock.slice(-64)

    return {
        index,
        indexNum: Number(index),
        previousHash,
        x,
        y,
        data: [x, y],
        timestamp,
        level,
        nonce,
        hash,
        raw: rawBlock
    }
}

const getLastMeta = (last) => {
    if (last === GenesisBlock || (UTILS.isString(last) && last.startsWith('0000000000000') && last.length === GenesisBlock.length)) {
        return {
            indexNum: 0,
            hash: GenesisBlock.slice(-64),
            level: GenesisBlock.slice(-71, -69),
            timestamp: '1970-01-01T00:00:00.000Z'
        }
    }
    const parsed = parseRawBlock(last)
    if (!parsed) {
        return null
    }
    return {
        indexNum: parsed.indexNum,
        hash: parsed.hash,
        level: parsed.level,
        timestamp: parsed.timestamp
    }
}

// Validate a 258-byte RAW block against its predecessor block
const BlockValidator = (block, last) => {
    const parsed = parseRawBlock(block)
    const lastMeta = getLastMeta(last)
    if (!parsed || !lastMeta) {
        return false
    }

    if (
        !Number.isInteger(parsed.indexNum) ||
        !HEX_64_RE.test(parsed.previousHash) ||
        !HEX_64_RE.test(parsed.hash) ||
        !BASE64URL_43_RE.test(parsed.x) ||
        !BASE64URL_43_RE.test(parsed.y) ||
        !ISO_TS_24_RE.test(parsed.timestamp) ||
        !/^\d{2}$/.test(parsed.level) ||
        !/^\d{5}$/.test(parsed.nonce)
    ) {
        return false
    }

    const parsedTs = Date.parse(parsed.timestamp)
    const lastTs = Date.parse(lastMeta.timestamp)
    if (!Number.isFinite(parsedTs) || !Number.isFinite(lastTs) || parsedTs < lastTs) {
        return false
    }

    try {
        const expectedHash = SHA256.hash(
            parsed.index +
            parsed.previousHash +
            JSON.stringify(parsed.data) +
            parsed.timestamp +
            parsed.nonce
        )
        const difficulty = Math.max(0, Number(parsed.level))
        const prefix = '0'.repeat(difficulty)

        if (
            parsed.indexNum !== lastMeta.indexNum + 1 ||
            expectedHash !== parsed.hash ||
            !parsed.hash.startsWith(prefix) ||
            parsed.previousHash !== lastMeta.hash ||
            parsed.level !== lastMeta.level
        ) {
            return false
        }
        return block
    } catch (e) {
        return false
    }
}

class Block {
    constructor(i, p, d, l = 2, minEpochMs = 0) {
        this.index = String(i).padStart(13, '0')
        this.previousHash = p
        this.data = d
        this.timestamp = DateAdjust(minEpochMs)
        this.level = String(l).padStart(2, '0')
        this.nonce = String(0).padStart(5, '0')
        this.mine()
    }

    generateHash() {
        return SHA256.hash(this.index + this.previousHash + JSON.stringify(this.data) + this.timestamp + this.nonce)
    }

    mine() {
        const difficulty = Math.max(0, Number(this.level))
        const prefix = '0'.repeat(difficulty)
        const maxTimestampAdvances = 1000
        let tsAdvance = 0

        while (tsAdvance <= maxTimestampAdvances) {
            for (let nonceNum = 0; nonceNum <= 99999; nonceNum += 1) {
                this.nonce = String(nonceNum).padStart(5, '0')
                this.hash = this.generateHash()
                if (this.hash.startsWith(prefix)) {
                    return
                }
            }
            tsAdvance += 1
            const nextMs = Date.parse(this.timestamp) + 1
            this.timestamp = new Date(nextMs).toISOString()
        }

        throw new Error(`Failed to mine block at difficulty ${difficulty}`)
    }
}

class Blockchain {
    constructor(firstStart, level, storageProvider) {
        this.level = level
        this.genesis = GenesisBlock
        this.provider = storageProvider
        this.ledgers = []
        this.isfirst = firstStart

        this.hashIndex = new Map()
        this.keyIndex = new Map()
        this._writeChain = Promise.resolve()
        this._rebuildIndexes()
    }

    _rebuildIndexes() {
        this.hashIndex.clear()
        this.keyIndex.clear()
        const all = this.provider.getAllBlocks()
        for (const raw of all) {
            this._indexBlock(raw)
        }
        this.isfirst = all.length === 0
    }

    _indexBlock(raw) {
        const parsed = parseRawBlock(raw)
        if (!parsed) {
            return false
        }
        const keyId = `${parsed.x}:${parsed.y}`
        if (this.keyIndex.has(keyId)) {
            return false
        }
        this.hashIndex.set(parsed.hash, parsed)
        this.keyIndex.set(keyId, parsed)
        return true
    }

    getLength() {
        return this.provider.length
    }

    getLastBlock() {
        if (!this.isfirst) {
            const stored = this.provider.getLastBlock()
            if (stored) {
                return stored
            }
        }
        return this.genesis
    }

    getLastBlockHash() {
        const last = this.getLastBlock()
        return last.slice(-64)
    }

    getAllBlocks() {
        return this.provider.getAllBlocks()
    }

    getBlocksSlice(fromIndex = 1, limit = 1000) {
        if (typeof this.provider.getBlocksRange === 'function') {
            return this.provider.getBlocksRange(fromIndex, limit)
        }
        const all = this.getAllBlocks()
        const start = Math.max(0, (Number(fromIndex) || 1) - 1)
        return all.slice(start, start + limit)
    }

    getAllParsedBlocks() {
        return this.getAllBlocks().map(parseRawBlock).filter(Boolean)
    }

    async getParsedBlocksSlice(fromIndex = 1, limit = 100) {
        const blocks = typeof this.provider.getBlocksRangeAsync === 'function'
            ? await this.provider.getBlocksRangeAsync(fromIndex, limit)
            : this.getBlocksSlice(fromIndex, limit)
        return blocks.map(parseRawBlock).filter(Boolean)
    }

    getChain(streamOrCallback) {
        this.provider.getChain(streamOrCallback)
    }

    getBlockByIndex(index) {
        if (Number(index) === 0) {
            return GenesisBlock
        }
        return this.provider.getBlockSync(index)
    }

    getBlockByHash(hash) {
        if (!hash) {
            return null
        }
        return this.hashIndex.get(hash) || null
    }

    findByPublicKey(x, y) {
        if (!x || !y) {
            return null
        }
        return this.keyIndex.get(`${x}:${y}`) || null
    }

    parseBlock(raw) {
        return parseRawBlock(raw)
    }

    checkChain(blocksToValidate) {
        if (!Array.isArray(blocksToValidate)) {
            return false
        }
        let previous = this.genesis
        // Cada combinação de coordenadas X/Y só pode aparecer uma vez na cadeia inteira
        const seenKeys = new Set()
        for (const raw of blocksToValidate) {
            if (!BlockValidator(raw, previous)) {
                return false
            }
            const parsed = parseRawBlock(raw)
            if (!parsed) {
                return false
            }
            const keyId = `${parsed.x}:${parsed.y}`
            if (seenKeys.has(keyId)) {
                return false
            }
            seenKeys.add(keyId)
            previous = raw
        }
        return true
    }

    replaceChain(newBlocks, allowEqualTieBreak = false) {
        if (!Array.isArray(newBlocks) || newBlocks.length === 0) {
            return false
        }
        const currentLen = this.getLength()
        const incomingLastHash = newBlocks[newBlocks.length - 1].slice(-64)
        const localLastHash = this.getLastBlockHash()

        const isLonger = newBlocks.length > currentLen
        const isTieWin = allowEqualTieBreak && newBlocks.length === currentLen && incomingLastHash < localLastHash

        if (!isLonger && !isTieWin) {
            return false
        }
        if (!this.checkChain(newBlocks)) {
            return false
        }

        if (this.provider.replaceAllBlocks(newBlocks)) {
            this._rebuildIndexes()
            return true
        }
        return false
    }

    addBlock(data) {
        if (
            UTILS.isArray(data) &&
            data.length === 2 &&
            UTILS.isString(data[0]) &&
            UTILS.isString(data[1]) &&
            BASE64URL_43_RE.test(data[0]) &&
            BASE64URL_43_RE.test(data[1])
        ) {
            const existing = this.findByPublicKey(data[0], data[1])
            if (existing) {
                return {
                    i: existing.index,
                    h: existing.hash,
                    raw: existing.raw,
                    alreadyExists: true
                }
            }

            let previousHash = GenesisBlock.slice(-64)
            let targetIndex = 1
            let minEpochMs = 0

            if (!this.isfirst) {
                const lastBlock = this.getLastBlock()
                previousHash = lastBlock.slice(-64)
                targetIndex = Number(lastBlock.slice(0, 13)) + 1
                const lastParsed = parseRawBlock(lastBlock)
                if (lastParsed) {
                    const lastTs = Date.parse(lastParsed.timestamp)
                    if (Number.isFinite(lastTs)) {
                        minEpochMs = lastTs
                    }
                }
            } else {
                this.isfirst = false
            }

            const block = new Block(targetIndex, previousHash, data, this.level, minEpochMs)
            const normalizeTS = block.timestamp.slice(0, 24).padEnd(24, '0')
            const rawBlock = `${block.index}${block.previousHash}${data[0]}${data[1]}${normalizeTS}${block.level}${block.nonce}${block.hash}`

            if (this.provider.addBlock(rawBlock)) {
                this._indexBlock(rawBlock)
                return {
                    i: block.index,
                    h: block.hash,
                    raw: rawBlock
                }
            }
            return false
        } else if (UTILS.isString(data) && data.length === 258) {
            const parsed = parseRawBlock(data)
            if (
                !parsed ||
                this.hashIndex.has(parsed.hash) ||
                this.findByPublicKey(parsed.x, parsed.y)
            ) {
                return false
            }
            const isValid = BlockValidator(data, this.getLastBlock())
            if (isValid && this.provider.addBlock(isValid)) {
                this.isfirst = false
                this._indexBlock(isValid)
                return {
                    i: isValid.slice(0, 13),
                    h: isValid.slice(-64),
                    raw: isValid
                }
            }
            return false
        }
        return false
    }

    _mineInWorker(index, previousHash, data, level, minEpochMs) {
        return new Promise((resolve, reject) => {
            const worker = new Worker(path.join(__dirname, 'mine-worker.js'), {
                workerData: { index, previousHash, data, level, minEpochMs }
            })
            worker.once('message', resolve)
            worker.once('error', reject)
            worker.once('exit', code => {
                if (code !== 0) {
                    reject(new Error(`Mine worker exited with code ${code}`))
                }
            })
        })
    }

    addBlockAsync(data) {
        const run = this._writeChain.then(async () => {
            if (
                UTILS.isArray(data) &&
                data.length === 2 &&
                UTILS.isString(data[0]) &&
                UTILS.isString(data[1]) &&
                BASE64URL_43_RE.test(data[0]) &&
                BASE64URL_43_RE.test(data[1])
            ) {
                const existing = this.findByPublicKey(data[0], data[1])
                if (existing) {
                    return {
                        i: existing.index,
                        h: existing.hash,
                        raw: existing.raw,
                        alreadyExists: true
                    }
                }

                let previousHash = GenesisBlock.slice(-64)
                let targetIndex = 1
                let minEpochMs = 0

                if (!this.isfirst) {
                    const lastBlock = this.getLastBlock()
                    previousHash = lastBlock.slice(-64)
                    targetIndex = Number(lastBlock.slice(0, 13)) + 1
                    const lastParsed = parseRawBlock(lastBlock)
                    if (lastParsed) {
                        const lastTs = Date.parse(lastParsed.timestamp)
                        if (Number.isFinite(lastTs)) {
                            minEpochMs = lastTs
                        }
                    }
                }

                const mined = await this._mineInWorker(targetIndex, previousHash, data, this.level, minEpochMs)
                const normalizeTS = mined.timestamp.slice(0, 24).padEnd(24, '0')
                const rawBlock = `${mined.index}${mined.previousHash}${data[0]}${data[1]}${normalizeTS}${mined.level}${mined.nonce}${mined.hash}`

                const ok = typeof this.provider.addBlockAsync === 'function'
                    ? await this.provider.addBlockAsync(rawBlock)
                    : this.provider.addBlock(rawBlock)
                if (ok) {
                    this.isfirst = false
                    this._indexBlock(rawBlock)
                    return {
                        i: mined.index,
                        h: mined.hash,
                        raw: rawBlock
                    }
                }
                return false
            }
            return this.addBlock(data)
        })
        this._writeChain = run.catch(() => {})
        return run
    }
}

const HandlerDefinitionOnStartup = function (config = {}) {
    const settings = UTILS.Extend({}, {
        path: (process.env.DATA_DIR || './data').replace(/\/+$/, '') + '/files/ledger/',
        level: 2,
        breakpiece: 100000
    }, config)

    let isFirstStartup = true
    if (BlockStore.BlockLength(settings.path) !== 0) {
        isFirstStartup = false
    }

    return new Blockchain(isFirstStartup, settings.level, new BlockStore(settings.path, {
        genesishash: GenesisBlock.slice(-64),
        breakpiece: settings.breakpiece
    }))
}

HandlerDefinitionOnStartup.BlockValidator = BlockValidator
HandlerDefinitionOnStartup.GenesisBlock = GenesisBlock
HandlerDefinitionOnStartup.parseRawBlock = parseRawBlock
HandlerDefinitionOnStartup.BASE64URL_43_RE = BASE64URL_43_RE

module.exports = HandlerDefinitionOnStartup
