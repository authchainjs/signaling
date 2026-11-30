/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const BlockStore = require('../blockstore/')
const UTILS = require('../utils/')
const SHA256 = require('../sha256/')

/**
 * GenesisBlock
 * @type {String} - 242 chars
 */
const GenesisBlock = '0000000000000816534932c2b7154836da6afc367695e6337db8a921823784c14378abed4f7d7AuthChainJS Genesis Block [By Subversivo58 - https://subversivo58.github.io]1970-01-01T00:00:00Z020082700f58b7038feb67f4420d93bf87f6347ccacfe7d36bc0f75532d3166c04dd798'

const DateAdjust = function () {
    return new Date().toISOString()
}

const parseRawBlock = (rawBlock) => {
    if (!UTILS.isString(rawBlock) || rawBlock.length !== 258) {
        return null
    }
    return {
        index: rawBlock.substr(0, 13),
        indexNum: Number(rawBlock.substr(0, 13)),
        previousHash: rawBlock.substr(13, 64),
        x: rawBlock.substr(77, 43),
        y: rawBlock.substr(120, 43),
        data: [
            rawBlock.substr(77, 43),
            rawBlock.substr(120, 43)
        ],
        timestamp: rawBlock.substr(163, 24),
        level: rawBlock.substr(187, 2),
        nonce: rawBlock.substr(189, 5),
        hash: rawBlock.substr(-64, 64),
        raw: rawBlock
    }
}

const getLastMeta = (last) => {
    if (last === GenesisBlock || (UTILS.isString(last) && last.startsWith('0000000000000') && last.length === GenesisBlock.length)) {
        return {
            indexNum: 0,
            hash: GenesisBlock.substr(-64, 64),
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
            parsed.level !== lastMeta.level ||
            parsed.timestamp < lastMeta.timestamp
        ) {
            return false
        }
        return block
    } catch (e) {
        return false
    }
}

class Block {
    constructor(i, p, d, l = 2) {
        this.index = String(i).padStart(13, '0')
        this.previousHash = p
        this.data = d
        this.timestamp = DateAdjust()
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
        let nonceNum = 0
        this.hash = this.generateHash()

        while (!this.hash.startsWith(prefix) && nonceNum < 99999) {
            nonceNum += 1
            this.nonce = String(nonceNum).padStart(5, '0')
            this.hash = this.generateHash()
        }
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
            return
        }
        this.hashIndex.set(parsed.hash, parsed)
        this.keyIndex.set(`${parsed.x}:${parsed.y}`, parsed)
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
        return last.substr(-64, 64)
    }

    getAllBlocks() {
        return this.provider.getAllBlocks()
    }

    getAllParsedBlocks() {
        return this.getAllBlocks().map(parseRawBlock).filter(Boolean)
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
        for (const raw of blocksToValidate) {
            if (!BlockValidator(raw, previous)) {
                return false
            }
            previous = raw
        }
        return true
    }

    replaceChain(newBlocks, allowEqualTieBreak = false) {
        if (!Array.isArray(newBlocks) || newBlocks.length === 0) {
            return false
        }
        const currentLen = this.getLength()
        const incomingLastHash = newBlocks[newBlocks.length - 1].substr(-64, 64)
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
            data[0].length === 43 &&
            data[1].length === 43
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

            let previousHash = GenesisBlock.substr(-64, 64)
            let targetIndex = 1

            if (!this.isfirst) {
                const lastBlock = this.getLastBlock()
                previousHash = lastBlock.substr(-64, 64)
                targetIndex = Number(lastBlock.substr(0, 13)) + 1
            } else {
                this.isfirst = false
            }

            const block = new Block(targetIndex, previousHash, data, this.level)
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
            if (parsed && this.hashIndex.has(parsed.hash)) {
                return false
            }
            const isValid = BlockValidator(data, this.getLastBlock())
            if (isValid && this.provider.addBlock(isValid)) {
                this.isfirst = false
                this._indexBlock(isValid)
                return {
                    i: isValid.substr(0, 13),
                    h: isValid.substr(-64, 64),
                    raw: isValid
                }
            }
            return false
        }
        return false
    }
}

const HandlerDefinitionOnStartup = function (config = {}) {
    const settings = UTILS.Extend({}, {
        path: './files/ledger/',
        level: 2,
        breakpiece: 100000
    }, config)

    let isFirstStartup = true
    if (BlockStore.BlockLength(settings.path) !== 0) {
        isFirstStartup = false
    }

    return new Blockchain(isFirstStartup, settings.level, new BlockStore(settings.path, {
        genesishash: GenesisBlock.substr(-64, 64),
        breakpiece: settings.breakpiece
    }))
}

HandlerDefinitionOnStartup.BlockValidator = BlockValidator
HandlerDefinitionOnStartup.GenesisBlock = GenesisBlock
HandlerDefinitionOnStartup.parseRawBlock = parseRawBlock

module.exports = HandlerDefinitionOnStartup
