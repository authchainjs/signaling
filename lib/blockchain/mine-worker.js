/**
 * Worker Thread for Non-Blocking Blockchain Block Mining
 * @license The MIT License (MIT)
 */

const { parentPort, workerData } = require('node:worker_threads')
const SHA256 = require('../sha256/')

const { index, previousHash, data, level, minEpochMs } = workerData
const indexStr = String(index).padStart(13, '0')
const levelStr = String(level).padStart(2, '0')
const difficulty = Math.max(0, Number(levelStr))
const prefix = '0'.repeat(difficulty)

const now = Date.now()
let currentMs = minEpochMs > now ? minEpochMs : now
let timestamp = new Date(currentMs).toISOString()

const dataJson = JSON.stringify(data)
const maxTimestampAdvances = 1000
let found = null

for (let tsAdvance = 0; tsAdvance <= maxTimestampAdvances; tsAdvance += 1) {
    for (let nonceNum = 0; nonceNum <= 99999; nonceNum += 1) {
        const nonce = String(nonceNum).padStart(5, '0')
        const hash = SHA256.hash(indexStr + previousHash + dataJson + timestamp + nonce)
        if (hash.startsWith(prefix)) {
            found = {
                index: indexStr,
                previousHash,
                timestamp,
                level: levelStr,
                nonce,
                hash
            }
            break
        }
    }
    if (found) {
        break
    }
    currentMs += 1
    timestamp = new Date(currentMs).toISOString()
}

if (!found) {
    throw new Error(`Failed to mine block at difficulty ${difficulty}`)
}

parentPort.postMessage(found)
