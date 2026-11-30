/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const crypto = require('node:crypto')

class SHA256 {
    static hash(msg, options = {}) {
        const opt = Object.assign({
            msgFormat: 'string',
            outFormat: 'hex'
        }, options)

        let input
        if (opt.msgFormat === 'hex-bytes') {
            const clean = String(msg).replace(/\s+/g, '')
            input = Buffer.from(clean, 'hex')
        } else {
            input = Buffer.from(String(msg), 'utf8')
        }

        const hex = crypto.createHash('sha256').update(input).digest('hex')
        if (opt.outFormat === 'hex-w') {
            return hex.match(/.{8}/g).join(' ')
        }
        return hex
    }
}

module.exports = SHA256
