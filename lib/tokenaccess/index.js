/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

const crypto = require('crypto')
const jwt = require('jsonwebtoken')

class WebSocketTokenAccess {
    constructor(secret, expires = 5000) {
        this.secret = secret
        this.expires = expires // ms
        this.tokens = {}
        this.allows = {}
    }

    generate(identity) {
        // O ticket é um UUID aleatório. A identidade viaja apenas como coordenadas x e y.
        const uuid = crypto.randomUUID()
        const token = jwt.sign({ uuid, x: identity.x, y: identity.y }, this.secret, { expiresIn: `${this.expires}ms` })
        if (this.tokens[uuid] && this.tokens[uuid].timer) {
            clearTimeout(this.tokens[uuid].timer)
        }
        const timer = setTimeout(() => {
            delete this.tokens[uuid]
        }, this.expires)
        if (typeof timer.unref === 'function') {
            timer.unref()
        }
        this.tokens[uuid] = { token, timer }
        return {
            token: token,
            uuid: uuid
        }
    }

    valid(uuid, token) {
        try {
            const entry = this.tokens[uuid]
            if (!uuid || !token || !entry || entry.token !== token) {
                return false
            }
            const verified = jwt.verify(token, this.secret)
            clearTimeout(entry.timer)
            delete this.tokens[uuid]
            return verified
        } catch (e) {
            return false
        }
    }

    allow(uuidOrAuth, save = false) {
        const uuid = (uuidOrAuth && typeof uuidOrAuth === 'object') ? uuidOrAuth.uuid : uuidOrAuth
        if (!uuid) {
            return false
        }
        if (save) {
            if (this.allows[uuid] && this.allows[uuid].timer) {
                clearTimeout(this.allows[uuid].timer)
            }
            const timer = setTimeout(() => {
                delete this.allows[uuid]
            }, this.expires)
            if (typeof timer.unref === 'function') {
                timer.unref()
            }
            this.allows[uuid] = { timer }
            return true
        }
        if (this.allows[uuid]) {
            clearTimeout(this.allows[uuid].timer)
            delete this.allows[uuid]
            return true
        }
        return false
    }
}

module.exports = WebSocketTokenAccess
