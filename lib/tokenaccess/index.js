/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const jwt = require('jsonwebtoken')

class WebSocketTokenAccess {
    constructor(secret, expires = 500) {
        this.secret = secret
        this.expires = expires // ms
        this.tokens = {}
        this.allows = {}
    }

    generate(uuid) {
        const token = jwt.sign({ uuid }, this.secret, { expiresIn: `${this.expires}ms` })
        this.tokens[uuid] = token
        const timer = setTimeout(() => {
            delete this.tokens[uuid]
        }, this.expires)
        if (typeof timer.unref === 'function') {
            timer.unref()
        }
        return {
            token: token,
            uuid: uuid
        }
    }

    valid(uuid, token) {
        try {
            if (!uuid || !token || this.tokens[uuid] !== token) {
                return false
            }
            return jwt.verify(token, this.secret)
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
            this.allows[uuid] = true
            return true
        }
        if (this.allows[uuid]) {
            delete this.allows[uuid]
            return true
        }
        return false
    }
}

module.exports = WebSocketTokenAccess
