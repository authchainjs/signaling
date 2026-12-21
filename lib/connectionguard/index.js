/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

class ConnectionGuard {
    constructor(baseorigin, expires = 900000, options = {}) {
        this.alloweds = {}
        this.denyeds = {}
        this.blokedips = {}
        this.expires = expires
        this.trustProxy = options.trustProxy !== undefined
            ? Boolean(options.trustProxy)
            : (process.env.TRUST_PROXY === 'true')

        if (baseorigin && typeof baseorigin === 'string') {
            for (const origin of baseorigin.split(',')) {
                const trimmed = origin.trim()
                if (trimmed) {
                    this.alloweds[trimmed] = true
                }
            }
        }
    }

    hasOriginRestrictions() {
        const configuredOrigins = Object.keys(this.alloweds)
        return configuredOrigins.length > 0 && !this.alloweds['*']
    }

    getClientIp(req) {
        if (!req) {
            return null
        }
        const headers = req.headers || {}
        if (this.trustProxy) {
            const forwarded = headers['x-forwarded-for']
                ? String(headers['x-forwarded-for']).split(',')[0].trim()
                : null
            if (headers['x-real-ip']) {
                return String(headers['x-real-ip']).trim()
            }
            if (forwarded) {
                return forwarded
            }
        }
        return (req.socket && req.socket.remoteAddress) || null
    }

    isAllowed(target) {
        if (target && this.denyeds[target]) {
            return false
        }
        if (!this.hasOriginRestrictions()) {
            return true
        }
        return Boolean(target && this.alloweds[target])
    }

    addOrigin(target) {
        if (target) {
            this.alloweds[target] = true
        }
    }

    denyOrigin(target) {
        if (target) {
            this.denyeds[target] = true
        }
    }

    blockIP(ip, expire = false) {
        if (!ip) {
            return
        }
        const exp = expire ? expire : this.expires
        const prev = this.blokedips[ip]
        if (prev && prev.timer) {
            clearTimeout(prev.timer)
        }
        const expiresAt = Date.now() + exp
        const timer = setTimeout(() => {
            const current = this.blokedips[ip]
            if (current && current.expiresAt <= Date.now()) {
                delete this.blokedips[ip]
            }
        }, exp)
        if (typeof timer.unref === 'function') {
            timer.unref()
        }
        this.blokedips[ip] = { exp, expiresAt, timer }
    }

    ipFinder(ip) {
        const entry = ip ? this.blokedips[ip] : null
        if (!entry) {
            return false
        }
        if (Date.now() >= entry.expiresAt) {
            if (entry.timer) {
                clearTimeout(entry.timer)
            }
            delete this.blokedips[ip]
            return false
        }
        return entry.exp
    }

    verify(info, guard, token, cb, authChallenge = null) {
        try {
            const socketRequest = info.req
            const socketHeaders = socketRequest.headers || {}
            const socketOrigin = info.origin || socketHeaders.origin || null
            const socketIP = guard.getClientIp(socketRequest)

            if (guard.ipFinder(socketIP)) {
                cb(false, 429, 'Too Many Requests')
                return
            }

            const claimedPeerHeader = String(socketHeaders['x-authchain-node'] || '').trim()
            const hasPeerHint = /^[0-9a-f]{64}$/i.test(claimedPeerHeader)

            if (socketOrigin) {
                if (!guard.isAllowed(socketOrigin)) {
                    cb(false, 401, 'Unauthorized')
                    return
                }
            } else if (guard.hasOriginRestrictions()) {
                if (!hasPeerHint) {
                    cb(false, 401, 'Unauthorized')
                    return
                }
                // Non-browser upgrade claiming peer intent under restricted Origin policy:
                // mark socket so it can ONLY run the cryptographic peer handshake before timeout.
                socketRequest._requirePeerAuth = true
                socketRequest._claimedPeerNodeId = claimedPeerHeader.toLowerCase()
            } else if (hasPeerHint) {
                socketRequest._claimedPeerNodeId = claimedPeerHeader.toLowerCase()
            }

            const authHeader = String(socketHeaders.authorization || '')
            if (authHeader.startsWith('Bearer ') && authChallenge && typeof authChallenge.verifyToken === 'function') {
                const jwtIdentity = authChallenge.verifyToken(authHeader.slice(7).trim())
                if (!jwtIdentity) {
                    cb(false, 401, 'Unauthorized')
                    return
                }
                socketRequest._jwtIdentity = jwtIdentity
            }

            if (socketHeaders['sec-websocket-protocol']) {
                const parts = String(socketHeaders['sec-websocket-protocol']).replace(/\s+/g, '').split(',')
                if (parts[0] === 'bearer' && parts[1] && authChallenge && typeof authChallenge.verifyToken === 'function') {
                    const jwtIdentity = authChallenge.verifyToken(parts[1])
                    if (jwtIdentity) {
                        socketRequest._jwtIdentity = jwtIdentity
                        cb(true)
                        return
                    }
                    cb(false, 403, 'Forbidden')
                    return
                }
                const validToken = token.valid(parts[0], parts[1])
                if (validToken) {
                    token.allow(parts[0], true)
                    if (validToken.uuid && validToken.x && validToken.y) {
                        socketRequest._tokenAccessUuid = validToken.uuid
                        socketRequest._tokenAccessIdentity = { x: validToken.x, y: validToken.y }
                    }
                    cb(true)
                } else {
                    cb(false, 403, 'Forbidden')
                }
            } else {
                cb(true)
            }
        } catch (e) {
            cb(false, 401, 'Unauthorized')
        }
    }
}

module.exports = ConnectionGuard
