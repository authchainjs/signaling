/**
 * AuthChainJS Cryptographic Registration (PoW + Ownership Proof) & Challenge-Response Authenticator
 * @license The MIT License (MIT)
 */

const crypto = require('node:crypto')
const jwt = require('jsonwebtoken')
const WebCrypto = require('../webcrypto/')
const UTILS = require('../utils/')

const BASE64URL_43_RE = /^[A-Za-z0-9_-]{43}$/

const BASE64_OR_URL_RE = /^[A-Za-z0-9+/_-]+={0,2}$/

function decodeSignature(sigInput) {
    if (!sigInput || typeof sigInput !== 'string') {
        return null
    }
    const trimmed = sigInput.trim()
    // 128-char hex = 64-byte raw IEEE P1363 (r || s) ECDSA P-256 signature
    if (/^[0-9a-fA-F]{128}$/.test(trimmed)) {
        return new Uint8Array(Buffer.from(trimmed, 'hex'))
    }
    if (!BASE64_OR_URL_RE.test(trimmed) || trimmed.length > 256) {
        return null
    }
    // Base64url or Base64
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/')
    const padLen = (4 - (normalized.length % 4)) % 4
    const buf = Buffer.from(normalized + '='.repeat(padLen), 'base64')
    if (buf.length === 0) {
        return null
    }
    return new Uint8Array(buf)
}

// Convert ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363 (r || s) if needed
function derToP1363(derBytes) {
    if (!(derBytes instanceof Uint8Array) || derBytes.length === 0) {
        return null
    }
    if (derBytes.length === 64) {
        return derBytes
    }
    if (derBytes.length < 8 || derBytes[0] !== 0x30) {
        return null
    }
    let offset = 2
    let seqLen = derBytes[1]
    if (seqLen & 0x80) {
        const lenBytes = seqLen & 0x7f
        if (lenBytes === 0 || lenBytes > 2 || 2 + lenBytes >= derBytes.length) {
            return null
        }
        seqLen = 0
        for (let i = 0; i < lenBytes; i++) {
            seqLen = (seqLen << 8) | derBytes[2 + i]
        }
        offset = 2 + lenBytes
    }
    if (offset + seqLen !== derBytes.length || offset + 2 >= derBytes.length) {
        return null
    }
    if (derBytes[offset] !== 0x02) {
        return null
    }
    const rLen = derBytes[offset + 1]
    const rStart = offset + 2
    if (rLen === 0 || rLen > 33 || rStart + rLen + 2 > derBytes.length) {
        return null
    }
    const rBytes = derBytes.slice(rStart, rStart + rLen)

    const sTagOffset = rStart + rLen
    if (derBytes[sTagOffset] !== 0x02) {
        return null
    }
    const sLen = derBytes[sTagOffset + 1]
    const sStart = sTagOffset + 2
    if (sLen === 0 || sLen > 33 || sStart + sLen !== derBytes.length) {
        return null
    }
    const sBytes = derBytes.slice(sStart, sStart + sLen)

    const out = new Uint8Array(64)
    const rTrim = rBytes.length > 32 ? rBytes.slice(rBytes.length - 32) : rBytes
    const sTrim = sBytes.length > 32 ? sBytes.slice(sBytes.length - 32) : sBytes
    out.set(rTrim, 32 - rTrim.length)
    out.set(sTrim, 64 - sTrim.length)
    return out
}

class AuthChallengeManager {
    constructor(chain, jwtSecret = 'secret', options = {}) {
        this.chain = chain
        this.jwtSecret = jwtSecret
        this.challengeTtlMs = options.challengeTtlMs || 60000
        this.registerTtlMs = options.registerTtlMs || 120000
        this.registerPowDifficulty = Number.isInteger(options.registerPowDifficulty)
            ? options.registerPowDifficulty
            : 4
        this.registerRateLimitPerMin = Number.isInteger(options.registerRateLimitPerMin)
            ? options.registerRateLimitPerMin
            : 30
        this.maxTrackedIps = options.maxTrackedIps || 10000
        this.jwtExpiresIn = options.jwtExpiresIn || process.env.JWT_TTL || '1h'
        this.maxRevokedTokens = Number.isInteger(options.maxRevokedTokens) ? options.maxRevokedTokens : 50000

        this.challenges = new Map()
        this.registerChallenges = new Map()
        this.ipRegisterHits = new Map()
        this.revokedTokens = new Map()
    }

    _pruneRevokedTokens(now = Date.now()) {
        for (const [jti, expiresAtMs] of this.revokedTokens.entries()) {
            if (expiresAtMs <= now) {
                this.revokedTokens.delete(jti)
            }
        }
        if (this.revokedTokens.size >= this.maxRevokedTokens) {
            const oldest = this.revokedTokens.keys().next().value
            if (oldest) {
                this.revokedTokens.delete(oldest)
            }
        }
    }

    _pruneRateLimitMap(now = Date.now(), windowMs = 60000) {
        for (const [trackedIp, timestamps] of this.ipRegisterHits.entries()) {
            const recent = timestamps.filter(ts => now - ts < windowMs)
            if (recent.length === 0) {
                this.ipRegisterHits.delete(trackedIp)
            } else if (recent.length !== timestamps.length) {
                this.ipRegisterHits.set(trackedIp, recent)
            }
        }
    }

    checkRateLimit(ip) {
        if (!ip || this.registerRateLimitPerMin <= 0) {
            return true
        }
        const now = Date.now()
        const windowMs = 60000
        if (this.ipRegisterHits.size > this.maxTrackedIps) {
            this._pruneRateLimitMap(now, windowMs)
            if (this.ipRegisterHits.size > this.maxTrackedIps) {
                const oldestKey = this.ipRegisterHits.keys().next().value
                this.ipRegisterHits.delete(oldestKey)
            }
        }
        const hits = (this.ipRegisterHits.get(ip) || []).filter(ts => now - ts < windowMs)
        if (hits.length >= this.registerRateLimitPerMin) {
            this.ipRegisterHits.set(ip, hits)
            return false
        }
        hits.push(now)
        this.ipRegisterHits.set(ip, hits)
        return true
    }

    createRegistrationChallenge(ip = null) {
        if (!this.checkRateLimit(ip)) {
            const err = new Error('Too many registration requests, please try again later')
            err.statusCode = 429
            throw err
        }

        const challengeId = crypto.randomUUID()
        const salt = crypto.randomBytes(32).toString('hex')
        const difficulty = Math.max(0, Math.min(8, this.registerPowDifficulty))
        const expiresAt = Date.now() + this.registerTtlMs

        const record = {
            challengeId,
            salt,
            difficulty,
            expiresAt
        }

        this.registerChallenges.set(challengeId, record)
        const timer = setTimeout(() => {
            this.registerChallenges.delete(challengeId)
        }, this.registerTtlMs)
        if (typeof timer.unref === 'function') {
            timer.unref()
        }

        return record
    }

    async validatePublicKeyCoordinates(x, y) {
        if (!UTILS.isString(x) || !UTILS.isString(y) || !BASE64URL_43_RE.test(x) || !BASE64URL_43_RE.test(y)) {
            throw new Error('Invalid ECDSA P-256 coordinates: x and y must be 43-char base64url strings')
        }
        const jwk = {
            kty: 'EC',
            crv: 'P-256',
            key_ops: ['verify'],
            x,
            y
        }
        return WebCrypto.import(jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'], 'jwk')
    }

    async registerPublicKey({ x, y, challengeId, nonce, signature, ip = null }) {
        if (!this.checkRateLimit(ip)) {
            const err = new Error('Too many registration requests, please try again later')
            err.statusCode = 429
            throw err
        }

        const publicKey = await this.validatePublicKeyCoordinates(x, y)

        if (!challengeId || nonce === undefined || nonce === null || !signature) {
            const err = new Error('Registration requires challengeId, nonce (PoW) and signature (ownership proof)')
            err.statusCode = 400
            throw err
        }

        const regChallenge = this.registerChallenges.get(challengeId)
        if (!regChallenge) {
            const err = new Error('Registration challenge not found or already used')
            err.statusCode = 400
            throw err
        }
        // Single-use registration challenge
        this.registerChallenges.delete(challengeId)

        if (Date.now() > regChallenge.expiresAt) {
            const err = new Error('Registration challenge expired')
            err.statusCode = 400
            throw err
        }

        const proofPayload = `${regChallenge.salt}:${x}:${y}:${String(nonce)}`

        // 1. Verify client-side Proof-of-Work
        if (regChallenge.difficulty > 0) {
            const powHash = crypto.createHash('sha256').update(proofPayload, 'utf8').digest('hex')
            const requiredPrefix = '0'.repeat(regChallenge.difficulty)
            if (!powHash.startsWith(requiredPrefix)) {
                const err = new Error(`Invalid Proof-of-Work: hash must start with ${requiredPrefix}`)
                err.statusCode = 400
                throw err
            }
        }

        // 2. Verify ECDSA ownership signature over `${salt}:${x}:${y}:${nonce}`
        const rawSig = decodeSignature(signature)
        if (!rawSig) {
            const err = new Error('Malformed registration signature')
            err.statusCode = 400
            throw err
        }
        const sigBytes = derToP1363(rawSig)
        if (!sigBytes) {
            const err = new Error('Malformed registration signature')
            err.statusCode = 400
            throw err
        }
        const isOwned = await WebCrypto.ecdsa.verify(
            publicKey,
            sigBytes,
            UTILS.String2ArrayBuffer(proofPayload),
            'SHA-256'
        )
        if (!isOwned) {
            const err = new Error('Invalid ownership signature for the supplied public key')
            err.statusCode = 401
            throw err
        }

        const result = typeof this.chain.addBlockAsync === 'function'
            ? await this.chain.addBlockAsync([x, y])
            : this.chain.addBlock([x, y])
        if (!result) {
            throw new Error('Failed to mine public key block onto blockchain')
        }
        return {
            id: result.h,
            block: result.i,
            x,
            y,
            raw: result.raw,
            alreadyExists: Boolean(result.alreadyExists)
        }
    }

    lookupIdentity(query = {}) {
        let parsed = null
        if (query.id) {
            const idParts = String(query.id).split('.')
            if (idParts.length === 2 && BASE64URL_43_RE.test(idParts[0]) && BASE64URL_43_RE.test(idParts[1])) {
                parsed = this.chain.findByPublicKey(idParts[0], idParts[1])
            } else {
                parsed = this.chain.getBlockByHash(String(query.id))
            }
        } else if (query.block !== undefined && query.block !== null && query.block !== '') {
            const raw = this.chain.getBlockByIndex(Number(query.block))
            if (raw && raw.length === 258) {
                parsed = this.chain.parseBlock(raw)
            }
        } else if (query.x && query.y) {
            parsed = this.chain.findByPublicKey(String(query.x), String(query.y))
        }

        if (!parsed) {
            return null
        }

        return {
            // Identidade pública: coordenadas x.y, que não mudam quando a cadeia é reorganizada
            id: `${parsed.x}.${parsed.y}`,
            hash: parsed.hash,
            block: parsed.index,
            timestamp: parsed.timestamp,
            publicKey: {
                kty: 'EC',
                crv: 'P-256',
                x: parsed.x,
                y: parsed.y
            }
        }
    }

    createChallenge(query = {}) {
        const identity = this.lookupIdentity(query)
        if (!identity) {
            return null
        }

        const challengeId = crypto.randomUUID()
        const nonce = crypto.randomBytes(32).toString('hex')
        const issuedAt = new Date().toISOString()
        const expiresAt = Date.now() + this.challengeTtlMs
        const challenge = `authchainjs:${identity.id}:${nonce}:${issuedAt}`

        const record = {
            challengeId,
            challenge,
            id: identity.id,
            block: identity.block,
            publicKey: identity.publicKey,
            expiresAt
        }

        this.challenges.set(challengeId, record)
        const timer = setTimeout(() => {
            this.challenges.delete(challengeId)
        }, this.challengeTtlMs)
        if (typeof timer.unref === 'function') {
            timer.unref()
        }

        return record
    }

    async verifyChallenge(challengeId, signature) {
        if (!challengeId || !signature) {
            return { authenticated: false, error: 'Missing challengeId or signature' }
        }

        const record = this.challenges.get(challengeId)
        if (!record) {
            return { authenticated: false, error: 'Challenge not found or already used' }
        }
        this.challenges.delete(challengeId)

        if (Date.now() > record.expiresAt) {
            return { authenticated: false, error: 'Challenge expired' }
        }

        const rawSig = decodeSignature(signature)
        if (!rawSig) {
            return { authenticated: false, error: 'Malformed signature encoding' }
        }

        const sigBytes = derToP1363(rawSig)
        if (!sigBytes) {
            return { authenticated: false, error: 'Malformed signature encoding' }
        }
        const publicKey = await WebCrypto.import(
            {
                kty: 'EC',
                crv: 'P-256',
                key_ops: ['verify'],
                x: record.publicKey.x,
                y: record.publicKey.y
            },
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify'],
            'jwk'
        )

        const challengeBytes = UTILS.String2ArrayBuffer(record.challenge)
        const isValid = await WebCrypto.ecdsa.verify(publicKey, sigBytes, challengeBytes, 'SHA-256')
        if (!isValid) {
            return { authenticated: false, error: 'Invalid cryptographic signature' }
        }

        const jti = crypto.randomUUID()
        const token = jwt.sign(
            {
                jti,
                sub: AuthChallengeManager.subFromPublicKey(record.publicKey.x, record.publicKey.y),
                block: record.block,
                x: record.publicKey.x,
                y: record.publicKey.y
            },
            this.jwtSecret,
            { expiresIn: this.jwtExpiresIn }
        )

        return {
            authenticated: true,
            id: record.id,
            block: record.block,
            publicKey: record.publicKey,
            token,
            expiresIn: this.jwtExpiresIn
        }
    }

    async verifyIdentitySignature(id, payloadText, signature) {
        const identity = this.lookupIdentity({ id })
        if (!identity) {
            return { valid: false, statusCode: 404, error: 'Identity not found on blockchain' }
        }
        const rawSig = decodeSignature(signature)
        if (!rawSig) {
            return { valid: false, statusCode: 400, error: 'Malformed signature encoding' }
        }
        const sigBytes = derToP1363(rawSig)
        if (!sigBytes) {
            return { valid: false, statusCode: 400, error: 'Malformed signature encoding' }
        }
        const publicKey = await WebCrypto.import(
            {
                kty: 'EC',
                crv: 'P-256',
                key_ops: ['verify'],
                x: identity.publicKey.x,
                y: identity.publicKey.y
            },
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify'],
            'jwk'
        )
        const isValid = await WebCrypto.ecdsa.verify(
            publicKey,
            sigBytes,
            UTILS.String2ArrayBuffer(String(payloadText)),
            'SHA-256'
        )
        if (!isValid) {
            return { valid: false, statusCode: 401, error: 'Invalid ECDSA signature' }
        }
        return { valid: true, identity }
    }

    revokeToken(token) {
        if (!token || typeof token !== 'string') {
            return { revoked: false, error: 'Missing JWT token' }
        }
        try {
            const decoded = jwt.verify(token, this.jwtSecret)
            if (!decoded || !decoded.sub) {
                return { revoked: false, error: 'Invalid JWT token' }
            }
            const jti = decoded.jti || crypto.createHash('sha256').update(token, 'utf8').digest('hex')
            const expiresAtMs = decoded.exp ? decoded.exp * 1000 : (Date.now() + 3600000)
            if (this.revokedTokens.size >= this.maxRevokedTokens) {
                this._pruneRevokedTokens()
            }
            this.revokedTokens.set(jti, expiresAtMs)
            return {
                revoked: true,
                id: decoded.sub,
                jti
            }
        } catch (_) {
            return { revoked: false, error: 'Invalid or expired JWT token' }
        }
    }

    verifyToken(token) {
        if (!token || typeof token !== 'string') {
            return null
        }
        try {
            const decoded = jwt.verify(token, this.jwtSecret)
            if (!decoded || !decoded.sub) {
                return null
            }
            const jti = decoded.jti || crypto.createHash('sha256').update(token, 'utf8').digest('hex')
            const revokedUntil = this.revokedTokens.get(jti)
            if (revokedUntil !== undefined) {
                if (revokedUntil > Date.now()) {
                    return null
                }
                this.revokedTokens.delete(jti)
            }
            const coords = AuthChallengeManager.publicKeyFromSub(decoded.sub)
            if (!coords) {
                return null
            }
            const identity = this.lookupIdentity({ x: coords.x, y: coords.y })
            if (!identity) {
                return null
            }
            return identity
        } catch (_) {
            return null
        }
    }
}

// O sub do JWT usa as coordenadas da chave pública, que não mudam quando a cadeia é reorganizada.
// Base64url não contém '.', então o separador é seguro.
AuthChallengeManager.subFromPublicKey = (x, y) => `${x}.${y}`
AuthChallengeManager.publicKeyFromSub = (sub) => {
    if (typeof sub !== 'string') return null
    const parts = sub.split('.')
    if (parts.length !== 2) return null
    const [x, y] = parts
    if (!BASE64URL_43_RE.test(x) || !BASE64URL_43_RE.test(y)) return null
    return { x, y }
}
AuthChallengeManager.decodeSignature = decodeSignature
AuthChallengeManager.derToP1363 = derToP1363

module.exports = AuthChallengeManager
