/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

const crypto = require('node:crypto')
const EventEmitter = require('node:events')
const UTILS = require('../utils/')
const Store = require('../store/')
const BlockchainFactory = require('../blockchain/')
const WebCrypto = require('../webcrypto/')

const SECURITY_DIR = (process.env.DATA_DIR || './data').replace(/\/+$/, '') + '/security/'

const Storage = new Store({
    path: SECURITY_DIR,
    fileName: 'credential',
    defaults: {}
})

/**
 * Compute the stable node key identifier from an ECDSA public key.
 *
 * @param {string} x - Base64url-encoded X coordinate of the public key.
 * @param {string} y - Base64url-encoded Y coordinate of the public key.
 * @returns {string} The SHA-256 hexadecimal node key identifier.
 */
function computeNodeKeyId(x, y) {
    return crypto
        .createHash('sha256')
        .update(`authchainjs:node:v1:${String(x)}:${String(y)}`, 'utf8')
        .digest('hex')
}

/**
 * Retrieve the credential encryption secret from the environment.
 *
 * @returns {string} The configured credential encryption secret.
 * @throws {Error} If CREDENTIAL_SECRET is missing or empty.
 */
function getAtRestSecret() {
    const secret = process.env.CREDENTIAL_SECRET
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new Error('CREDENTIAL_SECRET environment variable is required to encrypt credentials at rest')
    }
    return secret
}

/**
 * Encrypt a private credential field using PBKDF2 and AES-256-GCM.
 *
 * @param {string} plainText - Private credential value to encrypt.
 * @param {string} secret - Secret used to derive the encryption key.
 * @returns {{encrypted: boolean, alg: string, salt: string, iv: string, tag: string, ciphertext: string}} The encrypted payload, encoded as hexadecimal fields.
 * @throws {Error} If the encryption secret is missing or is not a string.
 */
function encryptPrivateField(plainText, secret) {
    if (!secret || typeof secret !== 'string') {
        throw new Error('At-rest encryption secret is required')
    }
    const salt = crypto.randomBytes(16)
    const iv = crypto.randomBytes(12)
    const key = crypto.pbkdf2Sync(String(secret), salt, 100000, 32, 'sha256')
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
    const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()])
    const tag = cipher.getAuthTag()
    return {
        encrypted: true,
        alg: 'PBKDF2-AES-256-GCM',
        salt: salt.toString('hex'),
        iv: iv.toString('hex'),
        tag: tag.toString('hex'),
        ciphertext: encrypted.toString('hex')
    }
}

/**
 * Decrypt and validate an encrypted private credential payload.
 *
 * @param {{encrypted: boolean, alg: string, salt: string, iv: string, tag: string, ciphertext: string}} payload - Stored encrypted credential payload.
 * @param {string} secret - Secret used to derive the decryption key.
 * @returns {string} The decrypted private credential value.
 * @throws {Error} If the payload is plaintext, malformed, unsupported, or cannot be authenticated.
 */
function decryptPrivateField(payload, secret) {
    if (typeof payload === 'string') {
        throw new Error('Unencrypted private credential in storage is not permitted')
    }
    if (!payload || payload.encrypted !== true || payload.alg !== 'PBKDF2-AES-256-GCM') {
        throw new Error('Malformed or unencrypted stored private credential')
    }
    if (!secret) {
        throw new Error('Encrypted credential requires CREDENTIAL_SECRET environment variable')
    }
    const salt = Buffer.from(payload.salt, 'hex')
    const iv = Buffer.from(payload.iv, 'hex')
    const tag = Buffer.from(payload.tag, 'hex')
    const ciphertext = Buffer.from(payload.ciphertext, 'hex')
    const key = crypto.pbkdf2Sync(String(secret), salt, 100000, 32, 'sha256')
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
}

let sharedChainHandler = null
const getChainHandler = () => {
    if (!sharedChainHandler) {
        sharedChainHandler = BlockchainFactory()
    }
    return sharedChainHandler
}

const GenerateKeys = async (fingerprint) => {
    const cryptoKey = await WebCrypto.SRM(UTILS.String2ArrayBuffer(fingerprint))
    const aesgcmKey = await WebCrypto.derive(
        {
            name: 'PBKDF2',
            salt: WebCrypto.vector(),
            iterations: 100000,
            hash: 'SHA-256'
        },
        cryptoKey,
        {
            name: 'AES-GCM',
            length: 256
        },
        true,
        ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
    )

    const ecdsa = await WebCrypto.generate.ecdsaFromSeed(UTILS.hex2Buffer(fingerprint))
    const aesgcmJwk = await WebCrypto.export(aesgcmKey)
    const privateJwk = await WebCrypto.export(ecdsa.privateKey)
    const publicJwk = await WebCrypto.export(ecdsa.publicKey)

    const components = {
        aesgcm: aesgcmJwk.k,
        ecdsa: {
            0: privateJwk.x,
            1: privateJwk.y,
            2: privateJwk.d,
            3: publicJwk.x,
            4: publicJwk.y
        }
    }

    return {
        aesgcm: aesgcmKey,
        ecdsa: ecdsa,
        jwk: components
    }
}

class CredentialManager extends EventEmitter {
    constructor(chainInstance = null, options = {}) {
        super()
        this.chain = chainInstance || null
        this.securityDir = options.securityDir || SECURITY_DIR
        this.storage = options.securityDir
            ? new Store({ path: options.securityDir, fileName: 'credential', defaults: {} })
            : Storage
        this.fingerprint = process.env.FINGERPRINT
        this.aesgcm = null
        this.ecdsa = null
        this.jwk = null
        this.block = null
        this.id = null
        this.nodeKeyId = null

        this._init().catch((err) => {
            console.error('CredentialManager initialization failed:', err)
            this.emit('error', err)
        })
    }

    async _init() {
        const chain = this.getChain()
        const atRestSecret = getAtRestSecret()

        if (this.storage.length() === 0) {
            const keyring = await GenerateKeys(this.fingerprint)
            this.aesgcm = keyring.aesgcm
            this.ecdsa = keyring.ecdsa
            this.jwk = keyring.jwk
            this.nodeKeyId = computeNodeKeyId(this.jwk.ecdsa[3], this.jwk.ecdsa[4])

            const toStore = {
                aesgcm: encryptPrivateField(keyring.jwk.aesgcm, atRestSecret),
                ecdsa: {
                    0: keyring.jwk.ecdsa[0],
                    1: keyring.jwk.ecdsa[1],
                    2: encryptPrivateField(keyring.jwk.ecdsa[2], atRestSecret),
                    3: keyring.jwk.ecdsa[3],
                    4: keyring.jwk.ecdsa[4]
                },
                nodeKeyId: this.nodeKeyId
            }
            this.storage.set(toStore)

            const block = chain.addBlock([
                this.jwk.ecdsa[3],
                this.jwk.ecdsa[4]
            ])

            if (!block) {
                throw new Error('Failed to mine credential block on blockchain')
            }

            this.block = block.i
            this.id = block.h
            this.storage.set('id', block.h)
            this.storage.set('block', block.i)

            this.emit('done', this.credential(), this.fingerprint, this.getKeys(), chain)
        } else {
            const compound = this.storage.getAll()
            const hasPlaintext = typeof compound.ecdsa?.[2] === 'string' || typeof compound.aesgcm === 'string'
            if (hasPlaintext && process.env.NODE_ENV === 'production') {
                throw new Error('Unencrypted private credential in storage is not permitted in production')
            }

            let decryptedD
            let decryptedAes
            if (hasPlaintext) {
                decryptedD = typeof compound.ecdsa[2] === 'string'
                    ? compound.ecdsa[2]
                    : decryptPrivateField(compound.ecdsa[2], atRestSecret)
                decryptedAes = typeof compound.aesgcm === 'string'
                    ? compound.aesgcm
                    : decryptPrivateField(compound.aesgcm, atRestSecret)
                // Re-encrypt legacy plaintext credentials immediately on disk
                this.storage.set({
                    ...compound,
                    aesgcm: encryptPrivateField(decryptedAes, atRestSecret),
                    ecdsa: {
                        ...compound.ecdsa,
                        2: encryptPrivateField(decryptedD, atRestSecret)
                    }
                })
            } else {
                decryptedD = decryptPrivateField(compound.ecdsa[2], atRestSecret)
                decryptedAes = decryptPrivateField(compound.aesgcm, atRestSecret)
            }

            const expectedEcdsa = await WebCrypto.generate.ecdsaFromSeed(UTILS.hex2Buffer(this.fingerprint))
            const expectedPrivateJwk = await WebCrypto.export(expectedEcdsa.privateKey)
            const expectedPublicJwk = await WebCrypto.export(expectedEcdsa.publicKey)
            if (
                compound.ecdsa[0] !== expectedPrivateJwk.x ||
                compound.ecdsa[1] !== expectedPrivateJwk.y ||
                decryptedD !== expectedPrivateJwk.d ||
                compound.ecdsa[3] !== expectedPublicJwk.x ||
                compound.ecdsa[4] !== expectedPublicJwk.y
            ) {
                throw new Error('Stored ECDSA credential does not match FINGERPRINT')
            }

            const baseJwk = {
                kty: 'EC',
                crv: 'P-256'
            }
            const privateKeyJwk = UTILS.Extend({}, baseJwk, {
                key_ops: ['sign'],
                x: compound.ecdsa[0],
                y: compound.ecdsa[1],
                d: decryptedD
            })
            const publicKeyJwk = UTILS.Extend({}, baseJwk, {
                key_ops: ['verify'],
                x: compound.ecdsa[3],
                y: compound.ecdsa[4]
            })
            const baseAesgcm = {
                kty: 'oct',
                alg: 'A256GCM',
                key_ops: ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
                k: decryptedAes,
                ext: true
            }

            this.aesgcm = await WebCrypto.import(
                baseAesgcm,
                { name: 'AES-GCM' },
                false,
                ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
                'jwk'
            )

            this.ecdsa = {
                privateKey: await WebCrypto.import(
                    privateKeyJwk,
                    { name: 'ECDSA', namedCurve: 'P-256' },
                    false,
                    ['sign'],
                    'jwk'
                ),
                publicKey: await WebCrypto.import(
                    publicKeyJwk,
                    { name: 'ECDSA', namedCurve: 'P-256' },
                    false,
                    ['verify'],
                    'jwk'
                )
            }

            this.jwk = {
                ...compound,
                aesgcm: decryptedAes,
                ecdsa: {
                    ...compound.ecdsa,
                    2: decryptedD
                }
            }
            this.id = compound.id
            this.block = compound.block
            this.nodeKeyId = computeNodeKeyId(compound.ecdsa[3], compound.ecdsa[4])
            if (compound.nodeKeyId !== this.nodeKeyId) {
                this.storage.set('nodeKeyId', this.nodeKeyId)
            }

            // Ensure credential exists in ledger if ledger was cleared or synced
            this.ensureOnChain(chain)

            this.emit('done', this.credential(), this.fingerprint, this.getKeys(), chain)
        }
    }

    ensureOnChain(chain = this.getChain()) {
        if (!this.jwk || !this.jwk.ecdsa) {
            return null
        }
        const x = this.jwk.ecdsa[3]
        const y = this.jwk.ecdsa[4]
        const existing = chain.findByPublicKey(x, y)
        if (existing) {
            this.id = existing.hash
            this.block = existing.index
            this.storage.set('id', existing.hash)
            this.storage.set('block', existing.index)
            return null
        }
        const mined = chain.addBlock([x, y])
        if (mined && !mined.alreadyExists) {
            this.id = mined.h
            this.block = mined.i
            this.storage.set('id', mined.h)
            this.storage.set('block', mined.i)
            return mined
        }
        return null
    }

    getChain() {
        return this.chain || getChainHandler()
    }

    credential() {
        return {
            id: this.id,
            nodeKeyId: this.nodeKeyId,
            block: this.block,
            publicKey: {
                kty: 'EC',
                crv: 'P-256',
                key_ops: ['verify'],
                x: this.jwk.ecdsa[3],
                y: this.jwk.ecdsa[4]
            }
        }
    }

    getKeys() {
        return {
            aesgcm: this.aesgcm,
            ecdsa: this.ecdsa
        }
    }

    get() {
        return this.credential()
    }
}

CredentialManager.computeNodeKeyId = computeNodeKeyId

module.exports = CredentialManager
