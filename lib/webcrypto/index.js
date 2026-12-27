/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

const { webcrypto: crypto, createHash, createECDH } = require('node:crypto')
const UTILS = require('../utils/')

const VALID_GCM_TAG_LENGTHS = new Set([32, 64, 96, 104, 112, 120, 128])
const normalizeTagLength = (len) => (VALID_GCM_TAG_LENGTHS.has(len) ? len : 128)

/**
 * CryptoHandler - WebCrypto API abstract essentials functions
 * @see https://www.w3.org/TR/WebCryptoAPI/
 * @type {Object}
 */
const CryptoHandler = {
    /**
     * Create Secure Remote Password (also known as Proof of Secret)
     * @param  {ArrayBuffer|Uint8Array} passphraseKey - data from user password
     * @return {Promise<CryptoKey>}
     */
    SRM(passphraseKey) {
        return crypto.subtle.importKey(
            'raw',
            passphraseKey,
            {
                name: 'PBKDF2'
            },
            false,
            ['deriveKey', 'deriveBits']
        )
    },
    /**
     * Generate random bytes for IV / salt
     * @param {Number} bytes - number of random bytes (default: 96 for backwards compatibility)
     * @return {Uint8Array}
     */
    vector(bytes = 96) {
        return crypto.getRandomValues(new Uint8Array(bytes))
    },
    /**
     * SHA family digest
     * @param  {String} algo - algorithm definition (SHA-1, SHA-256, SHA-384 or SHA-512)
     * @param  {ArrayBuffer|Uint8Array} buffer - data buffer
     * @return {Promise<ArrayBuffer>}
     */
    hash(algo, buffer) {
        return crypto.subtle.digest(algo, buffer)
    },
    generate: {
        aesgcm(keyUsages, extractable = false, length = 256) {
            return crypto.subtle.generateKey(
                {
                    name: 'AES-GCM',
                    length: length
                },
                extractable,
                keyUsages
            )
        },
        rsaoaep(keyUsages, extractable = false, length = 2048, hash = 'SHA-256') {
            return crypto.subtle.generateKey(
                {
                    name: 'RSA-OAEP',
                    modulusLength: length,
                    publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
                    hash: {
                        name: hash
                    }
                },
                extractable,
                keyUsages
            )
        },
        ecdsa(keyUsages, extractable = false, curve = 'P-256') {
            return crypto.subtle.generateKey(
                {
                    name: 'ECDSA',
                    namedCurve: curve
                },
                extractable,
                keyUsages
            )
        },
        /**
         * Derive an ECDSA P-256 key pair deterministically from a 32-byte seed.
         *
         * The seed is hashed to obtain a valid private scalar, which is then used
         * to calculate the corresponding public point on the P-256 curve.
         *
         * @param {ArrayBuffer|Uint8Array|Buffer} seed - Exactly 32 bytes of seed material.
         * @returns {Promise<{privateKey: CryptoKey, publicKey: CryptoKey}>} The derived key pair.
         * @throws {Error} If the seed does not contain exactly 32 bytes.
         */
        async ecdsaFromSeed(seed) {
            const input = Buffer.from(seed)
            if (input.length !== 32) {
                throw new Error('ECDSA seed must contain exactly 32 bytes')
            }

            const curveOrder = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551')
            let scalarBytes = createHash('sha256').update(input).digest()
            let scalar = BigInt('0x' + scalarBytes.toString('hex'))

            while (scalar === 0n || scalar >= curveOrder) {
                scalarBytes = createHash('sha256').update(scalarBytes).digest()
                scalar = BigInt('0x' + scalarBytes.toString('hex'))
            }

            const ecdh = createECDH('prime256v1')
            ecdh.setPrivateKey(scalarBytes)
            const point = ecdh.getPublicKey()
            const x = point.subarray(1, 33).toString('base64url')
            const y = point.subarray(33, 65).toString('base64url')
            const d = scalarBytes.toString('base64url')

            const privateKey = await crypto.subtle.importKey(
                'jwk',
                { kty: 'EC', crv: 'P-256', x, y, d, key_ops: ['sign'], ext: true },
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['sign']
            )
            const publicKey = await crypto.subtle.importKey(
                'jwk',
                { kty: 'EC', crv: 'P-256', x, y, key_ops: ['verify'], ext: true },
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['verify']
            )

            return { privateKey, publicKey }
        },
        hmac(keyUsages, extractable = false, length = 256, hash = 'SHA-256') {
            return crypto.subtle.generateKey(
                {
                    name: 'HMAC',
                    hash: {
                        name: hash
                    },
                    length: length
                },
                extractable,
                keyUsages
            )
        }
    },
    derive(algorithm, masterKey, derivedKeyAlgorithm, extractable, keyUsages) {
        return crypto.subtle.deriveKey(algorithm, masterKey, derivedKeyAlgorithm, extractable, keyUsages)
    },
    encrypt: {
        aesgcm(options) {
            const opts = UTILS.Extend({}, {
                additionalData: null,
                dataLength: 128
            }, options)
            const params = {
                name: 'AES-GCM',
                iv: opts.iv,
                tagLength: normalizeTagLength(opts.dataLength)
            }
            if (opts.additionalData !== null && opts.additionalData !== undefined) {
                params.additionalData = opts.additionalData
            }
            return crypto.subtle.encrypt(params, opts.key, opts.data)
        },
        rsaoaep(publicKey, data, label = false) {
            const algorithm = {
                name: 'RSA-OAEP'
            }
            if (label && UTILS.isArrayBuffer(label)) {
                algorithm.label = label
            }
            return crypto.subtle.encrypt(algorithm, publicKey, data)
        }
    },
    decrypt: {
        aesgcm(options) {
            const opts = UTILS.Extend({}, {
                additionalData: null,
                dataLength: 128
            }, options)
            const params = {
                name: 'AES-GCM',
                iv: opts.iv,
                tagLength: normalizeTagLength(opts.dataLength)
            }
            if (opts.additionalData !== null && opts.additionalData !== undefined) {
                params.additionalData = opts.additionalData
            }
            return crypto.subtle.decrypt(params, opts.key, opts.enc)
        },
        rsaoaep(privateKey, data, label = false) {
            const algorithm = {
                name: 'RSA-OAEP'
            }
            if (label && UTILS.isArrayBuffer(label)) {
                algorithm.label = label
            }
            return crypto.subtle.decrypt(algorithm, privateKey, data)
        }
    },
    wrap: {
        aesgcm(key, wrappingKey, iv, additionalData = null, length = 128, format = 'jwk') {
            const params = {
                name: 'AES-GCM',
                iv: iv,
                tagLength: normalizeTagLength(length)
            }
            if (additionalData !== null && additionalData !== undefined) {
                params.additionalData = additionalData
            }
            return crypto.subtle.wrapKey(format, key, wrappingKey, params)
        },
        rsaoaep(key, publicKey, hash = 'SHA-256') {
            return crypto.subtle.wrapKey(
                'raw',
                key,
                publicKey,
                {
                    name: 'RSA-OAEP',
                    hash: {
                        name: hash
                    }
                }
            )
        }
    },
    unwrap: {
        aesgcm(wrapped, wrappingKey, iv, algorithm, keyUsages, extractable = false, additionalData = null, length = 128, format = 'jwk') {
            const params = {
                name: 'AES-GCM',
                iv: iv,
                tagLength: normalizeTagLength(length)
            }
            if (additionalData !== null && additionalData !== undefined) {
                params.additionalData = additionalData
            }
            return crypto.subtle.unwrapKey(
                format,
                wrapped,
                wrappingKey,
                params,
                algorithm,
                extractable,
                keyUsages
            )
        },
        rsaoaep(wrapped, privateKey, wrappedAlgorithm, keyUsages, extractable = false, _length = 2048, hash = 'SHA-256') {
            return crypto.subtle.unwrapKey(
                'raw',
                wrapped,
                privateKey,
                {
                    name: 'RSA-OAEP',
                    hash: {
                        name: hash
                    }
                },
                wrappedAlgorithm,
                extractable,
                keyUsages
            )
        }
    },
    ecdsa: {
        sign(privateKey, data, hash = 'SHA-256') {
            return crypto.subtle.sign(
                {
                    name: 'ECDSA',
                    hash: {
                        name: hash
                    }
                },
                privateKey,
                data
            )
        },
        verify(publicKey, signature, data, hash = 'SHA-256') {
            return crypto.subtle.verify(
                {
                    name: 'ECDSA',
                    hash: {
                        name: hash
                    }
                },
                publicKey,
                signature,
                data
            )
        }
    },
    hmac: {
        sign(key, data) {
            return crypto.subtle.sign(
                {
                    name: 'HMAC'
                },
                key,
                data
            )
        },
        verify(key, signature, data) {
            return crypto.subtle.verify(
                {
                    name: 'HMAC'
                },
                key,
                signature,
                data
            )
        }
    },
    export(masterKey, format = 'jwk') {
        return crypto.subtle.exportKey(format, masterKey)
    },
    import(jwk, algorithm, extractable, keyUsages, format = 'jwk') {
        return crypto.subtle.importKey(format, jwk, algorithm, extractable, keyUsages)
    }
}

module.exports = CryptoHandler
