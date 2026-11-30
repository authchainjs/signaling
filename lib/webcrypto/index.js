/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const { webcrypto: crypto } = require('node:crypto')

const UTILS = {
    Extend(...args) {
        try {
            return Object.assign(...args)
        } catch (e) {
            return {}
        }
    },
    isArrayBuffer(val) {
        return Boolean(val && (val instanceof ArrayBuffer || (val.buffer instanceof ArrayBuffer && val.byteLength !== undefined)))
    }
}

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
