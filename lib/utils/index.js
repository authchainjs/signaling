/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const crypto = require('node:crypto')
const stream = require('node:stream')
const { Duplex } = stream

class Queue {
    constructor() {
        this.q = []
    }
    push(item) {
        this.q.push(item)
    }
    shift() {
        return this.q.shift()
    }
    size() {
        return this.q.length
    }
}

class Stack {
    constructor() {
        this.s = []
    }
    push(item) {
        this.s.push(item)
    }
    shift() {
        return this.s.pop()
    }
    pop() {
        return this.s.pop()
    }
    last() {
        return this.s[this.s.length - 1]
    }
    size() {
        return this.s.length
    }
}

// utilities
const UTILS = {
    /**
     * Queue [FIFO - First in, first out] - [call with constructor]
     */
    Queue,
    /**
     * Stack [LIFO - Last in, first out] - [call with constructor]
     */
    Stack,
    /**
     * `Array` merge [no duplicates]
     * @param {Array} origin - original object `Array` to merge
     * @param {Array}(s) args - objects to merge
     * @return {Array} - original or merged result
     */
    Merge(origin, ...args) {
        if (!Array.isArray(origin)) {
            return []
        }
        const validArrays = args.filter(Array.isArray)
        if (validArrays.length === 0) {
            return origin
        }
        return Array.from(
            new Set(origin.concat(...validArrays))
        ).sort()
    },
    /**
     * Extend objects - simple and minimalist merge objects
     * @arguments {Object}(s) - objects to merge
     * @return {Object} - merged objects
     */
    Extend(...args) {
        try {
            return Object.assign(...args)
        } catch (e) {
            return {}
        }
    },
    /**
     * Generate UUID [long and short] [default: long]
     * @param {Boolean} short - indicates return short UUID
     * @return {String}
     */
    uuid(short = false) {
        if (short) {
            return crypto.randomBytes(12).toString('hex')
        }
        return crypto.randomUUID()
    },
    /**
     * utils utility
     */
    object2String(o) {
        return Object.prototype.toString.call(o)
    },
    hasOwnProperty(obj, prop) {
        return Object.prototype.hasOwnProperty.call(obj, prop)
    },
    inArray(haystack, needle) {
        try {
            return Array.isArray(haystack) && haystack.includes(needle)
        } catch (_) {
            return false
        }
    },
    String2ArrayBuffer(str) {
        const encoder = new TextEncoder()
        return encoder.encode(str)
    },
    ArrayBuffer2String(buffer) {
        const decoder = new TextDecoder('utf-8')
        return decoder.decode(buffer)
    },
    Buffer2Hex(arrayBuffer) {
        const view = new Uint8Array(arrayBuffer)
        let result = ''
        for (let i = 0; i < view.length; i++) {
            const value = view[i].toString(16).padStart(2, '0')
            result += value
        }
        return result
    },
    hex2Buffer(hex) {
        const byteLen = hex.length / 2
        if (byteLen !== parseInt(byteLen, 10)) {
            throw new Error(`Invalid hex length '${hex.length}'`)
        }
        const arr = new Uint8Array(byteLen)
        let j = 0
        for (let i = 0; i < byteLen; i += 1) {
            arr[i] = parseInt(hex[j] + hex[j + 1], 16)
            j += 2
        }
        return arr
    },
    Buffer2Stream(buffer) {
        const duplex = new Duplex()
        duplex.push(buffer)
        duplex.push(null)
        return duplex
    },
    btoa(s) {
        return Buffer.from(s, 'binary').toString('base64')
    },
    atob(s) {
        return Buffer.from(s, 'base64').toString('binary')
    },

    /**
     * Utilities "is"
     */
    isString(str) {
        return typeof str === 'string'
    },
    isBoolean(val) {
        return typeof val === 'boolean'
    },
    isInteger(int) {
        return Number.isInteger(int)
    },
    isNumber(arg) {
        return typeof arg === 'number'
    },
    isNull(arg) {
        return arg === null
    },
    isObject(obj) {
        return obj !== null && typeof obj === 'object'
    },
    isElement(obj) {
        try {
            return Boolean(obj && obj.nodeType === 1)
        } catch (_) {
            return false
        }
    },
    isNodeList(list) {
        return Boolean(list && !UTILS.isUndefined(list.length) && !UTILS.isUndefined(list.item))
    },
    isArray(obj) {
        return Array.isArray(obj)
    },
    isUndefined(arg) {
        return arg === void 0
    },
    isFunction(arg) {
        return typeof arg === 'function'
    },
    isPrimitive(arg) {
        return arg === null || typeof arg === 'boolean' || typeof arg === 'number' || typeof arg === 'string' || typeof arg === 'symbol' || typeof arg === 'undefined'
    },
    isDate(d) {
        return UTILS.isObject(d) && UTILS.object2String(d) === '[object Date]'
    },
    isError(e) {
        return UTILS.isObject(e) && (UTILS.object2String(e) === '[object Error]' || e instanceof Error)
    },
    isRegEx(re) {
        return UTILS.isObject(re) && UTILS.object2String(re) === '[object RegExp]'
    },
    isSymbol(arg) {
        return typeof arg === 'symbol'
    },
    isJWT(str) {
        return UTILS.isString(str) && /^[a-zA-Z0-9\-_]+?\.[a-zA-Z0-9\-_]+?\.([a-zA-Z0-9\-_]+)?$/.test(str)
    },
    type(obj) {
        return obj === undefined ? 'undefined' : UTILS.object2String(obj).replace(/^\[object (.+)\]$/, '$1').toLowerCase()
    },
    isArrayBuffer(val) {
        return Boolean(val && (val instanceof ArrayBuffer || (val.buffer instanceof ArrayBuffer && val.byteLength !== undefined)))
    },
    isBufferObj(obj) {
        return Buffer.isBuffer(obj)
    },
    isStreamObj(obj) {
        return obj instanceof stream.Stream && typeof obj._read === 'function' && typeof obj._readableState === 'object'
    }
}

module.exports = UTILS
