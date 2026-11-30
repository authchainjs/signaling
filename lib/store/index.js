/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const path = require('node:path')
const fs = require('node:fs')

const SaveData = (target, data) => {
    fs.mkdirSync(path.dirname(target), { recursive: true })
    fs.writeFileSync(target, JSON.stringify(data, null, 4), { encoding: 'utf8', mode: 0o600 })
    try {
        fs.chmodSync(target, 0o600)
    } catch (_) {}
}

const parseDataFile = (filePath, defaults) => {
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'))
    } catch (e) {
        return defaults
    }
}

class Store {
    constructor(opts = {}) {
        this.path = path.join(
            ('path' in opts) ? opts.path : './files/',
            ('fileName' in opts) ? opts.fileName + '.json' : 'generic-store.json'
        )
        this.data = parseDataFile(this.path, ('defaults' in opts) ? opts.defaults : [])
        this.isArray = Array.isArray(this.data)
    }

    get(index) {
        return this.data[index]
    }

    getAll() {
        return this.data
    }

    set(key, val = undefined) {
        if (this.isArray) {
            this.data.push(key)
        } else {
            if (typeof val === 'undefined') {
                this.data = key
            } else {
                this.data[key] = val
            }
        }
        SaveData(this.path, this.data)
    }

    delete(index) {
        if (this.isArray) {
            if (this.data[index] !== undefined) {
                this.data.splice(index, 1)
            }
        } else {
            delete this.data[index]
        }
        SaveData(this.path, this.data)
    }

    clear() {
        this.data = this.isArray ? [] : {}
        SaveData(this.path, this.data)
    }

    length() {
        return this.isArray ? this.data.length : Object.keys(this.data).length
    }
}

module.exports = Store
