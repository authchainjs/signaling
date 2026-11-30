/**
 * AuthChainJS Portal Wallet Storage, Profile Signing & IndexedDB Messenger Outbox
 * Used across portal/index.html, portal/auth.html, and portal/chat.html
 * @license The MIT License (MIT)
 */
(function (root) {
    const WALLET_KEY = 'authchain_wallet_v1'
    const DB_NAME = 'authchain_messenger_db'
    const DB_VERSION = 1

    function defaultNodes() {
        const list = []
        if (typeof window !== 'undefined' && window.location && window.location.protocol.startsWith('http')) {
            // If hosted locally alongside the signaling node (/portal/), include current origin first
            if (!window.location.hostname.endsWith('github.io')) {
                list.push(window.location.origin)
            }
        }
        return list
    }

    function createEmptyWallet() {
        return {
            version: 1,
            nodes: defaultNodes(),
            identity: null,
            encryptedPrivateKey: null,
            profile: {
                nickname: '',
                avatar: '',
                publicEmail: '',
                links: {
                    website: '',
                    github: '',
                    social: ''
                },
                bio: ''
            },
            settings: {
                announcePresence: false
            },
            contacts: [],
            plugins: []
        }
    }

    function normalizeWallet(raw) {
        const base = createEmptyWallet()
        if (!raw || typeof raw !== 'object') {
            return base
        }
        return {
            ...base,
            ...raw,
            nodes: Array.isArray(raw.nodes) && raw.nodes.length ? raw.nodes : base.nodes,
            profile: {
                ...base.profile,
                ...(raw.profile || {}),
                links: {
                    ...base.profile.links,
                    ...((raw.profile && raw.profile.links) || {})
                }
            },
            settings: {
                ...base.settings,
                ...(raw.settings || {})
            },
            contacts: Array.isArray(raw.contacts) ? raw.contacts : [],
            plugins: Array.isArray(raw.plugins) ? raw.plugins : []
        }
    }

    function loadWallet() {
        try {
            const raw = localStorage.getItem(WALLET_KEY)
            if (!raw) return createEmptyWallet()
            return normalizeWallet(JSON.parse(raw))
        } catch (_) {
            return createEmptyWallet()
        }
    }

    function saveWallet(wallet) {
        const normalized = normalizeWallet(wallet)
        localStorage.setItem(WALLET_KEY, JSON.stringify(normalized))
        return normalized
    }

    async function resolveNodeUrl(preferredUrl = '') {
        const wallet = loadWallet()
        const candidates = []
        if (preferredUrl) candidates.push(preferredUrl)
        for (const n of wallet.nodes) {
            if (n && !candidates.includes(n)) candidates.push(n)
        }
        if (typeof window !== 'undefined' && !window.location.hostname.endsWith('github.io')) {
            if (!candidates.includes(window.location.origin)) {
                candidates.push(window.location.origin)
            }
        }

        for (const candidate of candidates) {
            const base = String(candidate).trim().replace(/\/+$/, '')
            if (!base) continue
            try {
                const res = await fetch(`${base}/health`)
                if (res.ok) {
                    const data = await res.json()
                    if (data && data.ready) {
                        return base
                    }
                }
            } catch (_) {}
        }
        if (candidates.length > 0) {
            return String(candidates[0]).trim().replace(/\/+$/, '')
        }
        throw new Error('Configure pelo menos um nó AuthChainJS ativo (ex.: https://seu-servidor.com) na aba Rede.')
    }

    function filterProfileByScopes(wallet, scopes = []) {
        const allowAll = !Array.isArray(scopes) || scopes.length === 0
        const has = (name) => allowAll || scopes.includes(name)
        const p = wallet.profile || {}
        const out = {}
        if (has('nickname')) out.nickname = p.nickname || ''
        if (has('avatar')) out.avatar = p.avatar || ''
        if (has('publicEmail')) out.publicEmail = p.publicEmail || ''
        if (has('links')) out.links = p.links || {}
        if (has('bio') || allowAll) out.bio = p.bio || ''

        const enabledPlugins = has('plugins')
            ? (wallet.plugins || []).filter(pl => pl && pl.enabled !== false)
            : []

        return { filteredProfile: out, plugins: enabledPlugins }
    }

    async function buildSignedProfilePackage(signingKey, wallet, scopes, audienceOrigin) {
        const { filteredProfile, plugins } = filterProfileByScopes(wallet, scopes)
        const pkg = {
            id: wallet.identity ? wallet.identity.id : '',
            origin: audienceOrigin || '',
            issuedAt: new Date().toISOString(),
            profile: filteredProfile
        }
        if (Array.isArray(scopes) && scopes.includes('plugins')) {
            pkg.plugins = plugins.map(pl => ({ id: pl.id, name: pl.name, origin: pl.origin }))
        }
        const profileText = JSON.stringify(pkg)
        const profileSignature = await root.AuthChainClient.signPayload(signingKey, profileText)
        return {
            profileText,
            profileSignature,
            filteredProfile,
            plugins
        }
    }

    function resizeImageToDataUrl(file, maxSize = 128) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader()
            reader.onload = () => {
                const img = new Image()
                img.onload = () => {
                    const canvas = document.createElement('canvas')
                    const scale = Math.min(maxSize / img.width, maxSize / img.height, 1)
                    const w = Math.max(1, Math.round(img.width * scale))
                    const h = Math.max(1, Math.round(img.height * scale))
                    canvas.width = w
                    canvas.height = h
                    const ctx = canvas.getContext('2d')
                    ctx.drawImage(img, 0, 0, w, h)
                    let out = canvas.toDataURL('image/webp', 0.82)
                    if (!out.startsWith('data:image/webp')) {
                        out = canvas.toDataURL('image/jpeg', 0.82)
                    }
                    resolve(out)
                }
                img.onerror = () => reject(new Error('Arquivo de imagem inválido'))
                img.src = reader.result
            }
            reader.onerror = () => reject(new Error('Erro ao ler imagem'))
            reader.readAsDataURL(file)
        })
    }

    // IndexedDB helpers for offline Outbox Queue & Chat Messages
    function openDb() {
        return new Promise((resolve, reject) => {
            const req = indexedDB.open(DB_NAME, DB_VERSION)
            req.onupgradeneeded = (ev) => {
                const db = ev.target.result
                if (!db.objectStoreNames.contains('outbox')) {
                    const outbox = db.createObjectStore('outbox', { keyPath: 'msgId' })
                    outbox.createIndex('toId', 'toId', { unique: false })
                }
                if (!db.objectStoreNames.contains('messages')) {
                    const msgs = db.createObjectStore('messages', { keyPath: 'msgId' })
                    msgs.createIndex('peerId', 'peerId', { unique: false })
                }
            }
            req.onsuccess = () => resolve(req.result)
            req.onerror = () => reject(req.error)
        })
    }

    async function dbPut(storeName, value) {
        const db = await openDb()
        return new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, 'readwrite')
            tx.objectStore(storeName).put(value)
            tx.oncomplete = () => resolve(value)
            tx.onerror = () => reject(tx.error)
        })
    }

    async function dbDelete(storeName, key) {
        const db = await openDb()
        return new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, 'readwrite')
            tx.objectStore(storeName).delete(key)
            tx.oncomplete = () => resolve()
            tx.onerror = () => reject(tx.error)
        })
    }

    async function dbGetAll(storeName) {
        const db = await openDb()
        return new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, 'readonly')
            const req = tx.objectStore(storeName).getAll()
            req.onsuccess = () => resolve(req.result || [])
            req.onerror = () => reject(req.error)
        })
    }

    root.WalletStore = {
        loadWallet,
        saveWallet,
        createEmptyWallet,
        normalizeWallet,
        resolveNodeUrl,
        filterProfileByScopes,
        buildSignedProfilePackage,
        resizeImageToDataUrl,
        outbox: {
            add: (item) => dbPut('outbox', item),
            remove: (msgId) => dbDelete('outbox', msgId),
            list: () => dbGetAll('outbox')
        },
        messages: {
            save: (msg) => dbPut('messages', msg),
            listAll: () => dbGetAll('messages')
        }
    }
}(typeof window !== 'undefined' ? window : globalThis))
