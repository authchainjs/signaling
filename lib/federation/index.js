/**
 * AuthChainJS Distributed Federation & Ledger Replication Manager
 * Mutual ECDSA P-256 Node Authentication & Hardened Gossip Protocol
 * @license The MIT License (MIT)
 */

const crypto = require('node:crypto')
const path = require('node:path')

const dns = require('node:dns')
const net = require('node:net')
const { URL } = require('node:url')
const { WebSocket } = require('ws')
const Store = require('../store/')
const WebCrypto = require('../webcrypto/')
const UTILS = require('../utils/')
const AuthChallenge = require('../authchallenge/')
const Credential = require('../credential/')
const Logger = require('../logger/')

const PEER_PROTOCOL_VERSION = 'authchainjs-peer-v1'
const BASE64URL_43_RE = /^[A-Za-z0-9_-]{43}$/
const HEX_64_RE = /^[0-9a-f]{64}$/i
const PEER_MESSAGE_KEYS = [
    'peerHello',
    'peerChallenge',
    'peerAuth',
    'peerWelcome',
    'peerAnnounce',
    'peerSyncRequest',
    'peerChainSync',
    'peerNewBlock',
    'peerRoomCreate',
    'peerRoomLeave',
    'peerUserPresence',
    'peerSignal',
    'peerStateSnapshot'
]
const DEFAULT_GOSSIP_TTL = 8
const DEFAULT_SYNC_CHUNK_SIZE = 1000

function encodeBase64Url(buffer) {
    return Buffer.from(buffer)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')
}

function normalizeHostLiteral(hostname) {
    return String(hostname || '')
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/\.+$/, '')
}

function parseIpv4ToInt(ip) {
    const parts = String(ip || '').split('.')
    if (parts.length !== 4) {
        return null
    }
    let out = 0
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) {
            return null
        }
        const n = Number(part)
        if (!Number.isInteger(n) || n < 0 || n > 255) {
            return null
        }
        out = ((out << 8) | n) >>> 0
    }
    return out
}

function ipv4InCidr(ipInt, baseStr, prefixLen) {
    const baseInt = parseIpv4ToInt(baseStr)
    if (baseInt === null) {
        return false
    }
    const mask = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0)
    return (ipInt & mask) === (baseInt & mask)
}

function classifyIpv4Int(ipInt) {
    if (ipInt === null) {
        return 'invalid'
    }
    // Unspecified, link-local / cloud metadata, protocol/test/benchmark, multicast, reserved
    if (
        ipv4InCidr(ipInt, '0.0.0.0', 8) ||
        ipv4InCidr(ipInt, '169.254.0.0', 16) ||
        ipv4InCidr(ipInt, '192.0.0.0', 24) ||
        ipv4InCidr(ipInt, '192.0.2.0', 24) ||
        ipv4InCidr(ipInt, '198.18.0.0', 15) ||
        ipv4InCidr(ipInt, '198.51.100.0', 24) ||
        ipv4InCidr(ipInt, '203.0.113.0', 24) ||
        ipv4InCidr(ipInt, '224.0.0.0', 4) ||
        ipv4InCidr(ipInt, '240.0.0.0', 4)
    ) {
        return 'always-blocked'
    }
    // Loopback, RFC1918 private, CGNAT
    if (
        ipv4InCidr(ipInt, '127.0.0.0', 8) ||
        ipv4InCidr(ipInt, '10.0.0.0', 8) ||
        ipv4InCidr(ipInt, '172.16.0.0', 12) ||
        ipv4InCidr(ipInt, '192.168.0.0', 16) ||
        ipv4InCidr(ipInt, '100.64.0.0', 10)
    ) {
        return 'private-or-loopback'
    }
    return 'public'
}

function parseIpv6ToBytes(ip) {
    const raw = normalizeHostLiteral(ip)
    if (!raw || raw.includes('%')) {
        return null
    }
    const doubleColonIdx = raw.indexOf('::')
    if (doubleColonIdx !== -1 && raw.indexOf('::', doubleColonIdx + 2) !== -1) {
        return null
    }

    const expandSide = (side) => {
        if (!side) {
            return []
        }
        const parts = side.split(':')
        const out = []
        for (let i = 0; i < parts.length; i++) {
            const p = parts[i]
            if (p.includes('.')) {
                if (i !== parts.length - 1) {
                    return null
                }
                const v4 = parseIpv4ToInt(p)
                if (v4 === null) {
                    return null
                }
                out.push((v4 >>> 16) & 0xffff, v4 & 0xffff)
            } else {
                if (!/^[0-9a-f]{1,4}$/i.test(p)) {
                    return null
                }
                out.push(parseInt(p, 16))
            }
        }
        return out
    }

    let hextets
    if (doubleColonIdx !== -1) {
        const left = expandSide(raw.slice(0, doubleColonIdx))
        const right = expandSide(raw.slice(doubleColonIdx + 2))
        if (!left || !right || left.length + right.length >= 8) {
            return null
        }
        const zeros = new Array(8 - left.length - right.length).fill(0)
        hextets = [...left, ...zeros, ...right]
    } else {
        hextets = expandSide(raw)
        if (!hextets || hextets.length !== 8) {
            return null
        }
    }

    const bytes = new Uint8Array(16)
    for (let i = 0; i < 8; i++) {
        bytes[i * 2] = (hextets[i] >> 8) & 0xff
        bytes[i * 2 + 1] = hextets[i] & 0xff
    }
    return bytes
}

function bytesMatchPrefix(bytes, prefixBytes, prefixBits) {
    const fullBytes = Math.floor(prefixBits / 8)
    for (let i = 0; i < fullBytes; i++) {
        if (bytes[i] !== prefixBytes[i]) {
            return false
        }
    }
    const remBits = prefixBits % 8
    if (remBits > 0) {
        const mask = (0xff << (8 - remBits)) & 0xff
        if ((bytes[fullBytes] & mask) !== (prefixBytes[fullBytes] & mask)) {
            return false
        }
    }
    return true
}

function classifyIpAddress(rawIp) {
    const host = normalizeHostLiteral(rawIp)
    if (!host || host.includes('%')) {
        return 'invalid'
    }
    const ipType = net.isIP(host)
    if (ipType === 4) {
        return classifyIpv4Int(parseIpv4ToInt(host))
    }
    if (ipType === 6) {
        const b = parseIpv6ToBytes(host)
        if (!b) {
            return 'invalid'
        }
        // Unspecified ::/128
        if (b.every(v => v === 0)) {
            return 'always-blocked'
        }
        // Loopback ::1/128
        if (b.slice(0, 15).every(v => v === 0) && b[15] === 1) {
            return 'private-or-loopback'
        }
        // IPv4-mapped ::ffff:0:0/96 -> inspect embedded IPv4
        if (bytesMatchPrefix(b, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 96)) {
            const v4Int = ((b[12] << 24) | (b[13] << 16) | (b[14] << 8) | b[15]) >>> 0
            return classifyIpv4Int(v4Int)
        }
        // IPv4-compatible deprecated ::/96
        if (bytesMatchPrefix(b, new Array(12).fill(0), 96)) {
            const v4Int = ((b[12] << 24) | (b[13] << 16) | (b[14] << 8) | b[15]) >>> 0
            return classifyIpv4Int(v4Int)
        }
        // NAT64 well-known 64:ff9b::/96 -> inspect embedded IPv4
        if (bytesMatchPrefix(b, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], 96)) {
            const v4Int = ((b[12] << 24) | (b[13] << 16) | (b[14] << 8) | b[15]) >>> 0
            const embedded = classifyIpv4Int(v4Int)
            return embedded === 'public' ? 'public' : embedded
        }
        // 6to4 2002::/16 -> inspect embedded IPv4 at bytes 2..5
        if (b[0] === 0x20 && b[1] === 0x02) {
            const v4Int = ((b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5]) >>> 0
            const embedded = classifyIpv4Int(v4Int)
            if (embedded !== 'public') {
                return embedded
            }
        }
        // Reserved / non-public IPv6 ranges:
        // 64:ff9b:1::/48, 100::/64, 2001::/32 (Teredo), 2001:2::/48, 2001:db8::/32, ff00::/8
        if (
            bytesMatchPrefix(b, [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01], 48) ||
            bytesMatchPrefix(b, [0x01, 0x00, 0, 0, 0, 0, 0, 0], 64) ||
            bytesMatchPrefix(b, [0x20, 0x01, 0x00, 0x00], 32) ||
            bytesMatchPrefix(b, [0x20, 0x01, 0x00, 0x02, 0x00, 0x00], 48) ||
            bytesMatchPrefix(b, [0x20, 0x01, 0x0d, 0xb8], 32) ||
            b[0] === 0xff
        ) {
            return 'always-blocked'
        }
        // Link-local fe80::/10 (metadata/internal)
        if (bytesMatchPrefix(b, [0xfe, 0x80], 10)) {
            return 'always-blocked'
        }
        // Unique Local Address fc00::/7
        if ((b[0] & 0xfe) === 0xfc) {
            return 'private-or-loopback'
        }
        return 'public'
    }
    return 'invalid'
}

function isDisallowedInternalHostname(hostname) {
    const h = normalizeHostLiteral(hostname)
    if (!h || h.includes('%') || /\s/.test(h)) {
        return true
    }
    return (
        h === 'localhost' ||
        h.endsWith('.localhost') ||
        h.endsWith('.local') ||
        h.endsWith('.internal') ||
        h.endsWith('.localdomain') ||
        h.endsWith('.arpa')
    )
}

class FederationManager {
    constructor({
        chain,
        credentialManager,
        publicUrl = null,
        backbones = [],
        peersStorePath = (process.env.DATA_DIR || './data').replace(/\/+$/, '') + '/security/',
        handshakeTtlMs = 10000,
        maxClockSkewMs = 60000,
        maxBackbones = 100,
        maxSyncBlocks = 50000,
        syncChunkSize = DEFAULT_SYNC_CHUNK_SIZE,
        maxPeerMsgsPerWindow = 500,
        allowPrivatePeers = undefined,
        requireTlsPeers = undefined,
        requirePeerAuthorization = undefined,
        allowAutoPeerDiscovery = undefined,
        allowedPeerIds = [],
        dnsLookup = null,
        getLocalStateSnapshot = null,
        onRemoteRoomCreate,
        onRemoteRoomLeave,
        onRemoteSignal,
        onRemotePresence
    }) {
        const isProd = process.env.NODE_ENV === 'production'
        this.chain = chain
        this.credentialManager = credentialManager
        this.handshakeTtlMs = handshakeTtlMs
        this.maxClockSkewMs = maxClockSkewMs
        this.maxBackbones = maxBackbones
        this.maxSyncBlocks = maxSyncBlocks
        this.syncChunkSize = Math.max(1, Math.min(Number(syncChunkSize) || DEFAULT_SYNC_CHUNK_SIZE, 2500))
        this.maxPeerMsgsPerWindow = maxPeerMsgsPerWindow
        this.requireTlsPeers = isProd
            ? true
            : (requireTlsPeers !== undefined
                ? Boolean(requireTlsPeers)
                : process.env.REQUIRE_TLS_PEERS === 'true')
        this.allowPrivatePeers = isProd
            ? false
            : (allowPrivatePeers !== undefined
                ? Boolean(allowPrivatePeers)
                : (process.env.ALLOW_PRIVATE_PEERS !== undefined
                    ? process.env.ALLOW_PRIVATE_PEERS === 'true'
                    : true))
        // Federation admission relies on cryptographic peer authentication,
        // not on a pre-approved nodeId list.
        this.requirePeerAuthorization = false
        this.allowAutoPeerDiscovery = allowAutoPeerDiscovery !== undefined
            ? Boolean(allowAutoPeerDiscovery)
            : (isProd
                ? process.env.ALLOW_PEER_DISCOVERY === 'true'
                : process.env.ALLOW_PEER_DISCOVERY !== 'false')
        this.dnsLookup = typeof dnsLookup === 'function'
            ? dnsLookup
            : ((hostname) => dns.promises.lookup(hostname, { all: true, verbatim: true }))

        this.publicUrl = publicUrl ? this.validatePeerUrl(String(publicUrl).trim()) : null

        this.envAllowedPeerIds = new Set(
            (Array.isArray(allowedPeerIds) ? allowedPeerIds : [])
                .map(s => String(s || '').trim().toLowerCase())
                .filter(s => HEX_64_RE.test(s))
        )
        this.authorizedPeersStore = new Store({
            path: peersStorePath,
            fileName: 'authorized-peers',
            defaults: []
        })
        this.authorizedPeerIds = new Set(
            (Array.isArray(this.authorizedPeersStore.getAll()) ? this.authorizedPeersStore.getAll() : [])
                .map(s => String(s || '').trim().toLowerCase())
                .filter(s => HEX_64_RE.test(s))
        )

        this.getLocalStateSnapshot = typeof getLocalStateSnapshot === 'function'
            ? getLocalStateSnapshot
            : (() => ({ rooms: [], onlineUsers: [] }))
        this.onRemoteRoomCreate = onRemoteRoomCreate || (() => true)
        this.onRemoteRoomLeave = onRemoteRoomLeave || (() => {})
        this.onRemoteSignal = onRemoteSignal || (() => false)
        this.onRemotePresence = onRemotePresence || (() => {})

        this.peerStore = new Store({
            path: peersStorePath,
            fileName: 'peers',
            defaults: []
        })

        this.outboundPeers = new Map() // url -> { ws, url, nodeId, chainLength, lastBlockHash, reconnectTimer, handshakeTimer, pendingChallenge, verifiedResponder, attempts }
        this.inboundPeers = new Map()  // ws -> { ws, nodeId, url, chainLength, lastBlockHash, publicKey }
        this.activePeersByNodeId = new Map() // nodeId -> { ws, direction }
        this.pendingInboundHandshakes = new Map() // ws -> { ...challengeState, timer }
        this.remoteOnlineUsers = new Map() // identityId -> Set<nodeId>
        this.remoteRoomSources = new Map() // broadcaster -> peerNodeId
        this.seenBlocks = new Set()
        this.seenHops = new Set()
        this.configuredBackbones = new Set()
        this._stopped = false

        // Load persisted peer URLs first, then merge explicitly configured BACKBONES env var
        const savedPeers = this.peerStore.getAll()
        if (Array.isArray(savedPeers)) {
            for (const rawUrl of savedPeers) {
                const validated = this.validatePeerUrl(rawUrl, { isConfiguredBackbone: true })
                if (validated && validated !== this.publicUrl) {
                    this.configuredBackbones.add(validated)
                }
            }
        }
        for (const rawUrl of backbones) {
            const validated = this.validatePeerUrl(rawUrl, { isConfiguredBackbone: true })
            if (validated && validated !== this.publicUrl) {
                this._rememberBackboneUrl(validated, { isConfiguredBackbone: true })
            }
        }
    }

    _getSelfNodeId() {
        const cred = this.credentialManager.credential()
        if (cred.nodeKeyId && HEX_64_RE.test(cred.nodeKeyId)) {
            return cred.nodeKeyId.toLowerCase()
        }
        if (cred.publicKey && cred.publicKey.x && cred.publicKey.y) {
            return Credential.computeNodeKeyId(cred.publicKey.x, cred.publicKey.y)
        }
        return String(cred.id || '').toLowerCase()
    }

    isIpAllowed(ip) {
        const cls = classifyIpAddress(ip)
        if (cls === 'public') {
            return true
        }
        if (cls === 'private-or-loopback') {
            return Boolean(this.allowPrivatePeers)
        }
        return false
    }

    isPeerAuthorized(nodeId) {
        if (!nodeId || !HEX_64_RE.test(String(nodeId))) {
            return false
        }
        const normalized = String(nodeId).trim().toLowerCase()
        return this.envAllowedPeerIds.has(normalized) || this.authorizedPeerIds.has(normalized)
    }

    getAuthorizedPeers() {
        return Array.from(new Set([...this.envAllowedPeerIds, ...this.authorizedPeerIds])).sort()
    }

    authorizePeer(nodeId) {
        if (!nodeId || !HEX_64_RE.test(String(nodeId))) {
            throw new Error('Peer nodeId must be a 64-character hex SHA-256 identifier')
        }
        const normalized = String(nodeId).trim().toLowerCase()
        if (normalized === this._getSelfNodeId()) {
            throw new Error('Cannot authorize self nodeId')
        }
        if (!this.authorizedPeerIds.has(normalized)) {
            this.authorizedPeerIds.add(normalized)
            const stored = this.authorizedPeersStore.getAll()
            if (Array.isArray(stored) && !stored.includes(normalized)) {
                this.authorizedPeersStore.set(normalized)
            }
            Logger.info('federation.peer.authorized', { nodeId: normalized })
        }
        return {
            authorized: true,
            nodeId: normalized,
            authorizedPeers: this.getAuthorizedPeers()
        }
    }

    revokePeer(nodeId) {
        if (!nodeId || !HEX_64_RE.test(String(nodeId))) {
            throw new Error('Peer nodeId must be a 64-character hex SHA-256 identifier')
        }
        const normalized = String(nodeId).trim().toLowerCase()
        const existedInStore = this.authorizedPeerIds.delete(normalized)
        if (existedInStore) {
            this.authorizedPeersStore.replaceAll(Array.from(this.authorizedPeerIds))
        }
        Logger.warn('federation.peer.revoked', { nodeId: normalized })
        // Disconnect any active or handshaking link for this nodeId immediately
        const active = this.activePeersByNodeId.get(normalized)
        if (active && active.ws && (active.ws.readyState === WebSocket.OPEN || active.ws.readyState === WebSocket.CONNECTING)) {
            try {
                active.ws.close(1008, 'Peer authorization revoked')
            } catch (_) {}
        }
        for (const [ws, pending] of this.pendingInboundHandshakes.entries()) {
            if (pending.peerNodeId === normalized) {
                try {
                    ws.close(1008, 'Peer authorization revoked')
                } catch (_) {}
            }
        }
        return {
            revoked: true,
            nodeId: normalized,
            envConfigured: this.envAllowedPeerIds.has(normalized),
            authorizedPeers: this.getAuthorizedPeers()
        }
    }

    validatePeerUrl(rawUrl, _options = {}) {
        if (!rawUrl || typeof rawUrl !== 'string') {
            return null
        }
        const trimmed = rawUrl.trim()
        if (!trimmed || trimmed.length > 512) {
            return null
        }
        let parsed
        try {
            parsed = new URL(trimmed)
        } catch (_) {
            return null
        }

        if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
            return null
        }
        if (this.requireTlsPeers && parsed.protocol !== 'wss:') {
            return null
        }
        if (parsed.username || parsed.password) {
            return null
        }

        const host = normalizeHostLiteral(parsed.hostname)
        if (!host || host.includes('%') || /\s/.test(host)) {
            return null
        }

        const ipType = net.isIP(host)
        if (ipType !== 0) {
            if (!this.isIpAllowed(host)) {
                return null
            }
        } else if (!this.allowPrivatePeers && isDisallowedInternalHostname(host)) {
            return null
        }

        parsed.hash = ''
        return parsed.toString()
    }

    async resolveAndValidatePeerUrl(rawUrl, options = {}) {
        const canonicalUrl = this.validatePeerUrl(rawUrl, options)
        if (!canonicalUrl) {
            return null
        }
        let parsed
        try {
            parsed = new URL(canonicalUrl)
        } catch (_) {
            return null
        }
        const host = normalizeHostLiteral(parsed.hostname)
        const ipType = net.isIP(host)
        if (ipType !== 0) {
            if (!this.isIpAllowed(host)) {
                return null
            }
            return {
                url: canonicalUrl,
                hostname: host,
                isIpLiteral: true,
                pinnedAddresses: [{ address: host, family: ipType }]
            }
        }

        if (isDisallowedInternalHostname(host) && !this.allowPrivatePeers) {
            return null
        }

        let records
        try {
            records = await this.dnsLookup(host, { all: true, verbatim: true })
        } catch (_) {
            return null
        }

        if (!Array.isArray(records) || records.length === 0) {
            return null
        }

        const pinnedAddresses = []
        for (const rec of records) {
            const addr = normalizeHostLiteral(rec && rec.address)
            const family = net.isIP(addr)
            if (!addr || family === 0 || !this.isIpAllowed(addr)) {
                return null
            }
            pinnedAddresses.push({ address: addr, family })
        }

        return {
            url: canonicalUrl,
            hostname: host,
            isIpLiteral: false,
            pinnedAddresses
        }
    }

    _rememberBackboneUrl(url, options = {}) {
        const validated = this.validatePeerUrl(url, options)
        if (!validated || (this.publicUrl && validated === this.publicUrl)) {
            return false
        }
        if (this.configuredBackbones.size >= this.maxBackbones && !this.configuredBackbones.has(validated)) {
            return false
        }
        if (!this.configuredBackbones.has(validated)) {
            this.configuredBackbones.add(validated)
            const saved = this.peerStore.getAll()
            if (Array.isArray(saved) && !saved.includes(validated)) {
                this.peerStore.set(validated)
            }
            return true
        }
        return false
    }

    _hasConnectedNode(nodeId) {
        if (!nodeId) {
            return false
        }
        const normalized = String(nodeId).toLowerCase()
        const active = this.activePeersByNodeId.get(normalized)
        return Boolean(active && active.ws && active.ws.readyState === WebSocket.OPEN && active.ws.isAuthenticatedPeer)
    }

    _hasPeerUrl(url) {
        const validated = this.validatePeerUrl(url)
        if (!validated) {
            return false
        }
        if (this.outboundPeers.has(validated)) {
            return true
        }
        for (const entry of this.inboundPeers.values()) {
            if (entry.url === validated && entry.ws && entry.ws.readyState === WebSocket.OPEN && entry.ws.isAuthenticatedPeer) {
                return true
            }
        }
        return false
    }

    _buildPeerAuthPayload({ signerRole, signerId, peerId, challengeIdI, nonceI, challengeIdR, nonceR, issuedAt, expiresAt }) {
        return [
            PEER_PROTOCOL_VERSION,
            signerRole,
            String(signerId).toLowerCase(),
            String(peerId).toLowerCase(),
            String(challengeIdI),
            String(nonceI),
            String(challengeIdR),
            String(nonceR),
            String(issuedAt),
            String(expiresAt)
        ].join('|')
    }

    _buildPeerWelcomePayload({ signerId, peerId, challengeIdI, nonceI, challengeIdR, nonceR, issuedAt, expiresAt, chainLength, lastBlockHash, peers }) {
        const normalizedPeers = Array.isArray(peers) ? peers.map(p => String(p)) : []
        const peersDigest = crypto
            .createHash('sha256')
            .update(JSON.stringify(normalizedPeers), 'utf8')
            .digest('hex')

        return [
            PEER_PROTOCOL_VERSION,
            'responder-welcome',
            String(signerId).toLowerCase(),
            String(peerId).toLowerCase(),
            String(challengeIdI),
            String(nonceI),
            String(challengeIdR),
            String(nonceR),
            String(issuedAt),
            String(expiresAt),
            String(Number(chainLength) || 0),
            String(lastBlockHash || ''),
            peersDigest
        ].join('|')
    }

    async _importAndVerifyPeerKey(nodeId, publicKey) {
        if (!nodeId || !HEX_64_RE.test(String(nodeId))) {
            throw new Error('Invalid peer nodeId format')
        }
        const normalizedId = String(nodeId).toLowerCase()
        if (!publicKey || !UTILS.isString(publicKey.x) || !UTILS.isString(publicKey.y) ||
            !BASE64URL_43_RE.test(publicKey.x) || !BASE64URL_43_RE.test(publicKey.y)) {
            throw new Error('Invalid ECDSA P-256 public key coordinates')
        }
        const expectedNodeId = Credential.computeNodeKeyId(publicKey.x, publicKey.y)
        if (expectedNodeId !== normalizedId) {
            throw new Error('Peer nodeId does not match publicKey fingerprint')
        }
        if (normalizedId === this._getSelfNodeId()) {
            throw new Error('Self-connection rejected')
        }
        const imported = await WebCrypto.import(
            {
                kty: 'EC',
                crv: 'P-256',
                key_ops: ['verify'],
                x: publicKey.x,
                y: publicKey.y
            },
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify'],
            'jwk'
        )
        return {
            normalizedId,
            importedKey: imported,
            publicKey: {
                kty: 'EC',
                crv: 'P-256',
                x: publicKey.x,
                y: publicKey.y
            }
        }
    }

    async _signPeerPayload(payloadText) {
        const keys = this.credentialManager.getKeys()
        const sigBuf = await WebCrypto.ecdsa.sign(
            keys.ecdsa.privateKey,
            UTILS.String2ArrayBuffer(payloadText),
            'SHA-256'
        )
        return encodeBase64Url(sigBuf)
    }

    async _verifyPeerSignature(importedPublicKey, signatureInput, payloadText) {
        const rawSig = AuthChallenge.decodeSignature(signatureInput)
        if (!rawSig) {
            return false
        }
        const sigBytes = AuthChallenge.derToP1363(rawSig)
        return WebCrypto.ecdsa.verify(
            importedPublicKey,
            sigBytes,
            UTILS.String2ArrayBuffer(payloadText),
            'SHA-256'
        )
    }

    _checkPeerMessageRate(ws) {
        const now = Date.now()
        if (!ws._peerRateWindowStart || now - ws._peerRateWindowStart > 10000) {
            ws._peerRateWindowStart = now
            ws._peerRateCount = 1
            return true
        }
        ws._peerRateCount += 1
        return ws._peerRateCount <= this.maxPeerMsgsPerWindow
    }

    start() {
        this._stopped = false
        for (const url of this.configuredBackbones) {
            void this.connectPeer(url)
        }
    }

    stop() {
        this._stopped = true
        for (const pending of this.pendingInboundHandshakes.values()) {
            if (pending.timer) {
                clearTimeout(pending.timer)
            }
        }
        this.pendingInboundHandshakes.clear()

        for (const entry of this.outboundPeers.values()) {
            if (entry.reconnectTimer) {
                clearTimeout(entry.reconnectTimer)
            }
            if (entry.handshakeTimer) {
                clearTimeout(entry.handshakeTimer)
            }
            if (entry.ws && (entry.ws.readyState === WebSocket.OPEN || entry.ws.readyState === WebSocket.CONNECTING)) {
                entry.ws.close()
            }
        }
        this.outboundPeers.clear()
        this.inboundPeers.clear()
        this.activePeersByNodeId.clear()
    }

    _trackHop(hopId) {
        if (!hopId) {
            return true
        }
        if (this.seenHops.has(hopId)) {
            return false
        }
        this.seenHops.add(hopId)
        if (this.seenHops.size > 5000) {
            const oldest = this.seenHops.values().next().value
            this.seenHops.delete(oldest)
        }
        return true
    }

    _trackBlockHash(hash) {
        if (!hash) {
            return
        }
        this.seenBlocks.add(hash)
        if (this.seenBlocks.size > 10000) {
            const oldest = this.seenBlocks.values().next().value
            this.seenBlocks.delete(oldest)
        }
    }

    _safeSend(ws, payload) {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify(payload))
        }
    }

    _getAllPeerSockets() {
        const sockets = []
        for (const entry of this.activePeersByNodeId.values()) {
            if (entry.ws && entry.ws.readyState === WebSocket.OPEN && entry.ws.isAuthenticatedPeer && entry.ws.peerNodeId) {
                sockets.push(entry.ws)
            }
        }
        return sockets
    }

    getBackboneUrls() {
        const urls = new Set(this.configuredBackbones)
        if (this.publicUrl) {
            urls.add(this.publicUrl)
        }
        for (const entry of this.inboundPeers.values()) {
            if (entry.url && entry.ws && entry.ws.isAuthenticatedPeer) {
                urls.add(entry.url)
            }
        }
        return Array.from(urls)
    }

    getPeersStatus() {
        const cred = this.credentialManager.credential()
        const selfNodeId = this._getSelfNodeId()
        return {
            selfNodeId,
            selfChainId: cred.id,
            selfUrl: this.publicUrl,
            requireTlsPeers: this.requireTlsPeers,
            allowPrivatePeers: this.allowPrivatePeers,
            requirePeerAuthorization: this.requirePeerAuthorization,
            authorizedPeers: this.getAuthorizedPeers(),
            knownBackbones: Array.from(this.configuredBackbones),
            chainLength: this.chain.getLength(),
            lastBlockHash: this.chain.getLastBlockHash(),
            outbound: Array.from(this.outboundPeers.values()).map(p => ({
                url: p.url,
                nodeId: p.nodeId || null,
                connected: Boolean(p.ws && p.ws.readyState === WebSocket.OPEN),
                authenticated: Boolean(p.ws && p.ws.isAuthenticatedPeer),
                chainLength: p.chainLength ?? null
            })),
            inbound: Array.from(this.inboundPeers.values()).map(p => ({
                url: p.url || null,
                nodeId: p.nodeId,
                connected: Boolean(p.ws && p.ws.readyState === WebSocket.OPEN),
                authenticated: Boolean(p.ws && p.ws.isAuthenticatedPeer),
                chainLength: p.chainLength ?? null
            }))
        }
    }

    async connectPeer(url, options = {}) {
        if (this._stopped) {
            return false
        }
        const resolved = options.resolved || await this.resolveAndValidatePeerUrl(url, options)
        if (!resolved || this._stopped) {
            if (!this._stopped) {
                Logger.warn('federation.peer.url_rejected', { url: String(url || '') })
            }
            return false
        }
        const targetUrl = resolved.url
        if (!targetUrl || (this.publicUrl && targetUrl === this.publicUrl)) {
            return false
        }
        this._rememberBackboneUrl(targetUrl, options)

        const existing = this.outboundPeers.get(targetUrl)
        if (existing && existing.ws && (existing.ws.readyState === WebSocket.OPEN || existing.ws.readyState === WebSocket.CONNECTING)) {
            return true
        }

        const entry = existing || {
            url: targetUrl,
            ws: null,
            nodeId: null,
            chainLength: 0,
            lastBlockHash: null,
            reconnectTimer: null,
            handshakeTimer: null,
            pendingChallenge: null,
            verifiedResponder: null,
            attempts: 0
        }
        this.outboundPeers.set(targetUrl, entry)

        const expectedHost = resolved.hostname.toLowerCase()
        const pinnedAddresses = resolved.pinnedAddresses
        const pinnedLookup = (reqHostname, opts, cb) => {
            if (typeof opts === 'function') {
                cb = opts
                opts = {}
            }
            const normalizedReq = normalizeHostLiteral(reqHostname)
            if (normalizedReq !== expectedHost) {
                return cb(new Error(`DNS rebinding hostname mismatch: ${normalizedReq}`))
            }
            if (opts && opts.all) {
                return cb(null, pinnedAddresses.map(a => ({ address: a.address, family: a.family })))
            }
            const primary = pinnedAddresses[0]
            return cb(null, primary.address, primary.family)
        }

        let ws
        try {
            const selfNodeId = this._getSelfNodeId()
            const wsOptions = {
                lookup: pinnedLookup,
                followRedirects: false
            }
            if (selfNodeId) {
                wsOptions.headers = { 'x-authchain-node': selfNodeId }
            }
            ws = new WebSocket(targetUrl, wsOptions)
        } catch (err) {
            Logger.warn('federation.peer.connect_error', { url: targetUrl, error: err && err.message })
            this._scheduleReconnect(entry)
            return false
        }

        entry.ws = ws
        entry.pendingChallenge = null
        entry.verifiedResponder = null
        ws.role = 'peer-handshaking'
        ws.isPeer = true
        ws.isAuthenticatedPeer = false
        ws._malformedCount = 0

        ws.on('open', () => {
            const remoteAddress = ws._socket && ws._socket.remoteAddress
            if (remoteAddress && !this.isIpAllowed(remoteAddress)) {
                entry.suppressReconnect = true
                ws.terminate()
                return
            }
            entry.attempts = 0
            const cred = this.credentialManager.credential()
            const selfNodeId = this._getSelfNodeId()
            const challengeIdI = crypto.randomUUID()
            const nonceI = crypto.randomBytes(32).toString('hex')
            const issuedAt = Date.now()

            entry.pendingChallenge = { challengeIdI, nonceI, issuedAt }
            if (entry.handshakeTimer) {
                clearTimeout(entry.handshakeTimer)
            }
            entry.handshakeTimer = setTimeout(() => {
                entry.handshakeTimer = null
                if (!ws.isAuthenticatedPeer && ws.readyState === WebSocket.OPEN) {
                    ws.close(1008, 'Peer handshake timeout')
                }
            }, this.handshakeTtlMs)
            if (typeof entry.handshakeTimer.unref === 'function') {
                entry.handshakeTimer.unref()
            }

            this._safeSend(ws, {
                peerHello: true,
                protocol: PEER_PROTOCOL_VERSION,
                nodeId: selfNodeId,
                publicKey: cred.publicKey,
                challengeIdI,
                nonceI,
                issuedAt,
                url: this.publicUrl,
                chainLength: this.chain.getLength(),
                lastBlockHash: this.chain.getLastBlockHash()
            })
        })

        ws.on('message', async raw => {
            let msg
            try {
                const text = Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw)
                msg = JSON.parse(text)
            } catch (_) {
                ws._malformedCount = (ws._malformedCount || 0) + 1
                if (ws._malformedCount >= 3 || !ws.isAuthenticatedPeer) {
                    ws.terminate()
                }
                return
            }

            try {
                await this.handlePeerMessage(ws, msg, entry)
            } catch (_) {
                if (!ws.isAuthenticatedPeer) {
                    ws.terminate()
                }
            }
        })

        ws.on('close', () => {
            if (entry.handshakeTimer) {
                clearTimeout(entry.handshakeTimer)
                entry.handshakeTimer = null
            }
            entry.pendingChallenge = null
            entry.verifiedResponder = null

            const closedNodeId = entry.nodeId
            const active = closedNodeId ? this.activePeersByNodeId.get(closedNodeId) : null
            if (active && active.ws === ws) {
                this.activePeersByNodeId.delete(closedNodeId)
                this._clearPresenceForNode(closedNodeId)
                this._clearRemoteRoomsForNode(closedNodeId)
            }

            entry.ws = null
            if (!this._stopped && this.configuredBackbones.has(targetUrl) && !entry.suppressReconnect) {
                if (!closedNodeId || !this._hasConnectedNode(closedNodeId)) {
                    this._scheduleReconnect(entry)
                }
            }
            entry.suppressReconnect = false
        })

        ws.on('error', () => {
            // handled by close event
        })

        return true
    }

    _scheduleReconnect(entry) {
        if (this._stopped || entry.reconnectTimer) {
            return
        }
        entry.attempts = Math.min((entry.attempts || 0) + 1, 5)
        const delayMs = Math.min(2000 * Math.pow(1.5, entry.attempts - 1), 15000)
        entry.reconnectTimer = setTimeout(() => {
            entry.reconnectTimer = null
            if (!this._stopped && this.configuredBackbones.has(entry.url)) {
                void this.connectPeer(entry.url)
            }
        }, delayMs)
        if (typeof entry.reconnectTimer.unref === 'function') {
            entry.reconnectTimer.unref()
        }
    }

    async _absorbDiscoveredPeers(peersList) {
        if (this._stopped || !this.allowAutoPeerDiscovery || !Array.isArray(peersList)) {
            return
        }
        for (const discoveredUrl of peersList.slice(0, this.maxBackbones)) {
            if (this._stopped) {
                return
            }
            const resolved = await this.resolveAndValidatePeerUrl(discoveredUrl)
            if (!resolved || resolved.url === this.publicUrl) {
                continue
            }
            this._rememberBackboneUrl(resolved.url)
            if (!this._hasPeerUrl(resolved.url)) {
                await this.connectPeer(resolved.url, { resolved })
            }
        }
    }

    _clearPresenceForNode(nodeId) {
        if (!nodeId) {
            return
        }
        for (const [identityId, nodeSet] of this.remoteOnlineUsers.entries()) {
            if (nodeSet.has(nodeId)) {
                nodeSet.delete(nodeId)
                if (nodeSet.size === 0) {
                    this.remoteOnlineUsers.delete(identityId)
                    this.onRemotePresence({ key: identityId, online: false })
                }
            }
        }
    }

    _clearRemoteRoomsForNode(nodeId) {
        if (!nodeId) {
            return
        }
        for (const [broadcaster, ownerNodeId] of this.remoteRoomSources.entries()) {
            if (ownerNodeId === nodeId) {
                this.remoteRoomSources.delete(broadcaster)
                this.onRemoteRoomLeave(broadcaster)
            }
        }
    }

    removeInboundPeer(ws) {
        if (!ws) {
            return
        }
        const pending = this.pendingInboundHandshakes.get(ws)
        if (pending) {
            if (pending.timer) {
                clearTimeout(pending.timer)
            }
            this.pendingInboundHandshakes.delete(ws)
        }

        const entry = this.inboundPeers.get(ws)
        this.inboundPeers.delete(ws)

        const nodeId = (entry && entry.nodeId) || ws.peerNodeId
        if (nodeId) {
            const active = this.activePeersByNodeId.get(nodeId)
            if (active && active.ws === ws) {
                this.activePeersByNodeId.delete(nodeId)
                this._clearPresenceForNode(nodeId)
                this._clearRemoteRoomsForNode(nodeId)
            }
        }
    }

    _registerActivePeer(nodeId, ws, direction) {
        const selfNodeId = this._getSelfNodeId()
        const existing = this.activePeersByNodeId.get(nodeId)
        if (existing && existing.ws !== ws && existing.ws.readyState === WebSocket.OPEN && existing.ws.isAuthenticatedPeer) {
            // If same direction (e.g. second inbound pretending or reconnecting while active), reject duplicate
            if (existing.direction === direction) {
                return { accepted: false, reason: 'Duplicate peer nodeId' }
            }
            // Symmetric cross-connection tie-breaker: lower nodeId keeps outbound, higher nodeId keeps inbound
            const preferOutbound = selfNodeId < nodeId
            const keepNew = (direction === 'outbound' && preferOutbound) || (direction === 'inbound' && !preferOutbound)
            if (!keepNew) {
                return { accepted: false, reason: 'Duplicate peer nodeId (tie-break)' }
            }
            // Replace older socket without clearing presence
            this.activePeersByNodeId.set(nodeId, { ws, direction })
            if (existing.direction === 'inbound') {
                this.inboundPeers.delete(existing.ws)
            }
            try {
                existing.ws.close(1008, 'Superseded by deterministic peer link')
            } catch (_) {}
            return { accepted: true }
        }
        this.activePeersByNodeId.set(nodeId, { ws, direction })
        return { accepted: true }
    }

    isPeerProtocolMessage(message) {
        if (!message || typeof message !== 'object') {
            return false
        }
        for (const key of PEER_MESSAGE_KEYS) {
            if (Object.prototype.hasOwnProperty.call(message, key)) {
                return true
            }
        }
        return false
    }

    async handlePeerMessage(ws, message, outboundEntry = null) {
        if (!this.isPeerProtocolMessage(message)) {
            return false
        }

        // Users cannot send peer protocol messages
        if (ws.role === 'user') {
            ws.close(1008, 'Forbidden peer protocol message')
            return true
        }

        const selfCred = this.credentialManager.credential()
        const selfNodeId = this._getSelfNodeId()

        // 1. Handshake Step 1: Inbound receives peerHello
        if (message.peerHello) {
            if (outboundEntry || ws.isAuthenticatedPeer || ws._peerHandshaking || this.pendingInboundHandshakes.has(ws)) {
                ws.close(1008, 'Unexpected peerHello')
                return true
            }
            if (message.protocol !== PEER_PROTOCOL_VERSION) {
                ws.close(1008, 'Unsupported peer protocol version')
                return true
            }
            if (!message.challengeIdI || typeof message.challengeIdI !== 'string' ||
                !message.nonceI || !HEX_64_RE.test(String(message.nonceI))) {
                ws.close(1008, 'Invalid peerHello challenge parameters')
                return true
            }
            const helloIssuedAt = Number(message.issuedAt)
            if (!Number.isFinite(helloIssuedAt) || Math.abs(Date.now() - helloIssuedAt) > this.maxClockSkewMs) {
                ws.close(1008, 'Stale peerHello timestamp')
                return true
            }

            ws._peerHandshaking = true
            let verifiedKeyInfo
            try {
                verifiedKeyInfo = await this._importAndVerifyPeerKey(message.nodeId, message.publicKey)
            } catch (err) {
                Logger.warn('federation.handshake.rejected', {
                    direction: 'inbound',
                    step: 'peerHello',
                    nodeId: message.nodeId || null,
                    error: err && err.message
                })
                ws._peerHandshaking = false
                ws.close(1008, 'Invalid peer identity')
                return true
            }

            if (ws._claimedPeerNodeId && ws._claimedPeerNodeId !== verifiedKeyInfo.normalizedId) {
                ws._peerHandshaking = false
                ws.close(1008, 'Header nodeId mismatch')
                return true
            }

            const challengeIdR = crypto.randomUUID()
            const nonceR = crypto.randomBytes(32).toString('hex')
            const issuedAt = Date.now()
            const expiresAt = issuedAt + this.handshakeTtlMs

            const resolvedPeerUrl = message.url
                ? await this.resolveAndValidatePeerUrl(message.url)
                : null
            const validatedPeerUrl = resolvedPeerUrl ? resolvedPeerUrl.url : null
            if (ws.readyState !== WebSocket.OPEN) {
                ws._peerHandshaking = false
                return true
            }

            const timer = setTimeout(() => {
                this.pendingInboundHandshakes.delete(ws)
                if (!ws.isAuthenticatedPeer && ws.readyState === WebSocket.OPEN) {
                    ws.close(1008, 'Peer handshake timeout')
                }
            }, this.handshakeTtlMs)
            if (typeof timer.unref === 'function') {
                timer.unref()
            }

            this.pendingInboundHandshakes.set(ws, {
                peerNodeId: verifiedKeyInfo.normalizedId,
                peerPublicKey: verifiedKeyInfo.publicKey,
                importedPublicKey: verifiedKeyInfo.importedKey,
                peerUrl: validatedPeerUrl,
                chainLength: Number(message.chainLength) || 0,
                lastBlockHash: typeof message.lastBlockHash === 'string' ? message.lastBlockHash : null,
                challengeIdI: message.challengeIdI,
                nonceI: String(message.nonceI).toLowerCase(),
                challengeIdR,
                nonceR,
                issuedAt,
                expiresAt,
                timer
            })

            ws.role = 'peer-handshaking'
            ws.isPeer = true
            ws.isAuthenticatedPeer = false

            const responderPayload = this._buildPeerAuthPayload({
                signerRole: 'responder',
                signerId: selfNodeId,
                peerId: verifiedKeyInfo.normalizedId,
                challengeIdI: message.challengeIdI,
                nonceI: String(message.nonceI).toLowerCase(),
                challengeIdR,
                nonceR,
                issuedAt,
                expiresAt
            })
            const signatureR = await this._signPeerPayload(responderPayload)

            if (ws.readyState !== WebSocket.OPEN || !this.pendingInboundHandshakes.has(ws)) {
                return true
            }

            this._safeSend(ws, {
                peerChallenge: true,
                protocol: PEER_PROTOCOL_VERSION,
                nodeId: selfNodeId,
                publicKey: selfCred.publicKey,
                challengeIdI: message.challengeIdI,
                challengeIdR,
                nonceR,
                issuedAt,
                expiresAt,
                signature: signatureR
            })
            return true
        }

        // 2. Handshake Step 2: Outbound receives peerChallenge from responder
        if (message.peerChallenge) {
            if (!outboundEntry || outboundEntry.ws !== ws || ws.isAuthenticatedPeer) {
                ws.close(1008, 'Unexpected peerChallenge')
                return true
            }
            const pending = outboundEntry.pendingChallenge
            outboundEntry.pendingChallenge = null // consume synchronously
            if (!pending) {
                ws.close(1008, 'No pending outbound challenge')
                return true
            }
            if (message.protocol !== PEER_PROTOCOL_VERSION ||
                message.challengeIdI !== pending.challengeIdI ||
                !message.challengeIdR || typeof message.challengeIdR !== 'string' ||
                !message.nonceR || !HEX_64_RE.test(String(message.nonceR))) {
                ws.close(1008, 'Malformed peerChallenge')
                return true
            }

            const respIssuedAt = Number(message.issuedAt)
            const respExpiresAt = Number(message.expiresAt)
            if (!Number.isFinite(respIssuedAt) || !Number.isFinite(respExpiresAt) ||
                Date.now() > respExpiresAt ||
                Math.abs(Date.now() - respIssuedAt) > this.maxClockSkewMs ||
                (respExpiresAt - respIssuedAt) > (this.handshakeTtlMs + 5000)) {
                ws.close(1008, 'Expired or invalid peerChallenge window')
                return true
            }

            let verifiedResponderKey
            try {
                verifiedResponderKey = await this._importAndVerifyPeerKey(message.nodeId, message.publicKey)
            } catch (err) {
                Logger.warn('federation.handshake.rejected', {
                    direction: 'outbound',
                    step: 'peerChallenge',
                    nodeId: message.nodeId || null,
                    error: err && err.message
                })
                ws.close(1008, 'Invalid or unauthorized responder identity')
                return true
            }

            const expectedResponderPayload = this._buildPeerAuthPayload({
                signerRole: 'responder',
                signerId: verifiedResponderKey.normalizedId,
                peerId: selfNodeId,
                challengeIdI: pending.challengeIdI,
                nonceI: pending.nonceI,
                challengeIdR: message.challengeIdR,
                nonceR: String(message.nonceR).toLowerCase(),
                issuedAt: respIssuedAt,
                expiresAt: respExpiresAt
            })

            const sigValid = await this._verifyPeerSignature(
                verifiedResponderKey.importedKey,
                message.signature,
                expectedResponderPayload
            )
            if (!sigValid) {
                ws.close(1008, 'Invalid peerChallenge signature')
                return true
            }

            outboundEntry.verifiedResponder = {
                nodeId: verifiedResponderKey.normalizedId,
                publicKey: verifiedResponderKey.publicKey,
                importedPublicKey: verifiedResponderKey.importedKey,
                challengeIdI: pending.challengeIdI,
                nonceI: pending.nonceI,
                challengeIdR: message.challengeIdR,
                nonceR: String(message.nonceR).toLowerCase(),
                issuedAt: respIssuedAt,
                expiresAt: respExpiresAt
            }

            const initiatorPayload = this._buildPeerAuthPayload({
                signerRole: 'initiator',
                signerId: selfNodeId,
                peerId: verifiedResponderKey.normalizedId,
                challengeIdI: pending.challengeIdI,
                nonceI: pending.nonceI,
                challengeIdR: message.challengeIdR,
                nonceR: String(message.nonceR).toLowerCase(),
                issuedAt: respIssuedAt,
                expiresAt: respExpiresAt
            })
            const signatureI = await this._signPeerPayload(initiatorPayload)

            if (ws.readyState !== WebSocket.OPEN || outboundEntry.ws !== ws) {
                return true
            }

            this._safeSend(ws, {
                peerAuth: true,
                protocol: PEER_PROTOCOL_VERSION,
                challengeIdR: message.challengeIdR,
                signature: signatureI,
                peers: this.getBackboneUrls()
            })
            return true
        }

        // 3. Handshake Step 3: Inbound receives peerAuth from initiator
        if (message.peerAuth) {
            if (outboundEntry || ws.isAuthenticatedPeer) {
                ws.close(1008, 'Unexpected peerAuth')
                return true
            }
            const pending = this.pendingInboundHandshakes.get(ws)
            this.pendingInboundHandshakes.delete(ws) // single-use: delete before async verify
            if (pending && pending.timer) {
                clearTimeout(pending.timer)
            }
            ws._peerHandshaking = false

            if (!pending || message.protocol !== PEER_PROTOCOL_VERSION || message.challengeIdR !== pending.challengeIdR) {
                ws.close(1008, 'Invalid or unknown peerAuth challenge')
                return true
            }
            if (Date.now() > pending.expiresAt) {
                ws.close(1008, 'Peer challenge expired')
                return true
            }

            const expectedInitiatorPayload = this._buildPeerAuthPayload({
                signerRole: 'initiator',
                signerId: pending.peerNodeId,
                peerId: selfNodeId,
                challengeIdI: pending.challengeIdI,
                nonceI: pending.nonceI,
                challengeIdR: pending.challengeIdR,
                nonceR: pending.nonceR,
                issuedAt: pending.issuedAt,
                expiresAt: pending.expiresAt
            })

            const isValid = await this._verifyPeerSignature(
                pending.importedPublicKey,
                message.signature,
                expectedInitiatorPayload
            )
            if (!isValid) {
                ws.close(1008, 'Invalid peerAuth signature')
                return true
            }

            const welcomeChainLength = this.chain.getLength()
            const welcomeLastBlockHash = this.chain.getLastBlockHash() || ''
            const welcomePeers = this.getBackboneUrls()
            const welcomeIssuedAt = Date.now()
            const welcomeExpiresAt = welcomeIssuedAt + this.handshakeTtlMs
            const welcomePayload = this._buildPeerWelcomePayload({
                signerId: selfNodeId,
                peerId: pending.peerNodeId,
                challengeIdI: pending.challengeIdI,
                nonceI: pending.nonceI,
                challengeIdR: pending.challengeIdR,
                nonceR: pending.nonceR,
                issuedAt: welcomeIssuedAt,
                expiresAt: welcomeExpiresAt,
                chainLength: welcomeChainLength,
                lastBlockHash: welcomeLastBlockHash,
                peers: welcomePeers
            })
            const signatureW = await this._signPeerPayload(welcomePayload)

            if (ws.readyState !== WebSocket.OPEN) {
                return true
            }

            const reg = this._registerActivePeer(pending.peerNodeId, ws, 'inbound')
            if (!reg.accepted) {
                ws.close(1008, reg.reason)
                return true
            }

            ws.role = 'peer'
            ws.isPeer = true
            ws.isAuthenticatedPeer = true
            ws.peerNodeId = pending.peerNodeId
            if (typeof ws._clearAuthTimeout === 'function') {
                ws._clearAuthTimeout()
            }

            if (pending.peerUrl) {
                this._rememberBackboneUrl(pending.peerUrl)
            }

            this.inboundPeers.set(ws, {
                ws,
                nodeId: pending.peerNodeId,
                publicKey: pending.peerPublicKey,
                url: pending.peerUrl,
                chainLength: pending.chainLength,
                lastBlockHash: pending.lastBlockHash
            })
            Logger.info('federation.peer.connected', {
                direction: 'inbound',
                peerNodeId: pending.peerNodeId,
                chainLength: pending.chainLength
            })

            this._safeSend(ws, {
                peerWelcome: true,
                protocol: PEER_PROTOCOL_VERSION,
                authenticated: true,
                nodeId: selfNodeId,
                challengeIdI: pending.challengeIdI,
                challengeIdR: pending.challengeIdR,
                issuedAt: welcomeIssuedAt,
                expiresAt: welcomeExpiresAt,
                chainLength: welcomeChainLength,
                lastBlockHash: welcomeLastBlockHash,
                peers: welcomePeers,
                signature: signatureW
            })

            if (Array.isArray(message.peers)) {
                await this._absorbDiscoveredPeers(message.peers)
            }

            if (pending.peerUrl) {
                const hopId = crypto.randomUUID()
                this._trackHop(hopId)
                this._gossip({
                    peerAnnounce: true,
                    url: pending.peerUrl,
                    nodeId: pending.peerNodeId,
                    hopId,
                    ttl: DEFAULT_GOSSIP_TTL
                }, ws)
            }

            this._maybeRequestSync(ws, pending.chainLength, pending.lastBlockHash)
            return true
        }

        // 4. Handshake Step 4: Outbound receives cryptographically signed peerWelcome confirmation
        if (message.peerWelcome) {
            if (!outboundEntry || outboundEntry.ws !== ws || ws.isAuthenticatedPeer) {
                ws.close(1008, 'Unexpected peerWelcome')
                return true
            }
            const verified = outboundEntry.verifiedResponder
            outboundEntry.verifiedResponder = null // single-use
            if (!verified ||
                !verified.importedPublicKey ||
                message.protocol !== PEER_PROTOCOL_VERSION ||
                message.authenticated !== true ||
                String(message.nodeId || '').toLowerCase() !== verified.nodeId ||
                message.challengeIdI !== verified.challengeIdI ||
                message.challengeIdR !== verified.challengeIdR ||
                !Array.isArray(message.peers) ||
                typeof message.signature !== 'string') {
                ws.close(1008, 'Unverified peerWelcome')
                return true
            }


            const welcomeIssuedAt = Number(message.issuedAt)
            const welcomeExpiresAt = Number(message.expiresAt)
            const now = Date.now()
            if (!Number.isFinite(welcomeIssuedAt) ||
                !Number.isFinite(welcomeExpiresAt) ||
                now > welcomeExpiresAt ||
                now > verified.expiresAt ||
                Math.abs(now - welcomeIssuedAt) > this.maxClockSkewMs ||
                (welcomeExpiresAt - welcomeIssuedAt) > (this.handshakeTtlMs + 5000)) {
                ws.close(1008, 'Expired or invalid peerWelcome window')
                return true
            }

            const expectedWelcomePayload = this._buildPeerWelcomePayload({
                signerId: verified.nodeId,
                peerId: selfNodeId,
                challengeIdI: verified.challengeIdI,
                nonceI: verified.nonceI,
                challengeIdR: verified.challengeIdR,
                nonceR: verified.nonceR,
                issuedAt: welcomeIssuedAt,
                expiresAt: welcomeExpiresAt,
                chainLength: Number(message.chainLength) || 0,
                lastBlockHash: typeof message.lastBlockHash === 'string' ? message.lastBlockHash : '',
                peers: message.peers
            })

            const welcomeSigValid = await this._verifyPeerSignature(
                verified.importedPublicKey,
                message.signature,
                expectedWelcomePayload
            )
            if (!welcomeSigValid) {
                ws.close(1008, 'Invalid peerWelcome signature')
                return true
            }

            if (ws.readyState !== WebSocket.OPEN || outboundEntry.ws !== ws) {
                return true
            }

            if (outboundEntry.handshakeTimer) {
                clearTimeout(outboundEntry.handshakeTimer)
                outboundEntry.handshakeTimer = null
            }

            const reg = this._registerActivePeer(verified.nodeId, ws, 'outbound')
            if (!reg.accepted) {
                outboundEntry.suppressReconnect = true
                ws.close(1008, reg.reason)
                return true
            }

            ws.role = 'peer'
            ws.isPeer = true
            ws.isAuthenticatedPeer = true
            ws.peerNodeId = verified.nodeId
            outboundEntry.nodeId = verified.nodeId
            outboundEntry.chainLength = Number(message.chainLength) || 0
            outboundEntry.lastBlockHash = typeof message.lastBlockHash === 'string' ? message.lastBlockHash : null
            Logger.info('federation.peer.connected', {
                direction: 'outbound',
                peerNodeId: verified.nodeId,
                url: outboundEntry.url,
                chainLength: outboundEntry.chainLength
            })

            await this._absorbDiscoveredPeers(message.peers)
            this._sendStateSnapshot(ws, { requestPeerState: true })
            this._maybeRequestSync(ws, message.chainLength, message.lastBlockHash)
            return true
        }

        // STRICT GATE: All post-handshake federation messages require a fully authenticated peer session
        if (ws.role !== 'peer' || !ws.isPeer || !ws.isAuthenticatedPeer || !ws.peerNodeId) {
            ws.close(1008, 'Peer authentication required')
            return true
        }

        if (!this._checkPeerMessageRate(ws)) {
            ws.close(1008, 'Peer rate limit exceeded')
            return true
        }

        const nextTtl = (message.ttl === undefined ? DEFAULT_GOSSIP_TTL : Number(message.ttl)) - 1

        // 5. Peer Discovery Gossip
        if (message.peerAnnounce && message.url) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            const resolved = await this.resolveAndValidatePeerUrl(message.url)
            if (!resolved) {
                return true
            }
            const validatedUrl = resolved.url
            const announcedNodeId = message.nodeId ? String(message.nodeId).toLowerCase() : null
            if (this.allowAutoPeerDiscovery && announcedNodeId !== selfNodeId && validatedUrl !== this.publicUrl) {
                this._rememberBackboneUrl(validatedUrl)
                if ((!announcedNodeId || !this._hasConnectedNode(announcedNodeId)) && !this._hasPeerUrl(validatedUrl)) {
                    await this.connectPeer(validatedUrl, { resolved })
                }
            }
            if (nextTtl > 0) {
                this._gossip({
                    peerAnnounce: true,
                    url: validatedUrl,
                    nodeId: announcedNodeId,
                    hopId: message.hopId,
                    ttl: nextTtl
                }, ws)
            }
            return true
        }

        // 6. Chunked & Delta Chain Sync Request & Response
        if (message.peerSyncRequest) {
            const totalLength = this.chain.getLength()
            const reqFromIndex = Math.max(1, Number(message.fromIndex) || 1)
            const knownLength = Number(message.knownLength) || 0
            const knownLastHash = typeof message.knownLastHash === 'string' ? message.knownLastHash : null

            let fromIndex = reqFromIndex
            let isDelta = Boolean(message.isDelta)

            if (reqFromIndex === 1 && knownLength > 0 && knownLastHash && knownLength < totalLength) {
                const anchorRaw = this.chain.getBlockByIndex(knownLength)
                if (anchorRaw && anchorRaw.length === 258 && anchorRaw.slice(-64) === knownLastHash) {
                    fromIndex = knownLength + 1
                    isDelta = true
                }
            }

            const blocks = fromIndex <= totalLength
                ? this.chain.getBlocksSlice(fromIndex, this.syncChunkSize)
                : []
            const hasMore = (fromIndex - 1 + blocks.length) < totalLength
            this._safeSend(ws, {
                peerChainSync: true,
                nodeId: selfNodeId,
                fromIndex,
                totalLength,
                hasMore,
                isDelta,
                blocks
            })
            return true
        }

        if (message.peerChainSync && Array.isArray(message.blocks)) {
            const fromIndex = Math.max(1, Number(message.fromIndex) || 1)
            const hasMore = Boolean(message.hasMore)
            const isDelta = Boolean(message.isDelta)

            if (message.blocks.length > this.maxSyncBlocks) {
                ws.close(1008, 'peerChainSync exceeds maxSyncBlocks')
                return true
            }
            for (const raw of message.blocks) {
                if (typeof raw !== 'string' || raw.length !== 258) {
                    Logger.warn('federation.sync.invalid_block_format', { peerNodeId: ws.peerNodeId })
                    return true
                }
            }

            if (isDelta) {
                const localLen = this.chain.getLength()
                if (!Array.isArray(ws._pendingDeltaBlocks)) {
                    if (fromIndex !== localLen + 1) {
                        this._safeSend(ws, { peerSyncRequest: true, fromIndex: 1 })
                        return true
                    }
                    ws._pendingDeltaStart = fromIndex
                    ws._pendingDeltaBlocks = [...message.blocks]
                } else if (fromIndex === ws._pendingDeltaStart + ws._pendingDeltaBlocks.length) {
                    ws._pendingDeltaBlocks.push(...message.blocks)
                } else {
                    ws._pendingDeltaBlocks = null
                    ws._pendingDeltaStart = null
                    this._safeSend(ws, { peerSyncRequest: true, fromIndex: 1 })
                    return true
                }

                if (ws._pendingDeltaBlocks.length > this.maxSyncBlocks) {
                    ws._pendingDeltaBlocks = null
                    ws._pendingDeltaStart = null
                    ws.close(1008, 'peerChainSync delta exceeds maxSyncBlocks')
                    return true
                }

                if (hasMore && message.blocks.length > 0) {
                    this._safeSend(ws, {
                        peerSyncRequest: true,
                        fromIndex: ws._pendingDeltaStart + ws._pendingDeltaBlocks.length,
                        isDelta: true
                    })
                    return true
                }

                const deltaBlocks = ws._pendingDeltaBlocks
                ws._pendingDeltaBlocks = null
                ws._pendingDeltaStart = null

                for (const raw of deltaBlocks) {
                    const added = this.chain.addBlock(raw)
                    if (!added) {
                        Logger.warn('federation.sync.delta_fallback_full', { peerNodeId: ws.peerNodeId })
                        this._safeSend(ws, { peerSyncRequest: true, fromIndex: 1 })
                        return true
                    }
                    this._trackBlockHash(raw.slice(-64))
                }
                this._refreshPeerChainState(ws)
                const newBlock = this.credentialManager.ensureOnChain(this.chain)
                if (newBlock && newBlock.raw) {
                    this.broadcastBlock(newBlock.raw)
                }
                Logger.info('federation.sync.delta_applied', {
                    peerNodeId: ws.peerNodeId,
                    blocksAppended: deltaBlocks.length,
                    chainLength: this.chain.getLength()
                })
                return true
            }

            let fullBlocks = null
            if (fromIndex === 1 && !hasMore) {
                ws._pendingSyncBlocks = null
                fullBlocks = message.blocks
            } else {
                if (fromIndex === 1) {
                    ws._pendingSyncBlocks = [...message.blocks]
                } else if (Array.isArray(ws._pendingSyncBlocks) && fromIndex === ws._pendingSyncBlocks.length + 1) {
                    ws._pendingSyncBlocks.push(...message.blocks)
                } else {
                    ws._pendingSyncBlocks = null
                    return true
                }

                if (ws._pendingSyncBlocks.length > this.maxSyncBlocks) {
                    ws._pendingSyncBlocks = null
                    ws.close(1008, 'peerChainSync exceeds maxSyncBlocks')
                    return true
                }

                if (hasMore && message.blocks.length > 0) {
                    this._safeSend(ws, {
                        peerSyncRequest: true,
                        fromIndex: ws._pendingSyncBlocks.length + 1
                    })
                    return true
                }

                fullBlocks = ws._pendingSyncBlocks
                ws._pendingSyncBlocks = null
            }

            if (fullBlocks && fullBlocks.length > 0) {
                const localParsedBefore = this.chain.getAllParsedBlocks()
                const replaced = this.chain.replaceChain(fullBlocks, true)
                if (replaced) {
                    this._refreshPeerChainState(ws)
                    const incomingKeySet = new Set()
                    for (const raw of fullBlocks) {
                        this._trackBlockHash(raw.slice(-64))
                        const parsed = typeof this.chain.parseBlock === 'function' ? this.chain.parseBlock(raw) : null
                        if (parsed) {
                            incomingKeySet.add(`${parsed.x}:${parsed.y}`)
                        }
                    }
                    const newBlock = this.credentialManager.ensureOnChain(this.chain)
                    if (newBlock && newBlock.raw) {
                        this.broadcastBlock(newBlock.raw)
                    }
                    // Fork reconciliation: re-mine any public keys present on discarded local fork onto winning chain
                    for (const prevBlock of localParsedBefore) {
                        const keyPairId = `${prevBlock.x}:${prevBlock.y}`
                        if (!incomingKeySet.has(keyPairId) && !this.chain.findByPublicKey(prevBlock.x, prevBlock.y)) {
                            const reMined = typeof this.chain.addBlockAsync === 'function'
                                ? await this.chain.addBlockAsync([prevBlock.x, prevBlock.y])
                                : this.chain.addBlock([prevBlock.x, prevBlock.y])
                            if (reMined && !reMined.alreadyExists && reMined.raw) {
                                incomingKeySet.add(keyPairId)
                                this.broadcastBlock(reMined.raw)
                                Logger.info('federation.fork.key_reconciled', {
                                    peerNodeId: ws.peerNodeId,
                                    newBlockHash: reMined.h
                                })
                            }
                        }
                    }
                    Logger.info('federation.sync.chain_replaced', {
                        peerNodeId: ws.peerNodeId,
                        chainLength: this.chain.getLength()
                    })
                }
            }
            return true
        }

        // 7. New Block Gossip
        if (message.peerNewBlock && typeof message.peerNewBlock === 'string') {
            const rawBlock = message.peerNewBlock
            if (rawBlock.length !== 258) {
                Logger.warn('federation.block.invalid_length', { peerNodeId: ws.peerNodeId, length: rawBlock.length })
                return true
            }
            const blockHash = rawBlock.slice(-64)
            if (this.seenBlocks.has(blockHash) || this.chain.getBlockByHash(blockHash)) {
                this._trackBlockHash(blockHash)
                return true
            }

            const added = this.chain.addBlock(rawBlock)
            if (added) {
                this._trackBlockHash(blockHash)
                this.broadcastBlock(rawBlock, ws)
            } else {
                Logger.warn('federation.block.sync_fallback', { peerNodeId: ws.peerNodeId, blockHash })
                this._safeSend(ws, { peerSyncRequest: true, fromIndex: 1 })
            }
            return true
        }

        // 8. State Snapshot Reconciliation on Link Establishment
        if (message.peerStateSnapshot) {
            if (Array.isArray(message.rooms)) {
                for (const room of message.rooms) {
                    if (room && typeof room === 'object' && room.broadcaster && !this.remoteRoomSources.has(room.broadcaster)) {
                        const accepted = this.onRemoteRoomCreate(room)
                        if (accepted !== false) {
                            this.remoteRoomSources.set(room.broadcaster, ws.peerNodeId)
                        }
                    }
                }
            }
            if (Array.isArray(message.onlineUsers)) {
                for (const id of message.onlineUsers) {
                    const targetId = String(id || '')
                    if (!targetId) {
                        continue
                    }
                    let nodeSet = this.remoteOnlineUsers.get(targetId)
                    const wasOffline = !nodeSet || nodeSet.size === 0
                    if (!nodeSet) {
                        nodeSet = new Set()
                        this.remoteOnlineUsers.set(targetId, nodeSet)
                    }
                    nodeSet.add(ws.peerNodeId)
                    if (wasOffline) {
                        this.onRemotePresence({ key: targetId, online: true })
                    }
                }
            }
            if (message.requestPeerState) {
                this._sendStateSnapshot(ws, { requestPeerState: false })
            }
            return true
        }

        // 9. Cross-server Room, Presence & Signaling Relay
        if (message.peerRoomCreate && message.room && typeof message.room === 'object' && message.room.broadcaster) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            if (this.remoteRoomSources.has(message.room.broadcaster)) {
                return true
            }
            const accepted = this.onRemoteRoomCreate(message.room)
            if (accepted === false) {
                return true
            }
            this.remoteRoomSources.set(message.room.broadcaster, ws.peerNodeId)
            if (nextTtl > 0) {
                this._gossip({ peerRoomCreate: true, room: message.room, hopId: message.hopId, ttl: nextTtl }, ws)
            }
            return true
        }

        if (message.peerRoomLeave && message.broadcaster) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            const ownerNode = this.remoteRoomSources.get(message.broadcaster)
            if (ownerNode && ownerNode !== ws.peerNodeId) {
                return true
            }
            this.remoteRoomSources.delete(message.broadcaster)
            this.onRemoteRoomLeave(message.broadcaster)
            if (nextTtl > 0) {
                this._gossip({ peerRoomLeave: true, broadcaster: message.broadcaster, hopId: message.hopId, ttl: nextTtl }, ws)
            }
            return true
        }

        if (message.peerUserPresence && message.key) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            // Always attribute remote presence to the authenticated peer socket, never trust spoofed message.nodeId
            const originNodeId = ws.peerNodeId
            let nodeSet = this.remoteOnlineUsers.get(message.key)
            if (message.online) {
                const wasOffline = !nodeSet || nodeSet.size === 0
                if (!nodeSet) {
                    nodeSet = new Set()
                    this.remoteOnlineUsers.set(message.key, nodeSet)
                }
                nodeSet.add(originNodeId)
                if (wasOffline) {
                    this.onRemotePresence({ key: message.key, online: true })
                }
            } else if (nodeSet) {
                nodeSet.delete(originNodeId)
                if (nodeSet.size === 0) {
                    this.remoteOnlineUsers.delete(message.key)
                    this.onRemotePresence({ key: message.key, online: false })
                }
            }
            if (nextTtl > 0) {
                this._gossip({
                    peerUserPresence: true,
                    key: message.key,
                    online: Boolean(message.online),
                    nodeId: originNodeId,
                    hopId: message.hopId,
                    ttl: nextTtl
                }, ws)
            }
            return true
        }

        if (message.peerSignal && message.target && message.payload) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            const deliveredLocally = this.onRemoteSignal(message.target, message.payload)
            if (!deliveredLocally && nextTtl > 0) {
                this._sendSignalToPeers(
                    {
                        peerSignal: true,
                        target: message.target,
                        payload: message.payload,
                        hopId: message.hopId,
                        ttl: nextTtl
                    },
                    message.target,
                    ws
                )
            }
            return true
        }

        return true
    }

    _sendStateSnapshot(ws, { requestPeerState = false } = {}) {
        try {
            const snapshot = this.getLocalStateSnapshot()
            const rooms = Array.isArray(snapshot && snapshot.rooms) ? snapshot.rooms : []
            const onlineUsers = Array.isArray(snapshot && snapshot.onlineUsers) ? snapshot.onlineUsers : []
            if (requestPeerState || rooms.length > 0 || onlineUsers.length > 0) {
                this._safeSend(ws, {
                    peerStateSnapshot: true,
                    rooms,
                    onlineUsers,
                    ...(requestPeerState ? { requestPeerState: true } : {})
                })
            }
        } catch (_) {}
    }

    // Atualiza o tamanho e o último hash registrados para o peer ligado a este socket,
    // depois que a cadeia local muda por sincronização. Sem isso, o valor do handshake fica defasado.
    _refreshPeerChainState(ws) {
        const length = this.chain.getLength()
        const lastHash = this.chain.getLastBlockHash()
        const inbound = this.inboundPeers.get(ws)
        if (inbound) {
            inbound.chainLength = length
            inbound.lastBlockHash = lastHash
        }
        for (const entry of this.outboundPeers.values()) {
            if (entry.ws === ws) {
                entry.chainLength = length
                entry.lastBlockHash = lastHash
            }
        }
    }

    _maybeRequestSync(ws, peerLength, peerLastHash) {
        const localLen = this.chain.getLength()
        const localLastHash = this.chain.getLastBlockHash()
        const pLen = Number(peerLength) || 0

        if (pLen > localLen || (pLen === localLen && peerLastHash && peerLastHash < localLastHash)) {
            if (localLen > 0 && pLen > localLen) {
                this._safeSend(ws, {
                    peerSyncRequest: true,
                    fromIndex: 1,
                    knownLength: localLen,
                    knownLastHash: localLastHash
                })
            } else {
                this._safeSend(ws, { peerSyncRequest: true, fromIndex: 1 })
            }
        }
    }

    _gossip(message, excludeWs = null) {
        for (const peerWs of this._getAllPeerSockets()) {
            if (peerWs !== excludeWs) {
                this._safeSend(peerWs, message)
            }
        }
    }

    _sendSignalToPeers(message, target, excludeWs = null) {
        const candidateNodeIds = new Set()
        const presenceNodes = this.remoteOnlineUsers.get(target)
        if (presenceNodes) {
            for (const nid of presenceNodes) {
                candidateNodeIds.add(nid)
            }
        }
        const roomOwner = this.remoteRoomSources.get(target)
        if (roomOwner) {
            candidateNodeIds.add(roomOwner)
        }

        let sentDirect = false
        for (const nid of candidateNodeIds) {
            const active = this.activePeersByNodeId.get(nid)
            if (active && active.ws && active.ws !== excludeWs && active.ws.readyState === WebSocket.OPEN && active.ws.isAuthenticatedPeer) {
                this._safeSend(active.ws, message)
                sentDirect = true
            }
        }
        if (!sentDirect) {
            this._gossip(message, excludeWs)
        }
    }

    broadcastBlock(rawBlock, excludeWs = null) {
        if (!rawBlock || typeof rawBlock !== 'string') {
            return
        }
        this._trackBlockHash(rawBlock.slice(-64))
        this._gossip({ peerNewBlock: rawBlock }, excludeWs)
    }

    broadcastRoomCreate(room) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({ peerRoomCreate: true, room, hopId, ttl: DEFAULT_GOSSIP_TTL })
    }

    broadcastRoomLeave(broadcaster) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({ peerRoomLeave: true, broadcaster, hopId, ttl: DEFAULT_GOSSIP_TTL })
    }

    forwardSignal(target, payload) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._sendSignalToPeers({ peerSignal: true, target, payload, hopId, ttl: DEFAULT_GOSSIP_TTL }, target)
    }

    broadcastUserPresence(key, online) {
        if (!key) {
            return
        }
        const selfNodeId = this._getSelfNodeId()
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({
            peerUserPresence: true,
            key,
            online: Boolean(online),
            nodeId: selfNodeId,
            hopId,
            ttl: DEFAULT_GOSSIP_TTL
        })
    }

    isUserOnlineRemotely(key) {
        const nodeSet = this.remoteOnlineUsers.get(key)
        return Boolean(nodeSet && nodeSet.size > 0)
    }
}

module.exports = FederationManager
