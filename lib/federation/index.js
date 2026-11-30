/**
 * AuthChainJS Distributed Federation & Ledger Replication Manager
 * Mutual ECDSA P-256 Node Authentication & Hardened Gossip Protocol
 * @license The MIT License (MIT)
 */

const crypto = require('node:crypto')
const { URL } = require('node:url')
const { WebSocket } = require('ws')
const Store = require('../store/')
const WebCrypto = require('../webcrypto/')
const UTILS = require('../utils/')
const AuthChallenge = require('../authchallenge/')
const Credential = require('../credential/')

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
    'peerSignal'
]

function encodeBase64Url(buffer) {
    return Buffer.from(buffer)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')
}

function isMetadataOrUnspecifiedHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '')
    if (!h) {
        return true
    }
    if (h === '0.0.0.0' || h === '::') {
        return true
    }
    if (h.startsWith('169.254.') || h.startsWith('fe80:')) {
        return true
    }
    if (h.startsWith('::ffff:')) {
        const mapped = h.slice(7)
        if (mapped === '0.0.0.0' || mapped.startsWith('169.254.')) {
            return true
        }
    }
    return false
}

function isPrivateOrLoopbackHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '')
    if (!h) {
        return true
    }
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h === '::1') {
        return true
    }
    if (h.startsWith('fc') || h.startsWith('fd')) {
        return true
    }
    const ipv4 = h.startsWith('::ffff:') ? h.slice(7) : h
    const parts = ipv4.split('.')
    if (parts.length === 4 && parts.every(p => /^\d+$/.test(p))) {
        const a = Number(parts[0])
        const b = Number(parts[1])
        if (a === 127 || a === 10 || a === 0) {
            return true
        }
        if (a === 172 && b >= 16 && b <= 31) {
            return true
        }
        if (a === 192 && b === 168) {
            return true
        }
        if (a === 169 && b === 254) {
            return true
        }
    }
    return false
}

class FederationManager {
    constructor({
        chain,
        credentialManager,
        publicUrl = null,
        backbones = [],
        peersStorePath = './security/',
        handshakeTtlMs = 10000,
        maxClockSkewMs = 60000,
        maxBackbones = 100,
        maxSyncBlocks = 50000,
        maxPeerMsgsPerWindow = 500,
        allowPrivatePeers = undefined,
        requireTlsPeers = false,
        allowedPeerIds = [],
        onRemoteRoomCreate,
        onRemoteRoomLeave,
        onRemoteSignal,
        onRemotePresence
    }) {
        this.chain = chain
        this.credentialManager = credentialManager
        this.publicUrl = publicUrl ? String(publicUrl).trim() : null
        this.handshakeTtlMs = handshakeTtlMs
        this.maxClockSkewMs = maxClockSkewMs
        this.maxBackbones = maxBackbones
        this.maxSyncBlocks = maxSyncBlocks
        this.maxPeerMsgsPerWindow = maxPeerMsgsPerWindow
        this.requireTlsPeers = Boolean(requireTlsPeers)
        this.allowPrivatePeers = allowPrivatePeers !== undefined
            ? Boolean(allowPrivatePeers)
            : (process.env.ALLOW_PRIVATE_PEERS !== undefined
                ? process.env.ALLOW_PRIVATE_PEERS === 'true'
                : process.env.NODE_ENV !== 'production')
        this.allowedPeerIds = new Set(
            (Array.isArray(allowedPeerIds) ? allowedPeerIds : [])
                .map(s => String(s || '').trim().toLowerCase())
                .filter(Boolean)
        )

        this.onRemoteRoomCreate = onRemoteRoomCreate || (() => {})
        this.onRemoteRoomLeave = onRemoteRoomLeave || (() => {})
        this.onRemoteSignal = onRemoteSignal || (() => {})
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

    validatePeerUrl(rawUrl, { isConfiguredBackbone = false } = {}) {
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
        if (isMetadataOrUnspecifiedHost(parsed.hostname)) {
            return null
        }
        if (!isConfiguredBackbone && !this.allowPrivatePeers && isPrivateOrLoopbackHost(parsed.hostname)) {
            return null
        }

        parsed.hash = ''
        return parsed.toString()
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
        if (this.allowedPeerIds.size > 0 && !this.allowedPeerIds.has(normalizedId)) {
            throw new Error('Peer nodeId is not in allowedPeerIds')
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
        for (const url of this.configuredBackbones) {
            this.connectPeer(url)
        }
    }

    stop() {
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

    connectPeer(url, options = {}) {
        const targetUrl = this.validatePeerUrl(url, options)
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

        let ws
        try {
            const selfNodeId = this._getSelfNodeId()
            const wsOptions = selfNodeId ? { headers: { 'x-authchain-node': selfNodeId } } : undefined
            ws = new WebSocket(targetUrl, wsOptions)
        } catch (err) {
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
            if (this.configuredBackbones.has(targetUrl) && !entry.suppressReconnect) {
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
        if (entry.reconnectTimer) {
            return
        }
        entry.attempts = Math.min((entry.attempts || 0) + 1, 5)
        const delayMs = Math.min(2000 * Math.pow(1.5, entry.attempts - 1), 15000)
        entry.reconnectTimer = setTimeout(() => {
            entry.reconnectTimer = null
            if (this.configuredBackbones.has(entry.url)) {
                this.connectPeer(entry.url)
            }
        }, delayMs)
        if (typeof entry.reconnectTimer.unref === 'function') {
            entry.reconnectTimer.unref()
        }
    }

    _absorbDiscoveredPeers(peersList) {
        if (!Array.isArray(peersList)) {
            return
        }
        for (const discoveredUrl of peersList.slice(0, this.maxBackbones)) {
            const validated = this.validatePeerUrl(discoveredUrl)
            if (!validated || validated === this.publicUrl) {
                continue
            }
            this._rememberBackboneUrl(validated)
            if (!this._hasPeerUrl(validated)) {
                this.connectPeer(validated)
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
                    this.onRemotePresence({ id: identityId, online: false })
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
            } catch (_) {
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

            const validatedPeerUrl = message.url ? this.validatePeerUrl(message.url) : null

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
            } catch (_) {
                ws.close(1008, 'Invalid responder identity')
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

            this._safeSend(ws, {
                peerWelcome: true,
                protocol: PEER_PROTOCOL_VERSION,
                authenticated: true,
                nodeId: selfNodeId,
                challengeIdI: pending.challengeIdI,
                challengeIdR: pending.challengeIdR,
                chainLength: this.chain.getLength(),
                lastBlockHash: this.chain.getLastBlockHash(),
                peers: this.getBackboneUrls()
            })

            if (Array.isArray(message.peers)) {
                this._absorbDiscoveredPeers(message.peers)
            }

            if (pending.peerUrl) {
                const hopId = crypto.randomUUID()
                this._trackHop(hopId)
                this._gossip({
                    peerAnnounce: true,
                    url: pending.peerUrl,
                    nodeId: pending.peerNodeId,
                    hopId
                }, ws)
            }

            this._maybeRequestSync(ws, pending.chainLength, pending.lastBlockHash)
            return true
        }

        // 4. Handshake Step 4: Outbound receives peerWelcome confirmation
        if (message.peerWelcome) {
            if (!outboundEntry || outboundEntry.ws !== ws || ws.isAuthenticatedPeer) {
                ws.close(1008, 'Unexpected peerWelcome')
                return true
            }
            const verified = outboundEntry.verifiedResponder
            outboundEntry.verifiedResponder = null // single-use
            if (!verified ||
                message.protocol !== PEER_PROTOCOL_VERSION ||
                message.authenticated !== true ||
                String(message.nodeId || '').toLowerCase() !== verified.nodeId ||
                message.challengeIdI !== verified.challengeIdI ||
                message.challengeIdR !== verified.challengeIdR) {
                ws.close(1008, 'Unverified peerWelcome')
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

            this._absorbDiscoveredPeers(message.peers)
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

        // 5. Peer Discovery Gossip
        if (message.peerAnnounce && message.url) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            const validatedUrl = this.validatePeerUrl(message.url)
            if (!validatedUrl) {
                return true
            }
            const announcedNodeId = message.nodeId ? String(message.nodeId).toLowerCase() : null
            if (announcedNodeId !== selfNodeId && validatedUrl !== this.publicUrl) {
                this._rememberBackboneUrl(validatedUrl)
                if ((!announcedNodeId || !this._hasConnectedNode(announcedNodeId)) && !this._hasPeerUrl(validatedUrl)) {
                    this.connectPeer(validatedUrl)
                }
            }
            this._gossip({
                peerAnnounce: true,
                url: validatedUrl,
                nodeId: announcedNodeId,
                hopId: message.hopId
            }, ws)
            return true
        }

        // 6. Full Chain Sync Request & Response
        if (message.peerSyncRequest) {
            this._safeSend(ws, {
                peerChainSync: true,
                nodeId: selfNodeId,
                blocks: this.chain.getAllBlocks()
            })
            return true
        }

        if (message.peerChainSync && Array.isArray(message.blocks)) {
            if (message.blocks.length > this.maxSyncBlocks) {
                ws.close(1008, 'peerChainSync exceeds maxSyncBlocks')
                return true
            }
            for (const raw of message.blocks) {
                if (typeof raw !== 'string' || raw.length !== 258) {
                    return true
                }
            }
            const replaced = this.chain.replaceChain(message.blocks, true)
            if (replaced) {
                for (const raw of message.blocks) {
                    this._trackBlockHash(raw.substr(-64, 64))
                }
                const newBlock = this.credentialManager.ensureOnChain(this.chain)
                if (newBlock && newBlock.raw) {
                    this.broadcastBlock(newBlock.raw)
                }
            }
            return true
        }

        // 7. New Block Gossip
        if (message.peerNewBlock && typeof message.peerNewBlock === 'string') {
            const rawBlock = message.peerNewBlock
            if (rawBlock.length !== 258) {
                return true
            }
            const blockHash = rawBlock.substr(-64, 64)
            if (this.seenBlocks.has(blockHash) || this.chain.getBlockByHash(blockHash)) {
                this._trackBlockHash(blockHash)
                return true
            }

            const added = this.chain.addBlock(rawBlock)
            if (added) {
                this._trackBlockHash(blockHash)
                this.broadcastBlock(rawBlock, ws)
            } else {
                this._safeSend(ws, { peerSyncRequest: true })
            }
            return true
        }

        // 8. Cross-server Room, Presence & Signaling Relay
        if (message.peerRoomCreate && message.room && typeof message.room === 'object' && message.room.broadcaster) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            this.remoteRoomSources.set(message.room.broadcaster, ws.peerNodeId)
            this.onRemoteRoomCreate(message.room)
            this._gossip({ peerRoomCreate: true, room: message.room, hopId: message.hopId }, ws)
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
            this._gossip({ peerRoomLeave: true, broadcaster: message.broadcaster, hopId: message.hopId }, ws)
            return true
        }

        if (message.peerUserPresence && message.id) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            // Always attribute remote presence to the authenticated peer socket, never trust spoofed message.nodeId
            const originNodeId = ws.peerNodeId
            let nodeSet = this.remoteOnlineUsers.get(message.id)
            if (message.online) {
                const wasOffline = !nodeSet || nodeSet.size === 0
                if (!nodeSet) {
                    nodeSet = new Set()
                    this.remoteOnlineUsers.set(message.id, nodeSet)
                }
                nodeSet.add(originNodeId)
                if (wasOffline) {
                    this.onRemotePresence({ id: message.id, online: true })
                }
            } else if (nodeSet) {
                nodeSet.delete(originNodeId)
                if (nodeSet.size === 0) {
                    this.remoteOnlineUsers.delete(message.id)
                    this.onRemotePresence({ id: message.id, online: false })
                }
            }
            this._gossip({
                peerUserPresence: true,
                id: message.id,
                online: Boolean(message.online),
                nodeId: originNodeId,
                hopId: message.hopId
            }, ws)
            return true
        }

        if (message.peerSignal && message.target && message.payload) {
            if (!this._trackHop(message.hopId)) {
                return true
            }
            const deliveredLocally = this.onRemoteSignal(message.target, message.payload)
            if (!deliveredLocally) {
                this._gossip({
                    peerSignal: true,
                    target: message.target,
                    payload: message.payload,
                    hopId: message.hopId
                }, ws)
            }
            return true
        }

        return true
    }

    _maybeRequestSync(ws, peerLength, peerLastHash) {
        const localLen = this.chain.getLength()
        const localLastHash = this.chain.getLastBlockHash()
        const pLen = Number(peerLength) || 0

        if (pLen > localLen || (pLen === localLen && peerLastHash && peerLastHash < localLastHash)) {
            this._safeSend(ws, { peerSyncRequest: true })
        }
    }

    _gossip(message, excludeWs = null) {
        for (const peerWs of this._getAllPeerSockets()) {
            if (peerWs !== excludeWs) {
                this._safeSend(peerWs, message)
            }
        }
    }

    broadcastBlock(rawBlock, excludeWs = null) {
        if (!rawBlock || typeof rawBlock !== 'string') {
            return
        }
        this._trackBlockHash(rawBlock.substr(-64, 64))
        this._gossip({ peerNewBlock: rawBlock }, excludeWs)
    }

    broadcastRoomCreate(room) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({ peerRoomCreate: true, room, hopId })
    }

    broadcastRoomLeave(broadcaster) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({ peerRoomLeave: true, broadcaster, hopId })
    }

    forwardSignal(target, payload) {
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({ peerSignal: true, target, payload, hopId })
    }

    broadcastUserPresence(id, online) {
        if (!id) {
            return
        }
        const selfNodeId = this._getSelfNodeId()
        const hopId = crypto.randomUUID()
        this._trackHop(hopId)
        this._gossip({
            peerUserPresence: true,
            id,
            online: Boolean(online),
            nodeId: selfNodeId,
            hopId
        })
    }

    isUserOnlineRemotely(id) {
        const nodeSet = this.remoteOnlineUsers.get(id)
        return Boolean(nodeSet && nodeSet.size > 0)
    }
}

module.exports = FederationManager
