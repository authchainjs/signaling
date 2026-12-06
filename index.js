/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

require('dotenv').config()

const crypto = require('node:crypto')
const http = require('node:http')
const { URL } = require('node:url')
const { WebSocketServer, WebSocket } = require('ws')

const PORT = Number(process.env.PORT) || 3000
const HOST = process.env.HOST || '0.0.0.0'
const PUBLIC_URL = process.env.PUBLIC_URL || null
const TRUST_PROXY = process.env.TRUST_PROXY === 'true'
const ADMIN_TOKEN = process.env.ADMIN_TOKEN ? String(process.env.ADMIN_TOKEN).trim() : null
const WS_MAX_PAYLOAD = Number(process.env.WS_MAX_PAYLOAD) || (2 * 1024 * 1024)
const HANDSHAKE_TIMEOUT_MS = Number(process.env.HANDSHAKE_TIMEOUT_MS) || 15000
const ALLOWED_PEER_IDS = (process.env.ALLOWED_PEER_IDS || '')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
const REGISTER_POW_DIFFICULTY = process.env.REGISTER_POW_DIFFICULTY !== undefined
    ? Number(process.env.REGISTER_POW_DIFFICULTY)
    : 4
const REGISTER_RATE_LIMIT = process.env.REGISTER_RATE_LIMIT !== undefined
    ? Number(process.env.REGISTER_RATE_LIMIT)
    : 30
const BACKBONES = (process.env.BACKBONES || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

function getHttpIp(req) {
    if (TRUST_PROXY) {
        const forwarded = req.headers['x-forwarded-for']
            ? String(req.headers['x-forwarded-for']).split(',')[0].trim()
            : null
        if (req.headers['x-real-ip']) {
            return String(req.headers['x-real-ip']).trim()
        }
        if (forwarded) {
            return forwarded
        }
    }
    return (req.socket && req.socket.remoteAddress) || null
}

function isAuthorizedAdminRequest(req) {
    if (!ADMIN_TOKEN) {
        return { ok: false, status: 403, error: 'ADMIN_TOKEN is not configured on this server' }
    }
    const authHeader = String(req.headers.authorization || '')
    const prefix = 'Bearer '
    if (!authHeader.startsWith(prefix)) {
        return { ok: false, status: 401, error: 'Missing Bearer admin token' }
    }
    const supplied = Buffer.from(authHeader.slice(prefix.length).trim(), 'utf8')
    const expected = Buffer.from(ADMIN_TOKEN, 'utf8')
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        return { ok: false, status: 401, error: 'Invalid admin token' }
    }
    return { ok: true }
}

// access libraries
const {
    ConnectionGuard: ConnGuard,
    TokenAccess: SocketTokenAccess,
    Utils: UTILS,
    Credential: Credential,
    AuthChallenge,
    Federation
} = require('./lib')

const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex')
const ConnectionGuard = new ConnGuard(process.env.ALLOW_ORIGIN, 900000, { trustProxy: TRUST_PROXY })
const TokenAccessHandler = new SocketTokenAccess(TOKEN_SECRET)
const CredentialManager = new Credential()

let runtimeState = {
    ready: false,
    chain: null,
    authChallenge: null,
    federation: null,
    rooms: {},
    announcedOnline: new Set()
}

function sendJson(res, statusCode, payload, req) {
    const allowedOrigin = process.env.ALLOW_ORIGIN
        ? (req && req.headers.origin && ConnectionGuard.isAllowed(req.headers.origin) ? req.headers.origin : process.env.ALLOW_ORIGIN.split(',')[0].trim())
        : '*'

    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': allowedOrigin || '*',
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    })
    res.end(JSON.stringify(payload))
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
    return new Promise((resolve, reject) => {
        let size = 0
        const chunks = []
        req.on('data', chunk => {
            size += chunk.length
            if (size > maxBytes) {
                reject(new Error('Request body too large'))
                req.destroy()
                return
            }
            chunks.push(chunk)
        })
        req.on('end', () => {
            if (chunks.length === 0) {
                resolve({})
                return
            }
            try {
                resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
            } catch (e) {
                reject(new Error('Invalid JSON body'))
            }
        })
        req.on('error', reject)
    })
}

/**
 * SERVER LOGIC
 * HTTP server for REST auth/ledger/federation APIs and WebSockets (ws)
 */
const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
        sendJson(res, 204, {}, req)
        return
    }

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`)
    const pathname = parsedUrl.pathname

    if (req.method === 'GET' && (pathname === '/' || pathname === '/health')) {
        const peers = runtimeState.federation ? runtimeState.federation.getPeersStatus() : null
        const cred = runtimeState.ready ? CredentialManager.credential() : null
        sendJson(res, 200, {
            status: 'ok',
            service: 'authchainjs-signaling',
            version: '0.1.0',
            ready: runtimeState.ready,
            nodeId: cred ? (cred.nodeKeyId || cred.id) : null,
            chainBlockId: cred ? cred.id : null,
            blockLength: runtimeState.chain ? runtimeState.chain.getLength() : 0,
            lastBlockHash: runtimeState.chain ? runtimeState.chain.getLastBlockHash() : null,
            peersConnected: peers ? peers.outbound.filter(p => p.authenticated).length + peers.inbound.filter(p => p.authenticated).length : 0,
            roomsCount: Object.keys(runtimeState.rooms).length,
            websocketPath: '/signaling'
        }, req)
        return
    }

    if (!runtimeState.ready) {
        sendJson(res, 503, { error: 'Server is still initializing credentials and ledger' }, req)
        return
    }

    try {
        // GET /api/chain - inspect replicated ledger
        if (req.method === 'GET' && pathname === '/api/chain') {
            sendJson(res, 200, {
                length: runtimeState.chain.getLength(),
                genesisHash: runtimeState.chain.genesis.substr(-64, 64),
                lastBlockHash: runtimeState.chain.getLastBlockHash(),
                blocks: runtimeState.chain.getAllParsedBlocks().map(b => ({
                    index: b.index,
                    previousHash: b.previousHash,
                    publicKey: { x: b.x, y: b.y },
                    timestamp: b.timestamp,
                    level: b.level,
                    nonce: b.nonce,
                    hash: b.hash
                }))
            }, req)
            return
        }

        // GET or POST /api/keys/challenge - issue single-use salt + PoW difficulty for key registration
        if ((req.method === 'GET' || req.method === 'POST') && pathname === '/api/keys/challenge') {
            const regChallenge = runtimeState.authChallenge.createRegistrationChallenge(getHttpIp(req))
            sendJson(res, 200, regChallenge, req)
            return
        }

        // GET /api/keys/:idOrIndex - lookup registered public key coordinates in ledger
        if (req.method === 'GET' && pathname.startsWith('/api/keys/')) {
            const keyParam = decodeURIComponent(pathname.slice('/api/keys/'.length))
            const query = /^\d+$/.test(keyParam) ? { block: Number(keyParam) } : { id: keyParam }
            const identity = runtimeState.authChallenge.lookupIdentity(query)
            if (!identity) {
                sendJson(res, 404, { found: false, error: 'Public key not found on blockchain' }, req)
                return
            }
            sendJson(res, 200, { found: true, ...identity }, req)
            return
        }

        // POST /api/keys - register user ECDSA P-256 coordinates (x, y) onto blockchain with PoW + ownership signature
        if (req.method === 'POST' && pathname === '/api/keys') {
            const body = await readJsonBody(req)
            const x = body.x || (body.publicKey && body.publicKey.x)
            const y = body.y || (body.publicKey && body.publicKey.y)
            const registered = await runtimeState.authChallenge.registerPublicKey({
                x,
                y,
                challengeId: body.challengeId,
                nonce: body.nonce,
                signature: body.signature,
                ip: getHttpIp(req)
            })
            if (!registered.alreadyExists && registered.raw) {
                runtimeState.federation.broadcastBlock(registered.raw)
            }
            sendJson(res, registered.alreadyExists ? 200 : 201, registered, req)
            return
        }

        // POST /api/auth/challenge - issue single-use cryptographic challenge for registered identity
        if (req.method === 'POST' && pathname === '/api/auth/challenge') {
            const body = await readJsonBody(req)
            const challenge = runtimeState.authChallenge.createChallenge(body)
            if (!challenge) {
                sendJson(res, 404, { error: 'Identity not found on blockchain' }, req)
                return
            }
            sendJson(res, 200, challenge, req)
            return
        }

        // POST /api/auth/verify - verify ECDSA signature against public key stored on blockchain
        if (req.method === 'POST' && pathname === '/api/auth/verify') {
            const body = await readJsonBody(req)
            const result = await runtimeState.authChallenge.verifyChallenge(body.challengeId, body.signature)
            sendJson(res, result.authenticated ? 200 : 401, result, req)
            return
        }

        // GET /api/peers - list connected backbone peers
        if (req.method === 'GET' && pathname === '/api/peers') {
            sendJson(res, 200, runtimeState.federation.getPeersStatus(), req)
            return
        }

        // POST /api/peers/authorize - explicitly authorize a peer nodeId to join federation (admin-authenticated)
        if (req.method === 'POST' && pathname === '/api/peers/authorize') {
            const adminCheck = isAuthorizedAdminRequest(req)
            if (!adminCheck.ok) {
                sendJson(res, adminCheck.status, { error: adminCheck.error }, req)
                return
            }
            const body = await readJsonBody(req)
            const list = Array.isArray(body.nodeIds)
                ? body.nodeIds
                : (body.nodeId ? [body.nodeId] : [])
            if (list.length === 0) {
                sendJson(res, 400, { error: 'Missing peer nodeId or nodeIds' }, req)
                return
            }
            let lastResult = null
            for (const id of list) {
                lastResult = runtimeState.federation.authorizePeer(id)
            }
            sendJson(res, 200, lastResult, req)
            return
        }

        // POST /api/peers/revoke or DELETE /api/peers/authorize - revoke a peer nodeId (admin-authenticated)
        if ((req.method === 'POST' && pathname === '/api/peers/revoke') ||
            (req.method === 'DELETE' && pathname === '/api/peers/authorize')) {
            const adminCheck = isAuthorizedAdminRequest(req)
            if (!adminCheck.ok) {
                sendJson(res, adminCheck.status, { error: adminCheck.error }, req)
                return
            }
            const body = await readJsonBody(req)
            if (!body.nodeId || typeof body.nodeId !== 'string') {
                sendJson(res, 400, { error: 'Missing peer nodeId' }, req)
                return
            }
            const result = runtimeState.federation.revokePeer(body.nodeId)
            sendJson(res, 200, result, req)
            return
        }

        // POST /api/peers - dynamically connect to another signaling server (admin-authenticated)
        if (req.method === 'POST' && pathname === '/api/peers') {
            const adminCheck = isAuthorizedAdminRequest(req)
            if (!adminCheck.ok) {
                sendJson(res, adminCheck.status, { error: adminCheck.error }, req)
                return
            }
            const body = await readJsonBody(req)
            if (!body.url || typeof body.url !== 'string') {
                sendJson(res, 400, { error: 'Missing peer WebSocket url' }, req)
                return
            }
            const resolved = await runtimeState.federation.resolveAndValidatePeerUrl(body.url)
            if (!resolved) {
                sendJson(res, 400, { error: 'Invalid, insecure, or disallowed peer WebSocket url' }, req)
                return
            }
            const initiated = await runtimeState.federation.connectPeer(resolved.url, { resolved })
            sendJson(res, initiated ? 202 : 400, {
                initiated,
                url: resolved.url,
                peers: runtimeState.federation.getPeersStatus()
            }, req)
            return
        }

        // GET /api/rooms - list active WebRTC rooms (local + federated)
        if (req.method === 'GET' && pathname === '/api/rooms') {
            sendJson(res, 200, {
                rooms: Object.values(runtimeState.rooms).map(r => ({
                    roomToken: r.roomToken,
                    broadcaster: r.broadcaster,
                    credential: r.credential,
                    isRemote: Boolean(r.isRemote)
                }))
            }, req)
            return
        }

        // GET /api/presence/:id - check if an identity opted into public online presence
        if (req.method === 'GET' && pathname.startsWith('/api/presence/')) {
            const targetId = decodeURIComponent(pathname.slice('/api/presence/'.length))
            const online = runtimeState.announcedOnline.has(targetId) || runtimeState.federation.isUserOnlineRemotely(targetId)
            sendJson(res, 200, { id: targetId, online }, req)
            return
        }

        // POST /api/presence - bulk check opt-in online presence for contact IDs
        if (req.method === 'POST' && pathname === '/api/presence') {
            const body = await readJsonBody(req)
            const ids = Array.isArray(body.ids) ? body.ids : []
            const presence = {}
            for (const rawId of ids) {
                const targetId = String(rawId || '')
                if (targetId) {
                    presence[targetId] = runtimeState.announcedOnline.has(targetId) || runtimeState.federation.isUserOnlineRemotely(targetId)
                }
            }
            sendJson(res, 200, { presence }, req)
            return
        }

        sendJson(res, 404, { error: 'Not Found' }, req)
    } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message || 'Bad Request' }, req)
    }
})

/**
 * SIGNALING & FEDERATION LOGIC
 * Instance server for WebSockets (ws)
 */
const SignalingInitialize = (_credential, _fingerprint, _keys, chain) => {
    const authChallenge = new AuthChallenge(chain, TOKEN_SECRET, {
        registerPowDifficulty: REGISTER_POW_DIFFICULTY,
        registerRateLimitPerMin: REGISTER_RATE_LIMIT
    })

    const Signaling = {
        channels: {},
        pools: {},
        socketids: [],
        wrtcpeers: {},
        wrtcchannels: {},
        rooms: {}
    }

    const wss = new WebSocketServer({
        server: server,
        path: '/signaling',
        maxPayload: WS_MAX_PAYLOAD,
        verifyClient(info, cb) {
            ConnectionGuard.verify(info, ConnectionGuard, TokenAccessHandler, cb)
        }
    })

    const safeSend = (client, payload) => {
        if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify(payload))
        }
    }

    const deliverSignalToLocalRoom = (targetId, payload) => {
        let delivered = false
        wss.clients.forEach(ws => {
            const matchesTarget =
                ws.broadcaster === targetId ||
                ws.id === targetId ||
                (ws.identity && ws.identity.id === targetId)
            if (!ws.isPeer && ws.isAuth && ws.role === 'user' && matchesTarget && ws.isAlive) {
                safeSend(ws, payload)
                delivered = true
            }
        })
        return delivered
    }

    const federation = new Federation({
        chain,
        credentialManager: CredentialManager,
        publicUrl: PUBLIC_URL,
        backbones: BACKBONES,
        handshakeTtlMs: HANDSHAKE_TIMEOUT_MS,
        allowedPeerIds: ALLOWED_PEER_IDS,
        onRemoteRoomCreate(room) {
            if (!room || !room.broadcaster || Signaling.rooms[room.broadcaster]) {
                return
            }
            Signaling.rooms[room.broadcaster] = {
                socketid: null,
                isRemote: true,
                roomToken: room.roomToken,
                broadcaster: room.broadcaster,
                credential: room.credential
            }
            wss.clients.forEach(ws => {
                if (!ws.isPeer && ws.isAuth) {
                    safeSend(ws, {
                        roomToken: room.roomToken,
                        broadcaster: room.broadcaster,
                        credential: room.credential,
                        createOffer: true
                    })
                }
            })
        },
        onRemoteRoomLeave(broadcaster) {
            if (Signaling.rooms[broadcaster] && Signaling.rooms[broadcaster].isRemote) {
                delete Signaling.rooms[broadcaster]
                wss.clients.forEach(client => {
                    if (!client.isPeer && client.isAuth && client.role === 'user') {
                        safeSend(client, { userLeft: broadcaster })
                    }
                })
            }
        },
        onRemoteSignal(target, payload) {
            return deliverSignalToLocalRoom(target, payload)
        },
        onRemotePresence({ id, online }) {
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', id, online: Boolean(online) })
                }
            })
        }
    })

    const announcedOnline = new Set()

    const syncLocalPresence = (identityId) => {
        if (!identityId) {
            return
        }
        let stillAnnouncedLocally = false
        wss.clients.forEach(client => {
            if (!client.isPeer && client.isAuth && client.announcePresence && client.identity && client.identity.id === identityId) {
                stillAnnouncedLocally = true
            }
        })
        const wasAnnounced = announcedOnline.has(identityId)
        if (stillAnnouncedLocally && !wasAnnounced) {
            announcedOnline.add(identityId)
            federation.broadcastUserPresence(identityId, true)
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', id: identityId, online: true })
                }
            })
        } else if (!stillAnnouncedLocally && wasAnnounced) {
            announcedOnline.delete(identityId)
            federation.broadcastUserPresence(identityId, false)
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', id: identityId, online: false })
                }
            })
        }
    }

    runtimeState = {
        ready: true,
        chain,
        authChallenge,
        federation,
        rooms: Signaling.rooms,
        announcedOnline
    }

    // Pool list(s) creation (max 256 entries by pool)
    const PoolBuilder = {
        init(targetpool, ws) {
            const pools = Object.keys(Signaling.pools)
            const pl = pools.length

            if (pl === 0) {
                const poolid = UTILS.uuid()
                Signaling.pools[poolid] = [ws.id]
                ws.pool = poolid
                return poolid
            }

            if (targetpool && pools.includes(targetpool) && Signaling.pools[targetpool].length < 256) {
                Signaling.pools[targetpool].push(ws.id)
                ws.pool = targetpool
                return targetpool
            }

            for (let i = 0; i < pl; i++) {
                const poolKey = pools[i]
                if (Signaling.pools[poolKey].length < 256) {
                    Signaling.pools[poolKey].push(ws.id)
                    ws.pool = poolKey
                    return poolKey
                }
            }

            const poolid = UTILS.uuid()
            Signaling.pools[poolid] = [ws.id]
            ws.pool = poolid
            return poolid
        },
        delete(pool, id) {
            if (pool && Signaling.pools[pool] && Signaling.pools[pool].includes(id)) {
                const index = Signaling.pools[pool].indexOf(id)
                Signaling.pools[pool].splice(index, 1)
                if (Signaling.pools[pool].length === 0) {
                    delete Signaling.pools[pool]
                }
            }
        }
    }

    const handleCryptoActions = async (message, websocket) => {
        const action = message.action || (message.data && (
            message.data.registerChallenge ? 'registerChallenge'
            : message.data.registerKey ? 'registerKey'
            : message.data.challenge ? 'challenge'
            : message.data.verify ? 'verify'
            : message.data.setPresence ? 'setPresence'
            : message.data.checkPresence ? 'checkPresence'
            : null
        ))
        if (!action) {
            return false
        }

        const payload = (message.data && message.data[action]) ? message.data[action] : message

        if (action === 'registerChallenge') {
            try {
                const regChallenge = authChallenge.createRegistrationChallenge(websocket.ip)
                safeSend(websocket, { action: 'registerChallengeIssued', ...regChallenge })
            } catch (err) {
                safeSend(websocket, { action: 'registerKeyError', error: err.message })
            }
            return true
        }

        if (action === 'registerKey') {
            try {
                const x = payload.x || (payload.publicKey && payload.publicKey.x)
                const y = payload.y || (payload.publicKey && payload.publicKey.y)
                const registered = await authChallenge.registerPublicKey({
                    x,
                    y,
                    challengeId: payload.challengeId,
                    nonce: payload.nonce,
                    signature: payload.signature,
                    ip: websocket.ip
                })
                if (!registered.alreadyExists && registered.raw) {
                    federation.broadcastBlock(registered.raw)
                }
                safeSend(websocket, { action: 'registerKeyResult', ...registered })
            } catch (err) {
                safeSend(websocket, { action: 'registerKeyError', error: err.message })
            }
            return true
        }

        if (action === 'challenge') {
            const challenge = authChallenge.createChallenge(payload)
            if (!challenge) {
                safeSend(websocket, { action: 'challengeError', error: 'Identity not found on blockchain' })
                return true
            }
            safeSend(websocket, { action: 'challengeIssued', ...challenge })
            return true
        }

        if (action === 'verify') {
            if (websocket.isPeer || websocket.role === 'peer' || websocket.role === 'peer-handshaking') {
                safeSend(websocket, { action: 'verifyResult', authenticated: false, error: 'Peer socket cannot authenticate as user' })
                return true
            }
            const result = await authChallenge.verifyChallenge(payload.challengeId, payload.signature)
            if (result.authenticated) {
                websocket.role = 'user'
                websocket.isAuth = true
                websocket.rate = 1
                websocket.broadcaster = result.id
                websocket.identity = {
                    id: result.id,
                    block: result.block,
                    publicKey: result.publicKey
                }
                if (typeof websocket._clearAuthTimeout === 'function') {
                    websocket._clearAuthTimeout()
                }
                websocket.announcePresence = Boolean(payload.announcePresence)
                if (websocket.announcePresence) {
                    syncLocalPresence(result.id)
                }
            }
            safeSend(websocket, { action: 'verifyResult', socketId: websocket.id, ...result })
            return true
        }

        if (action === 'setPresence') {
            if (!websocket.isAuth || !websocket.identity) {
                safeSend(websocket, { action: 'presenceError', error: 'Not authenticated' })
                return true
            }
            websocket.announcePresence = Boolean(payload.announce)
            syncLocalPresence(websocket.identity.id)
            safeSend(websocket, { action: 'presenceAck', announce: websocket.announcePresence })
            return true
        }

        if (action === 'checkPresence') {
            if (!websocket.isAuth) {
                safeSend(websocket, { action: 'presenceError', error: 'Not authenticated' })
                return true
            }
            const ids = Array.isArray(payload.ids) ? payload.ids : []
            const presence = {}
            for (const rawId of ids) {
                const targetId = String(rawId || '')
                if (targetId) {
                    presence[targetId] = announcedOnline.has(targetId) || federation.isUserOnlineRemotely(targetId)
                }
            }
            safeSend(websocket, { action: 'presenceSnapshot', presence })
            return true
        }

        return false
    }

    const onMessage = async (message, websocket) => {
        try {
            if (!message || typeof message !== 'object') {
                throw new Error('Malformed message payload')
            }

            // 1. Server-to-Server Federation protocol (strictly isolated & mutually authenticated)
            if (federation.isPeerProtocolMessage(message)) {
                await federation.handlePeerMessage(websocket, message)
                return
            }

            // Sockets that bypassed Origin restrictions via x-authchain-node may ONLY perform peer handshake
            if (websocket.requirePeerAuth || websocket.role === 'peer' || websocket.role === 'peer-handshaking') {
                websocket.close(1008, 'Peer socket may only send peer protocol messages')
                return
            }

            // 2. Blockchain key registration & cryptographic challenge-response auth
            if (await handleCryptoActions(message, websocket)) {
                return
            }

            // 3. Authenticated user signaling protocol (WebRTC + Pre-WebRTC Direct Call Invite/Accept)
            if (websocket.isAuth && websocket.role === 'user' && websocket.identity && websocket.identity.id) {
                const data = message && message.data
                if (!data || typeof data !== 'object') {
                    throw new Error('Authenticated socket sent invalid payload')
                }

                const isDirectSignal = 'target' in data && (
                    ('candidate' in data) ||
                    ('answerSdp' in data) ||
                    ('sdpOffer' in data) ||
                    ('callRequest' in data) ||
                    ('callAccept' in data) ||
                    ('callReject' in data)
                )

                if (isDirectSignal) {
                    const target = data.target
                    const forwardPayload = Object.assign({}, data)
                    delete forwardPayload.target
                    // Always enforce authenticated identity as sender; prevent spoofing another user's from ID
                    forwardPayload.from = websocket.identity.id

                    const deliveredLocally = deliverSignalToLocalRoom(target, forwardPayload)
                    if (!deliveredLocally && target !== websocket.id) {
                        // Forward across federated mesh if target lives on another server
                        federation.forwardSignal(target, forwardPayload)
                    }
                } else if ('createOffer' in data) {
                    // Enforce room ownership: broadcaster must match verified identity
                    const broadcasterId = websocket.identity.id
                    if (data.broadcaster && data.broadcaster !== broadcasterId) {
                        throw new Error('Broadcaster mismatch with authenticated identity')
                    }
                    if (!Signaling.rooms[broadcasterId]) {
                        websocket.broadcaster = broadcasterId
                        Signaling.rooms[broadcasterId] = {
                            socketid: websocket.id,
                            isRemote: false,
                            roomToken: data.roomToken,
                            broadcaster: broadcasterId,
                            credential: {
                                id: broadcasterId,
                                block: websocket.identity.block,
                                publicKey: websocket.identity.publicKey
                            }
                        }
                    } else {
                        return
                    }

                    const currentRoom = Signaling.rooms[broadcasterId]
                    federation.broadcastRoomCreate({
                        roomToken: currentRoom.roomToken,
                        broadcaster: currentRoom.broadcaster,
                        credential: currentRoom.credential
                    })

                    const rooms = Object.keys(Signaling.rooms)
                    if (rooms.length > 1) {
                        wss.clients.forEach(ws => {
                            if (ws.isPeer || !ws.isAuth || ws.role !== 'user') {
                                return
                            }
                            if (ws.id !== websocket.id) {
                                safeSend(ws, {
                                    roomToken: currentRoom.roomToken,
                                    broadcaster: currentRoom.broadcaster,
                                    credential: currentRoom.credential,
                                    createOffer: true
                                })
                            } else {
                                rooms.forEach(roomKey => {
                                    if (Signaling.rooms[roomKey].broadcaster !== broadcasterId) {
                                        safeSend(ws, {
                                            roomToken: Signaling.rooms[roomKey].roomToken,
                                            broadcaster: Signaling.rooms[roomKey].broadcaster,
                                            credential: Signaling.rooms[roomKey].credential,
                                            createOffer: true
                                        })
                                    }
                                })
                            }
                        })
                    }
                } else {
                    throw new Error('Authenticated socket sent invalid message')
                }
            } else {
                // 4. Reject unauthenticated signaling & disabled legacy setupconn/open bypass
                if (message.setupconn || message.open) {
                    safeSend(websocket, {
                        action: 'authError',
                        error: 'Legacy setupconn/open authentication is disabled; use ECDSA challenge/verify'
                    })
                    websocket.close(1008, 'ECDSA authentication required')
                    return
                }
                websocket.rate += 1
                if (websocket.rate >= 3) {
                    ConnectionGuard.blockIP(websocket.ip)
                    throw new Error('Unauthenticated socket exceeded "rate-limit"')
                }
                throw new Error('Invalid message from "unauthenticated" socket')
            }
        } catch (e) {
            if (!websocket.isAuthenticatedPeer) {
                websocket.terminate()
            }
        }
    }

    wss.on('connection', (ws, req) => {
        ws.ip = ConnectionGuard.getClientIp(req)
        ws.rate = 1
        ws.id = UTILS.uuid(true)
        ws.role = 'unauthenticated'
        ws.isAuth = false
        ws.isPeer = false
        ws.isAuthenticatedPeer = false
        ws.requirePeerAuth = Boolean(req._requirePeerAuth)
        ws._claimedPeerNodeId = req._claimedPeerNodeId || null
        Signaling.socketids.push(ws.id)
        ws.isAlive = true

        const authTimer = setTimeout(() => {
            if (!ws.isAuth && !ws.isAuthenticatedPeer && ws.readyState === WebSocket.OPEN) {
                ws.close(1008, 'Authentication timeout')
            }
        }, HANDSHAKE_TIMEOUT_MS)
        if (typeof authTimer.unref === 'function') {
            authTimer.unref()
        }
        ws._clearAuthTimeout = () => {
            clearTimeout(authTimer)
        }

        ws.on('pong', () => {
            ws.isAlive = true
        })

        ws.on('message', async rawMessage => {
            try {
                const text = Buffer.isBuffer(rawMessage) ? rawMessage.toString('utf8') : String(rawMessage)
                await onMessage(JSON.parse(text), ws)
            } catch (e) {
                if (!ws.isAuthenticatedPeer) {
                    ws.terminate()
                }
            }
        })

        ws.on('close', () => {
            ws._clearAuthTimeout()
            if (ws.isPeer) {
                federation.removeInboundPeer(ws)
            }

            if (ws.announcePresence && ws.identity && ws.identity.id) {
                ws.announcePresence = false
                syncLocalPresence(ws.identity.id)
            }

            const index = Signaling.socketids.indexOf(ws.id)
            if (index !== -1) {
                Signaling.socketids.splice(index, 1)
                PoolBuilder.delete(ws.pool, ws.id)

                for (const k of Object.keys(Signaling.rooms)) {
                    if (Signaling.rooms[k] && !Signaling.rooms[k].isRemote && Signaling.rooms[k].socketid === ws.id) {
                        delete Signaling.rooms[k]
                        federation.broadcastRoomLeave(k)
                        wss.clients.forEach(client => {
                            if (!client.isPeer && client.isAuth && client.role === 'user') {
                                safeSend(client, { userLeft: k })
                            }
                        })
                    }
                }
            }
        })
    })

    // Heartbeat
    const interval = setInterval(() => {
        wss.clients.forEach(ws => {
            if (ws.isAlive === false) {
                return ws.terminate()
            }
            ws.isAlive = false
            ws.ping()
        })
    }, 30000)

    wss.on('close', () => {
        clearInterval(interval)
        federation.stop()
    })

    federation.start()
}

CredentialManager.on('done', (credential, fingerprint, keys, chain) => {
    SignalingInitialize(credential, fingerprint, keys, chain)
})

CredentialManager.on('error', err => {
    console.error('Failed to initialize credentials:', err)
    process.exit(1)
})

server.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`)
})
