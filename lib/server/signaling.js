// Chave de roteamento e presença derivada das coordenadas públicas x e y.
// Não depende de hash de bloco e preserva maiúsculas e minúsculas do Base64URL.
function identityKey(identity) {
    if (!identity || !identity.publicKey) return ''
    return `${identity.publicKey.x}.${identity.publicKey.y}`
}

/**
 * AuthChainJS WebSocket Signaling & Federation Orchestrator
 * @license The MIT License (MIT)
 */

const { WebSocketServer, WebSocket } = require('ws')
const path = require('node:path')
const {
    Utils: UTILS,
    AuthChallenge,
    Federation,
    Logger
} = require('../index')

const DIRECT_SIGNAL_FIELDS = [
    'candidate',
    'answerSdp',
    'sdpOffer',
    'sdpAuth',
    'callRequest',
    'callAccept',
    'callReject',
    'roomToken'
]

function sanitizeDirectSignalPayload(data, senderId) {
    const out = { from: senderId }
    for (const key of DIRECT_SIGNAL_FIELDS) {
        if (Object.prototype.hasOwnProperty.call(data, key)) {
            out[key] = data[key]
        }
    }
    return out
}

function initializeSignaling({
    server,
    chain,
    credentialManager,
    connectionGuard,
    tokenAccessHandler,
    tokenSecret,
    publicUrl,
    backbones,
    allowedPeerIds,
    wsMaxPayload,
    handshakeTimeoutMs,
    registerPowDifficulty,
    registerRateLimitPerMin,
    maxConnections,
    userMsgRateLimit,
    peersStorePath,
    onReady
}) {
    const resolvedMaxConnections = Number.isInteger(maxConnections)
        ? maxConnections
        : (process.env.MAX_WS_CONNECTIONS !== undefined && Number.isInteger(Number(process.env.MAX_WS_CONNECTIONS))
            ? Number(process.env.MAX_WS_CONNECTIONS)
            : 2000)
    const resolvedUserMsgRateLimit = Number.isInteger(userMsgRateLimit)
        ? userMsgRateLimit
        : (process.env.USER_MSG_RATE_LIMIT !== undefined && Number.isInteger(Number(process.env.USER_MSG_RATE_LIMIT))
            ? Number(process.env.USER_MSG_RATE_LIMIT)
            : 200)

    const authChallenge = new AuthChallenge(chain, tokenSecret, {
        registerPowDifficulty,
        registerRateLimitPerMin
    })

    const Signaling = {
        channels: {},
        socketids: [],
        rooms: {}
    }

    const wss = new WebSocketServer({
        server,
        path: '/signaling',
        maxPayload: wsMaxPayload,
        verifyClient(info, cb) {
            if (resolvedMaxConnections > 0 && wss.clients.size >= resolvedMaxConnections) {
                Logger.warn('ws.connection.max_reached', {
                    active: wss.clients.size,
                    maxConnections: resolvedMaxConnections
                })
                cb(false, 503, 'Service Unavailable')
                return
            }
            connectionGuard.verify(info, connectionGuard, tokenAccessHandler, (ok, code, reason) => {
                if (!ok) {
                    Logger.warn('ws.connection.rejected', {
                        ip: connectionGuard.getClientIp(info.req),
                        code,
                        reason
                    })
                }
                cb(ok, code, reason)
            }, authChallenge)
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
                (ws.identity && identityKey(ws.identity) === targetId)
            if (!ws.isPeer && ws.isAuth && ws.role === 'user' && matchesTarget && ws.isAlive) {
                safeSend(ws, payload)
                delivered = true
            }
        })
        return delivered
    }

    const announcedOnline = new Set()

    const federation = new Federation({
        chain,
        credentialManager,
        publicUrl,
        backbones,
        peersStorePath: peersStorePath || (process.env.DATA_DIR || './data').replace(/\/+$/, '') + '/security/',
        handshakeTtlMs: handshakeTimeoutMs,
        allowedPeerIds,
        getLocalStateSnapshot() {
            return {
                rooms: Object.values(Signaling.rooms)
                    .filter(r => r && !r.isRemote)
                    .map(r => ({
                        roomToken: r.roomToken,
                        broadcaster: r.broadcaster,
                        credential: r.credential
                    })),
                onlineUsers: Array.from(announcedOnline)
            }
        },
        onRemoteRoomCreate(room) {
            if (!room || !room.broadcaster || Signaling.rooms[room.broadcaster]) {
                return false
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
            return true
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
        onRemotePresence({ key, online }) {
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', key, online: Boolean(online) })
                }
            })
        }
    })

    const syncLocalPresence = (identityId) => {
        if (!identityId) {
            return
        }
        let stillAnnouncedLocally = false
        wss.clients.forEach(client => {
            if (!client.isPeer && client.isAuth && client.announcePresence && client.identity && identityKey(client.identity) === identityId) {
                stillAnnouncedLocally = true
            }
        })
        const wasAnnounced = announcedOnline.has(identityId)
        if (stillAnnouncedLocally && !wasAnnounced) {
            announcedOnline.add(identityId)
            federation.broadcastUserPresence(identityId, true)
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', key: identityId, online: true })
                }
            })
        } else if (!stillAnnouncedLocally && wasAnnounced) {
            announcedOnline.delete(identityId)
            federation.broadcastUserPresence(identityId, false)
            wss.clients.forEach(client => {
                if (!client.isPeer && client.isAuth) {
                    safeSend(client, { action: 'presenceUpdate', key: identityId, online: false })
                }
            })
        }
    }

    if (typeof onReady === 'function') {
        onReady({
            ready: true,
            chain,
            authChallenge,
            federation,
            rooms: Signaling.rooms,
            announcedOnline,
            wss
        })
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
                websocket.broadcaster = identityKey(result)
                websocket.identity = {
                    block: result.block,
                    publicKey: result.publicKey
                }
                if (typeof websocket._clearAuthTimeout === 'function') {
                    websocket._clearAuthTimeout()
                }
                websocket.announcePresence = Boolean(payload.announcePresence)
                if (websocket.announcePresence) {
                    syncLocalPresence(identityKey(result))
                }
                Logger.info('ws.user.authenticated', { key: identityKey(result), ip: websocket.ip })
            } else {
                Logger.warn('ws.user.auth_failed', { ip: websocket.ip, error: result.error })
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
            syncLocalPresence(identityKey(websocket.identity))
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

            // 2. Enforce per-socket user message rate limit (sliding 10s window)
            if (websocket.isAuth && websocket.role === 'user' && resolvedUserMsgRateLimit > 0) {
                const now = Date.now()
                if (!websocket._msgRateWindowStart || now - websocket._msgRateWindowStart > 10000) {
                    websocket._msgRateWindowStart = now
                    websocket._msgRateCount = 1
                } else {
                    websocket._msgRateCount += 1
                    if (websocket._msgRateCount > resolvedUserMsgRateLimit) {
                        Logger.warn('ws.user.rate_limit_exceeded', {
                            key: websocket.identity && identityKey(websocket.identity),
                            ip: websocket.ip
                        })
                        websocket.close(1008, 'Rate limit exceeded')
                        return
                    }
                }
            }

            // 3. Blockchain key registration & cryptographic challenge-response auth
            if (await handleCryptoActions(message, websocket)) {
                return
            }

            // 4. Authenticated user signaling protocol (WebRTC + Pre-WebRTC Direct Call Invite/Accept)
            if (websocket.isAuth && websocket.role === 'user' && websocket.identity && identityKey(websocket.identity)) {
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
                    if (typeof data.target !== 'string' || !data.target || data.target.length > 128) {
                        throw new Error('Invalid signaling target')
                    }
                    const target = data.target
                    const forwardPayload = sanitizeDirectSignalPayload(data, identityKey(websocket.identity))

                    const deliveredLocally = deliverSignalToLocalRoom(target, forwardPayload)
                    if (!deliveredLocally && target !== websocket.id) {
                        // Route or forward across federated mesh if target lives on another server
                        federation.forwardSignal(target, forwardPayload)
                    }
                } else if ('createOffer' in data) {
                    // Enforce room ownership: broadcaster must match verified identity
                    const broadcasterId = identityKey(websocket.identity)
                    if (data.broadcaster && data.broadcaster !== broadcasterId) {
                        throw new Error('Broadcaster mismatch with authenticated identity')
                    }
                    const existingRoom = Signaling.rooms[broadcasterId]
                    let isNewOrReclaimed = false
                    if (!existingRoom || existingRoom.isRemote || existingRoom.socketid !== websocket.id) {
                        websocket.broadcaster = broadcasterId
                        Signaling.rooms[broadcasterId] = {
                            socketid: websocket.id,
                            isRemote: false,
                            roomToken: data.roomToken,
                            broadcaster: broadcasterId,
                            credential: {
                                key: broadcasterId,
                                block: websocket.identity.block,
                                publicKey: websocket.identity.publicKey
                            }
                        }
                        isNewOrReclaimed = !existingRoom || existingRoom.isRemote
                    } else {
                        return
                    }

                    const currentRoom = Signaling.rooms[broadcasterId]
                    if (isNewOrReclaimed) {
                        federation.broadcastRoomCreate({
                            roomToken: currentRoom.roomToken,
                            broadcaster: currentRoom.broadcaster,
                            credential: currentRoom.credential
                        })
                    }

                    const rooms = Object.keys(Signaling.rooms)
                    if (rooms.length > 1) {
                        wss.clients.forEach(ws => {
                            if (ws.isPeer || !ws.isAuth || ws.role !== 'user') {
                                return
                            }
                            if (ws.id !== websocket.id) {
                                if (isNewOrReclaimed) {
                                    safeSend(ws, {
                                        roomToken: currentRoom.roomToken,
                                        broadcaster: currentRoom.broadcaster,
                                        credential: currentRoom.credential,
                                        createOffer: true
                                    })
                                }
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
                    Logger.warn('ws.ip.blocked', { ip: websocket.ip })
                    connectionGuard.blockIP(websocket.ip)
                    throw new Error('Unauthenticated socket exceeded "rate-limit"')
                }
                throw new Error('Invalid message from "unauthenticated" socket')
            }
        } catch (e) {
            Logger.warn('ws.message.error', {
                ip: websocket.ip,
                role: websocket.role,
                error: e && e.message
            })
            if (!websocket.isAuthenticatedPeer) {
                websocket.terminate()
            }
        }
    }

    wss.on('connection', (ws, req) => {
        ws.ip = connectionGuard.getClientIp(req)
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

        if (req._tokenAccessUuid) {
            tokenAccessHandler.allow(req._tokenAccessUuid)
            if (!req._jwtIdentity) {
                const ticketIdentity = req._tokenAccessIdentity
                    ? authChallenge.lookupIdentity({ x: req._tokenAccessIdentity.x, y: req._tokenAccessIdentity.y })
                    : null
                if (ticketIdentity) {
                    req._jwtIdentity = ticketIdentity
                }
            }
        }

        const authTimer = setTimeout(() => {
            if (!ws.isAuth && !ws.isAuthenticatedPeer && ws.readyState === WebSocket.OPEN) {
                ws.close(1008, 'Authentication timeout')
            }
        }, handshakeTimeoutMs)
        if (typeof authTimer.unref === 'function') {
            authTimer.unref()
        }
        ws._clearAuthTimeout = () => {
            clearTimeout(authTimer)
        }

        if (req._jwtIdentity && !ws.requirePeerAuth) {
            ws.role = 'user'
            ws.isAuth = true
            ws.broadcaster = identityKey(req._jwtIdentity)
            ws.identity = {
                block: req._jwtIdentity.block,
                publicKey: req._jwtIdentity.publicKey
            }
            ws._clearAuthTimeout()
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

            if (ws.announcePresence && ws.identity && identityKey(ws.identity)) {
                ws.announcePresence = false
                syncLocalPresence(identityKey(ws.identity))
            }

            const index = Signaling.socketids.indexOf(ws.id)
            if (index !== -1) {
                Signaling.socketids.splice(index, 1)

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
    if (typeof interval.unref === 'function') {
        interval.unref()
    }

    wss.on('close', () => {
        clearInterval(interval)
        federation.stop()
    })

    federation.start()

    return {
        wss,
        federation,
        authChallenge,
        Signaling,
        stop() {
            clearInterval(interval)
            federation.stop()
            wss.clients.forEach(client => {
                try {
                    client.close(1001, 'Server shutting down')
                } catch (_) {}
            })
            wss.close()
        }
    }
}

module.exports = {
    initializeSignaling,
    sanitizeDirectSignalPayload
}
