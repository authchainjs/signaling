/**
 * AuthChainJS Signaling HTTP API Router
 * @license The MIT License (MIT)
 */

const crypto = require('node:crypto')
const { URL } = require('node:url')
const Logger = require('../logger/')

function sendJson(res, statusCode, payload, req, connectionGuard) {
    const hasOriginPolicy = Boolean(process.env.ALLOW_ORIGIN) && process.env.ALLOW_ORIGIN.trim() !== '*'
    const reqOrigin = req && req.headers && req.headers.origin ? String(req.headers.origin) : null
    const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    }

    if (!hasOriginPolicy) {
        headers['Access-Control-Allow-Origin'] = '*'
    } else if (reqOrigin && connectionGuard && connectionGuard.isAllowed(reqOrigin)) {
        headers['Access-Control-Allow-Origin'] = reqOrigin
        headers['Vary'] = 'Origin'
    }

    res.writeHead(statusCode, headers)
    res.end(JSON.stringify(payload))
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
    return new Promise((resolve, reject) => {
        let size = 0
        let settled = false
        const chunks = []

        req.on('data', chunk => {
            if (settled) {
                return
            }
            size += chunk.length
            if (size > maxBytes) {
                settled = true
                const err = new Error('Request body too large')
                err.statusCode = 413
                req.pause()
                reject(err)
                return
            }
            chunks.push(chunk)
        })

        req.on('end', () => {
            if (settled) {
                return
            }
            settled = true
            if (chunks.length === 0) {
                resolve({})
                return
            }
            try {
                const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    const err = new Error('JSON body must be an object')
                    err.statusCode = 400
                    reject(err)
                    return
                }
                resolve(parsed)
            } catch (_) {
                const err = new Error('Invalid JSON body')
                err.statusCode = 400
                reject(err)
            }
        })

        req.on('error', err => {
            if (!settled) {
                settled = true
                reject(err)
            }
        })
    })
}

function isAuthorizedAdminRequest(req, adminToken) {
    if (!adminToken) {
        return { ok: false, status: 403, error: 'ADMIN_TOKEN is not configured on this server' }
    }
    const authHeader = String(req.headers.authorization || '')
    const prefix = 'Bearer '
    if (!authHeader.startsWith(prefix)) {
        return { ok: false, status: 401, error: 'Missing Bearer admin token' }
    }
    const supplied = Buffer.from(authHeader.slice(prefix.length).trim(), 'utf8')
    const expected = Buffer.from(adminToken, 'utf8')
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        return { ok: false, status: 401, error: 'Invalid admin token' }
    }
    return { ok: true }
}

function createHttpHandler({
    getRuntimeState,
    credentialManager,
    connectionGuard,
    tokenAccessHandler,
    adminToken,
    httpRateLimitPerMin
}) {
    const respond = (res, statusCode, payload, req) => sendJson(res, statusCode, payload, req, connectionGuard)
    const rateLimitMax = Number.isInteger(httpRateLimitPerMin)
        ? httpRateLimitPerMin
        : (process.env.HTTP_RATE_LIMIT !== undefined && Number.isInteger(Number(process.env.HTTP_RATE_LIMIT))
            ? Number(process.env.HTTP_RATE_LIMIT)
            : 120)
    const maxTrackedIps = 10000
    const ipHttpHits = new Map()

    const checkHttpRateLimit = (ip) => {
        if (!ip || rateLimitMax <= 0) {
            return true
        }
        const now = Date.now()
        const windowMs = 60000
        if (ipHttpHits.size > maxTrackedIps) {
            for (const [trackedIp, timestamps] of ipHttpHits.entries()) {
                const recent = timestamps.filter(ts => now - ts < windowMs)
                if (recent.length === 0) {
                    ipHttpHits.delete(trackedIp)
                } else if (recent.length !== timestamps.length) {
                    ipHttpHits.set(trackedIp, recent)
                }
            }
            if (ipHttpHits.size > maxTrackedIps) {
                const oldestKey = ipHttpHits.keys().next().value
                ipHttpHits.delete(oldestKey)
            }
        }
        const hits = (ipHttpHits.get(ip) || []).filter(ts => now - ts < windowMs)
        if (hits.length >= rateLimitMax) {
            ipHttpHits.set(ip, hits)
            return false
        }
        hits.push(now)
        ipHttpHits.set(ip, hits)
        return true
    }

    return async (req, res) => {
        if (req.method === 'OPTIONS') {
            respond(res, 204, {}, req)
            return
        }

        let parsedUrl
        let pathname
        try {
            const hostHeader = String(req.headers.host || 'localhost').trim()
            if (!hostHeader || /[\s\\/]/.test(hostHeader)) {
                respond(res, 400, { error: 'Invalid Host header' }, req)
                return
            }
            parsedUrl = new URL(req.url || '/', `http://${hostHeader}`)
            pathname = parsedUrl.pathname
        } catch (_) {
            respond(res, 400, { error: 'Malformed request URL' }, req)
            return
        }

        const runtimeState = getRuntimeState()

        if (req.method === 'GET' && (pathname === '/' || pathname === '/health')) {
            const peers = runtimeState.federation ? runtimeState.federation.getPeersStatus() : null
            const cred = runtimeState.ready ? credentialManager.credential() : null
            respond(res, 200, {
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
            respond(res, 503, { error: 'Server is still initializing credentials and ledger' }, req)
            return
        }

        const clientIp = connectionGuard.getClientIp(req)

        if ((pathname === '/api/chain' || pathname.startsWith('/api/auth/')) && !checkHttpRateLimit(clientIp)) {
            Logger.warn('http.rate_limit.exceeded', { ip: clientIp, path: pathname })
            respond(res, 429, { error: 'Too many requests, please try again later' }, req)
            return
        }

        try {
            // GET /api/chain - inspect replicated ledger (supports ?from=1&limit=100 pagination)
            if (req.method === 'GET' && pathname === '/api/chain') {
                const total = runtimeState.chain.getLength()
                const rawFrom = parsedUrl.searchParams.get('from')
                const rawLimit = parsedUrl.searchParams.get('limit')
                const hasPagination = rawFrom !== null || rawLimit !== null

                if (hasPagination) {
                    const from = rawFrom !== null ? Number(rawFrom) : 1
                    const limit = rawLimit !== null ? Number(rawLimit) : 100
                    if (!Number.isInteger(from) || from < 1 || !Number.isInteger(limit) || limit < 1 || limit > 1000) {
                        respond(res, 400, { error: 'Invalid pagination parameters: from >= 1 and 1 <= limit <= 1000 required' }, req)
                        return
                    }
                    const parsedBlocks = typeof runtimeState.chain.getParsedBlocksSlice === 'function'
                        ? await runtimeState.chain.getParsedBlocksSlice(from, limit)
                        : runtimeState.chain.getBlocksSlice(from, limit).map(b => runtimeState.chain.parseBlock(b)).filter(Boolean)
                    const hasMore = (from - 1 + parsedBlocks.length) < total
                    respond(res, 200, {
                        length: parsedBlocks.length,
                        total,
                        from,
                        limit,
                        hasMore,
                        genesisHash: runtimeState.chain.genesis.slice(-64),
                        lastBlockHash: runtimeState.chain.getLastBlockHash(),
                        blocks: parsedBlocks.map(b => ({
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

                respond(res, 200, {
                    length: total,
                    total,
                    from: 1,
                    limit: total,
                    hasMore: false,
                    genesisHash: runtimeState.chain.genesis.slice(-64),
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
                const regChallenge = runtimeState.authChallenge.createRegistrationChallenge(clientIp)
                respond(res, 200, regChallenge, req)
                return
            }

            // GET /api/keys/:x.:y - look up identity by X/Y; numeric path is block metadata only
            if (req.method === 'GET' && pathname.startsWith('/api/keys/')) {
                const keyParam = decodeURIComponent(pathname.slice('/api/keys/'.length))
                const keyParts = keyParam.split('.')
                let identity = null

                if (/^\d+$/.test(keyParam)) {
                    const raw = runtimeState.authChallenge.chain.getBlockByIndex(Number(keyParam))
                    const parsed = raw && raw.length === 258
                        ? runtimeState.authChallenge.chain.parseBlock(raw)
                        : null
                    if (parsed) {
                        identity = {
                            block: parsed.index,
                            timestamp: parsed.timestamp,
                            publicKey: {
                                kty: 'EC',
                                crv: 'P-256',
                                x: parsed.x,
                                y: parsed.y
                            }
                        }
                    }
                } else if (keyParts.length === 2) {
                    identity = runtimeState.authChallenge.lookupIdentity({
                        x: keyParts[0],
                        y: keyParts[1]
                    })
                }

                if (!identity) {
                    respond(res, 404, { found: false, error: 'Public key not found on blockchain' }, req)
                    return
                }
                respond(res, 200, { found: true, ...identity }, req)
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
                    ip: clientIp
                })
                if (!registered.alreadyExists && registered.raw) {
                    runtimeState.federation.broadcastBlock(registered.raw)
                }
                respond(res, registered.alreadyExists ? 200 : 201, registered, req)
                return
            }

            // POST /api/auth/challenge - issue single-use cryptographic challenge for registered identity
            if (req.method === 'POST' && pathname === '/api/auth/challenge') {
                const body = await readJsonBody(req)
                const challenge = runtimeState.authChallenge.createChallenge(body)
                if (!challenge) {
                    respond(res, 404, { error: 'Identity not found on blockchain' }, req)
                    return
                }
                respond(res, 200, challenge, req)
                return
            }

            // POST /api/auth/verify - verify ECDSA signature against public key stored on blockchain
            if (req.method === 'POST' && pathname === '/api/auth/verify') {
                const body = await readJsonBody(req)
                const result = await runtimeState.authChallenge.verifyChallenge(body.challengeId, body.signature)
                respond(res, result.authenticated ? 200 : 401, result, req)
                return
            }

            // POST /api/auth/ws-token - issue short-lived single-use TokenAccess ticket for WebSocket upgrade
            if (req.method === 'POST' && pathname === '/api/auth/ws-token') {
                const authHeader = String(req.headers.authorization || '')
                if (!authHeader.startsWith('Bearer ')) {
                    respond(res, 401, { error: 'Missing Bearer JWT token' }, req)
                    return
                }
                const identity = runtimeState.authChallenge.verifyToken(authHeader.slice(7).trim())
                if (!identity) {
                    respond(res, 401, { error: 'Invalid or expired JWT token' }, req)
                    return
                }
                const ticket = tokenAccessHandler.generate({ x: identity.publicKey.x, y: identity.publicKey.y })
                respond(res, 200, {
                    ...ticket,
                    expiresInMs: tokenAccessHandler.expires
                }, req)
                return
            }

            // POST /api/auth/logout - revoke active JWT by jti until expiration
            if (req.method === 'POST' && pathname === '/api/auth/logout') {
                const authHeader = String(req.headers.authorization || '')
                if (!authHeader.startsWith('Bearer ')) {
                    respond(res, 401, { error: 'Missing Bearer JWT token' }, req)
                    return
                }
                const revoked = runtimeState.authChallenge.revokeToken(authHeader.slice(7).trim())
                if (!revoked.revoked) {
                    respond(res, 401, { revoked: false, error: revoked.error }, req)
                    return
                }
                Logger.info('auth.token.revoked', { x: revoked.x, y: revoked.y, ip: clientIp })
                respond(res, 200, { revoked: true, x: revoked.x, y: revoked.y }, req)
                return
            }

            // GET /api/peers - list connected backbone peers
            if (req.method === 'GET' && pathname === '/api/peers') {
                respond(res, 200, runtimeState.federation.getPeersStatus(), req)
                return
            }

            // POST /api/peers/authorize - explicitly authorize a peer nodeId to join federation (admin-authenticated)
            if (req.method === 'POST' && pathname === '/api/peers/authorize') {
                const adminCheck = isAuthorizedAdminRequest(req, adminToken)
                if (!adminCheck.ok) {
                    respond(res, adminCheck.status, { error: adminCheck.error }, req)
                    return
                }
                const body = await readJsonBody(req)
                const list = Array.isArray(body.nodeIds)
                    ? body.nodeIds
                    : (body.nodeId ? [body.nodeId] : [])
                if (list.length === 0) {
                    respond(res, 400, { error: 'Missing peer nodeId or nodeIds' }, req)
                    return
                }
                let lastResult = null
                for (const id of list) {
                    lastResult = runtimeState.federation.authorizePeer(id)
                }
                respond(res, 200, lastResult, req)
                return
            }

            // POST /api/peers/revoke or DELETE /api/peers/authorize - revoke a peer nodeId (admin-authenticated)
            if ((req.method === 'POST' && pathname === '/api/peers/revoke') ||
                (req.method === 'DELETE' && pathname === '/api/peers/authorize')) {
                const adminCheck = isAuthorizedAdminRequest(req, adminToken)
                if (!adminCheck.ok) {
                    respond(res, adminCheck.status, { error: adminCheck.error }, req)
                    return
                }
                const body = await readJsonBody(req)
                if (!body.nodeId || typeof body.nodeId !== 'string') {
                    respond(res, 400, { error: 'Missing peer nodeId' }, req)
                    return
                }
                const result = runtimeState.federation.revokePeer(body.nodeId)
                respond(res, 200, result, req)
                return
            }

            // POST /api/peers - dynamically connect to another signaling server (admin-authenticated)
            if (req.method === 'POST' && pathname === '/api/peers') {
                const adminCheck = isAuthorizedAdminRequest(req, adminToken)
                if (!adminCheck.ok) {
                    respond(res, adminCheck.status, { error: adminCheck.error }, req)
                    return
                }
                const body = await readJsonBody(req)
                if (!body.url || typeof body.url !== 'string') {
                    respond(res, 400, { error: 'Missing peer WebSocket url' }, req)
                    return
                }
                const resolved = await runtimeState.federation.resolveAndValidatePeerUrl(body.url)
                if (!resolved) {
                    respond(res, 400, { error: 'Invalid, insecure, or disallowed peer WebSocket url' }, req)
                    return
                }
                const initiated = await runtimeState.federation.connectPeer(resolved.url, { resolved })
                respond(res, initiated ? 202 : 400, {
                    initiated,
                    url: resolved.url,
                    peers: runtimeState.federation.getPeersStatus()
                }, req)
                return
            }

            // GET /api/rooms - list active WebRTC rooms (local + federated)
            if (req.method === 'GET' && pathname === '/api/rooms') {
                respond(res, 200, {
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
                respond(res, 200, { key: targetId, online }, req)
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
                respond(res, 200, { presence }, req)
                return
            }

            respond(res, 404, { error: 'Not Found' }, req)
        } catch (err) {
            Logger.warn('http.request.error', {
                method: req.method,
                path: pathname,
                statusCode: err.statusCode || 400,
                error: err.message
            })
            respond(res, err.statusCode || 400, { error: err.message || 'Bad Request' }, req)
        }
    }
}

module.exports = {
    createHttpHandler,
    sendJson,
    readJsonBody,
    isAuthorizedAdminRequest
}
