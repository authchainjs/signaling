const test = require('node:test')
const assert = require('node:assert/strict')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const crypto = require('node:crypto')
const { webcrypto } = require('node:crypto')
const { WebSocket, WebSocketServer } = require('ws')
const Credential = require('../lib/credential/')
const ConnectionGuard = require('../lib/connectionguard/')
const Federation = require('../lib/federation/')
const BlockchainFactory = require('../lib/blockchain/')

const ROOT_DIR = path.resolve(__dirname, '..')
const SERVER_ENTRY = path.join(ROOT_DIR, 'index.js')

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms))
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
    const start = Date.now()
    while (Date.now() - start < timeoutMs) {
        try {
            const res = await fetch(`${baseUrl}/health`)
            if (res.ok) {
                const data = await res.json()
                if (data.ready) {
                    return data
                }
            }
        } catch (_) {}
        await sleep(120)
    }
    throw new Error(`Timed out waiting for ${baseUrl}/health`)
}

async function waitUntil(fn, timeoutMs = 8000, intervalMs = 100) {
    const start = Date.now()
    let lastErr = null
    while (Date.now() - start < timeoutMs) {
        try {
            const result = await fn()
            if (result) {
                return result
            }
        } catch (err) {
            lastErr = err
        }
        await sleep(intervalMs)
    }
    throw lastErr || new Error('waitUntil timed out')
}

function startServerInstance({ port, backbones = [], tempDir, env = {} }) {
    const publicUrl = `ws://127.0.0.1:${port}/signaling`
    const child = spawn(process.execPath, [SERVER_ENTRY], {
        cwd: tempDir,
        env: {
            ...process.env,
            PORT: String(port),
            HOST: '127.0.0.1',
            PUBLIC_URL: publicUrl,
            BACKBONES: backbones.join(','),
            ALLOW_ORIGIN: '',
            TOKEN_SECRET: 'security-test-secret',
            HANDSHAKE_TIMEOUT_MS: '5000',
            ...env
        },
        stdio: ['ignore', 'pipe', 'pipe']
    })

    let stderr = ''
    child.stderr.on('data', chunk => {
        stderr += chunk.toString('utf8')
    })

    return {
        port,
        httpUrl: `http://127.0.0.1:${port}`,
        wsUrl: publicUrl,
        tempDir,
        child,
        getStderr: () => stderr
    }
}

async function stopServerInstance(instance) {
    if (!instance || !instance.child || instance.child.killed) {
        return
    }
    instance.child.kill('SIGTERM')
    await new Promise(resolve => {
        const timer = setTimeout(() => {
            try { instance.child.kill('SIGKILL') } catch (_) {}
            resolve()
        }, 2000)
        instance.child.once('exit', () => {
            clearTimeout(timer)
            resolve()
        })
    })
}

function encodeBase64Url(buffer) {
    return Buffer.from(buffer)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')
}

async function generateNodeIdentity() {
    const keyPair = await webcrypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
    )
    const pubJwk = await webcrypto.subtle.exportKey('jwk', keyPair.publicKey)
    const nodeId = Credential.computeNodeKeyId(pubJwk.x, pubJwk.y)
    return {
        keyPair,
        publicKey: { kty: 'EC', crv: 'P-256', key_ops: ['verify'], x: pubJwk.x, y: pubJwk.y },
        nodeId
    }
}

async function signText(privateKey, text) {
    const sig = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        privateKey,
        new TextEncoder().encode(text)
    )
    return encodeBase64Url(sig)
}

function buildPeerPayload({ signerRole, signerId, peerId, challengeIdI, nonceI, challengeIdR, nonceR, issuedAt, expiresAt }) {
    return [
        'authchainjs-peer-v1',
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

function buildPeerWelcomePayload({ signerId, peerId, challengeIdI, nonceI, challengeIdR, nonceR, issuedAt, expiresAt, chainLength, lastBlockHash, peers }) {
    const normalizedPeers = Array.isArray(peers) ? peers.map(p => String(p)) : []
    const peersDigest = crypto.createHash('sha256').update(JSON.stringify(normalizedPeers), 'utf8').digest('hex')
    return [
        'authchainjs-peer-v1',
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

function waitForClose(ws, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
        if (ws.readyState === WebSocket.CLOSED) {
            return resolve({ code: ws._closeCode || 1006, reason: '' })
        }
        const timer = setTimeout(() => reject(new Error('Expected WebSocket to close')), timeoutMs)
        ws.once('close', (code, reasonBuf) => {
            clearTimeout(timer)
            resolve({ code, reason: reasonBuf ? reasonBuf.toString('utf8') : '' })
        })
        ws.once('error', () => {})
    })
}

function connectAndReceiveOne(wsUrl, options = {}) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl, options)
        ws.once('open', () => resolve(ws))
        ws.once('error', reject)
    })
}

async function performValidPeerHandshake(wsUrl, identity) {
    const ws = await connectAndReceiveOne(wsUrl, { headers: { 'x-authchain-node': identity.nodeId } })
    const challengeIdI = crypto.randomUUID()
    const nonceI = crypto.randomBytes(32).toString('hex')

    const challengeMsg = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('peerChallenge timeout')), 4000)
        ws.once('message', raw => {
            clearTimeout(timer)
            resolve(JSON.parse(raw.toString('utf8')))
        })
        ws.once('close', (code) => {
            clearTimeout(timer)
            reject(new Error(`Closed before peerChallenge (${code})`))
        })
        ws.send(JSON.stringify({
            peerHello: true,
            protocol: 'authchainjs-peer-v1',
            nodeId: identity.nodeId,
            publicKey: identity.publicKey,
            challengeIdI,
            nonceI,
            issuedAt: Date.now(),
            chainLength: 1,
            lastBlockHash: '0'.repeat(64)
        }))
    })

    assert.equal(challengeMsg.peerChallenge, true)
    const initiatorPayload = buildPeerPayload({
        signerRole: 'initiator',
        signerId: identity.nodeId,
        peerId: challengeMsg.nodeId,
        challengeIdI,
        nonceI,
        challengeIdR: challengeMsg.challengeIdR,
        nonceR: challengeMsg.nonceR,
        issuedAt: challengeMsg.issuedAt,
        expiresAt: challengeMsg.expiresAt
    })
    const signatureI = await signText(identity.keyPair.privateKey, initiatorPayload)

    const welcomeMsg = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('peerWelcome timeout')), 4000)
        ws.once('message', raw => {
            clearTimeout(timer)
            resolve(JSON.parse(raw.toString('utf8')))
        })
        ws.once('close', (code) => {
            clearTimeout(timer)
            reject(new Error(`Closed before peerWelcome (${code})`))
        })
        ws.send(JSON.stringify({
            peerAuth: true,
            protocol: 'authchainjs-peer-v1',
            challengeIdR: challengeMsg.challengeIdR,
            signature: signatureI
        }))
    })

    assert.equal(welcomeMsg.peerWelcome, true)
    assert.equal(welcomeMsg.authenticated, true)
    assert.equal(typeof welcomeMsg.signature, 'string')
    return { ws, welcomeMsg, challengeMsg, challengeIdI, nonceI, signatureI }
}

test('Security Suite: mutual node auth, ConnectionGuard isolation, anti-replay, URL validation & timeouts', async (t) => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'authchain-sec-'))
    const dirA = path.join(tmpBase, 'nodeA')
    const dirB = path.join(tmpBase, 'nodeB')
    const dirC = path.join(tmpBase, 'nodeC')
    fs.mkdirSync(dirA)
    fs.mkdirSync(dirB)
    fs.mkdirSync(dirC)

    const ADMIN_TOKEN = 'super-secret-admin-token'
    const nodeA = startServerInstance({
        port: 3201,
        tempDir: dirA,
        env: {
            ALLOW_ORIGIN: 'https://allowed.example',
            ADMIN_TOKEN,
            ALLOW_PRIVATE_PEERS: 'false',
            HANDSHAKE_TIMEOUT_MS: '600'
        }
    })
    const nodeB = startServerInstance({
        port: 3202,
        tempDir: dirB,
        env: {
            ADMIN_TOKEN,
            ALLOW_PRIVATE_PEERS: 'true',
            HANDSHAKE_TIMEOUT_MS: '4000'
        }
    })

    t.after(async () => {
        await Promise.all([stopServerInstance(nodeA), stopServerInstance(nodeB)])
        fs.rmSync(tmpBase, { recursive: true, force: true })
    })

    const [healthA, healthB] = await Promise.all([
        waitForHealth(nodeA.httpUrl),
        waitForHealth(nodeB.httpUrl)
    ])
    assert.ok(healthA.nodeId && healthA.nodeId.length === 64)
    assert.ok(healthB.nodeId && healthB.nodeId.length === 64)

    // Scenario 0a: ConnectionGuard does NOT trust x-forwarded-for when TRUST_PROXY is false
    const guard = new ConnectionGuard('https://allowed.example', 900000, { trustProxy: false })
    const extractedIp = guard.getClientIp({
        headers: { 'x-real-ip': '1.2.3.4', 'x-forwarded-for': '5.6.7.8' },
        socket: { remoteAddress: '127.0.0.1' }
    })
    assert.equal(extractedIp, '127.0.0.1')

    // Scenario 0b: Legacy setupconn/open is disabled and never grants isAuth
    const legacyWs = await connectAndReceiveOne(nodeB.wsUrl)
    const legacyClose = waitForClose(legacyWs)
    legacyWs.send(JSON.stringify({ setupconn: true }))
    const legacyClosed = await legacyClose
    assert.equal(legacyClosed.code, 1008)

    // Scenario 0c: POST /api/peers requires ADMIN_TOKEN
    const unauthPeerPost = await fetch(`${nodeB.httpUrl}/api/peers`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'ws://127.0.0.1:3999/signaling' })
    })
    assert.equal(unauthPeerPost.status, 401)

    // Scenario 1: Common client trying to pass as Node using fake x-authchain-node header under ALLOW_ORIGIN
    await assert.rejects(async () => {
        // Without Origin and without x-authchain-node, ALLOW_ORIGIN rejects with 401 at HTTP upgrade
        await connectAndReceiveOne(nodeA.wsUrl)
    })
    const fakeHeaderWs = await connectAndReceiveOne(nodeA.wsUrl, {
        headers: { 'x-authchain-node': 'a'.repeat(64) }
    })
    const fakeHeaderClose = waitForClose(fakeHeaderWs)
    // Socket marked _requirePeerAuth CANNOT invoke user crypto/signaling actions
    fakeHeaderWs.send(JSON.stringify({ action: 'registerChallenge' }))
    const fakeClosed = await fakeHeaderClose
    assert.equal(fakeClosed.code, 1008)

    // Scenario 2: Sending peerHello with invented nodeId (mismatching SHA-256 of publicKey)
    const rogueIdentity = await generateNodeIdentity()
    const inventedWs = await connectAndReceiveOne(nodeB.wsUrl)
    const inventedClose = waitForClose(inventedWs)
    inventedWs.send(JSON.stringify({
        peerHello: true,
        protocol: 'authchainjs-peer-v1',
        nodeId: 'f'.repeat(64),
        publicKey: rogueIdentity.publicKey,
        challengeIdI: crypto.randomUUID(),
        nonceI: crypto.randomBytes(32).toString('hex'),
        issuedAt: Date.now()
    }))
    assert.equal((await inventedClose).code, 1008)

    // Scenario 2b: Valid ECDSA keypair NOT authorized in federation must fail fail-closed
    const unauthWs = await connectAndReceiveOne(nodeB.wsUrl)
    const unauthClose = waitForClose(unauthWs)
    unauthWs.send(JSON.stringify({
        peerHello: true,
        protocol: 'authchainjs-peer-v1',
        nodeId: rogueIdentity.nodeId,
        publicKey: rogueIdentity.publicKey,
        challengeIdI: crypto.randomUUID(),
        nonceI: crypto.randomBytes(32).toString('hex'),
        issuedAt: Date.now()
    }))
    assert.equal((await unauthClose).code, 1008)

    // Authorize rogueIdentity on nodeA and nodeB via admin endpoint (requires ADMIN_TOKEN)
    const unauthzReq = await fetch(`${nodeB.httpUrl}/api/peers/authorize`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nodeId: rogueIdentity.nodeId })
    })
    assert.equal(unauthzReq.status, 401)

    for (const baseUrl of [nodeA.httpUrl, nodeB.httpUrl]) {
        const authzRes = await fetch(`${baseUrl}/api/peers/authorize`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${ADMIN_TOKEN}`
            },
            body: JSON.stringify({ nodeId: rogueIdentity.nodeId })
        })
        assert.equal(authzRes.status, 200)
    }

    // Authorize healthA on nodeB specifically to test private-key spoofing of an authorized node (Scenario 3)
    const authzARes = await fetch(`${nodeB.httpUrl}/api/peers/authorize`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${ADMIN_TOKEN}`
        },
        body: JSON.stringify({ nodeId: healthA.nodeId })
    })
    assert.equal(authzARes.status, 200)

    // Scenario 3: Sending peerHello with another legitimate authorized server's publicKey + nodeId, signed with wrong privateKey
    const chainResp = await fetch(`${nodeA.httpUrl}/api/chain`).then(r => r.json())
    const nodeABlock = chainResp.blocks.find(b => Credential.computeNodeKeyId(b.publicKey.x, b.publicKey.y) === healthA.nodeId)
    assert.ok(nodeABlock)
    const spoofWs = await connectAndReceiveOne(nodeB.wsUrl)
    const spoofClose = waitForClose(spoofWs)
    const spoofChalIdI = crypto.randomUUID()
    const spoofNonceI = crypto.randomBytes(32).toString('hex')
    spoofWs.send(JSON.stringify({
        peerHello: true,
        protocol: 'authchainjs-peer-v1',
        nodeId: healthA.nodeId,
        publicKey: { kty: 'EC', crv: 'P-256', x: nodeABlock.publicKey.x, y: nodeABlock.publicKey.y },
        challengeIdI: spoofChalIdI,
        nonceI: spoofNonceI,
        issuedAt: Date.now()
    }))
    const spoofChallenge = await new Promise((resolve) => spoofWs.once('message', r => resolve(JSON.parse(r.toString('utf8')))))
    assert.equal(spoofChallenge.peerChallenge, true)
    const wrongPayload = buildPeerPayload({
        signerRole: 'initiator',
        signerId: healthA.nodeId,
        peerId: spoofChallenge.nodeId,
        challengeIdI: spoofChalIdI,
        nonceI: spoofNonceI,
        challengeIdR: spoofChallenge.challengeIdR,
        nonceR: spoofChallenge.nonceR,
        issuedAt: spoofChallenge.issuedAt,
        expiresAt: spoofChallenge.expiresAt
    })
    const wrongKeySig = await signText(rogueIdentity.keyPair.privateKey, wrongPayload)
    spoofWs.send(JSON.stringify({
        peerAuth: true,
        protocol: 'authchainjs-peer-v1',
        challengeIdR: spoofChallenge.challengeIdR,
        signature: wrongKeySig
    }))
    assert.equal((await spoofClose).code, 1008)

    // Scenario 4: Invalid signature & reflection attack (resending responder's signature as initiator)
    const reflectWs = await connectAndReceiveOne(nodeB.wsUrl)
    const reflectClose = waitForClose(reflectWs)
    const rIdI = crypto.randomUUID()
    const rNonceI = crypto.randomBytes(32).toString('hex')
    reflectWs.send(JSON.stringify({
        peerHello: true,
        protocol: 'authchainjs-peer-v1',
        nodeId: rogueIdentity.nodeId,
        publicKey: rogueIdentity.publicKey,
        challengeIdI: rIdI,
        nonceI: rNonceI,
        issuedAt: Date.now()
    }))
    const reflectChal = await new Promise((resolve) => reflectWs.once('message', r => resolve(JSON.parse(r.toString('utf8')))))
    reflectWs.send(JSON.stringify({
        peerAuth: true,
        protocol: 'authchainjs-peer-v1',
        challengeIdR: reflectChal.challengeIdR,
        signature: reflectChal.signature // reflection!
    }))
    assert.equal((await reflectClose).code, 1008)

    // Scenario 5: Replay attack (reusing challengeIdR + signature on new connection)
    const validSession = await performValidPeerHandshake(nodeB.wsUrl, rogueIdentity)
    const replayWs = await connectAndReceiveOne(nodeB.wsUrl)
    const replayClose = waitForClose(replayWs)
    replayWs.send(JSON.stringify({
        peerAuth: true,
        protocol: 'authchainjs-peer-v1',
        challengeIdR: validSession.challengeMsg.challengeIdR,
        signature: validSession.signatureI
    }))
    assert.equal((await replayClose).code, 1008)

    // Scenario 6: Duplicate nodeId connection does NOT clear legitimate node's presence
    const trackedUser = '1'.repeat(64)
    validSession.ws.send(JSON.stringify({
        peerUserPresence: true,
        id: trackedUser,
        online: true,
        nodeId: '9'.repeat(64), // spoofed nodeId should be ignored and attributed to rogueIdentity.nodeId
        hopId: crypto.randomUUID()
    }))
    await waitUntil(async () => {
        const p = await fetch(`${nodeB.httpUrl}/api/presence/${trackedUser}`).then(r => r.json())
        return p.online === true
    })

    // Attempt second connection claiming the SAME nodeId
    const dupSessionPromise = performValidPeerHandshake(nodeB.wsUrl, rogueIdentity)
    await assert.rejects(dupSessionPromise, /1008/)
    // Presence from legitimate session must STILL be online
    const presenceAfterDup = await fetch(`${nodeB.httpUrl}/api/presence/${trackedUser}`).then(r => r.json())
    assert.equal(presenceAfterDup.online, true)

    // Scenario 9: Reject peerAnnounce with internal/metadata/non-WS URLs (tested on nodeA with ALLOW_PRIVATE_PEERS=false)
    const validOnA = await performValidPeerHandshake(nodeA.wsUrl, rogueIdentity)
    for (const badUrl of [
        'http://evil.example/signaling',
        'ws://169.254.169.254/latest/meta-data',
        'ws://127.0.0.1:9999/signaling',
        'ws://10.0.0.5:3000/signaling'
    ]) {
        validOnA.ws.send(JSON.stringify({
            peerAnnounce: true,
            url: badUrl,
            nodeId: rogueIdentity.nodeId,
            hopId: crypto.randomUUID()
        }))
    }
    await sleep(250)
    const peersStatusA = await fetch(`${nodeA.httpUrl}/api/peers`).then(r => r.json())
    assert.deepEqual(peersStatusA.knownBackbones, [])
    validOnA.ws.close()

    // Scenario 7: All 8 federation messages rejected before handshake completion (both fresh open & mid-handshake)
    const preAuthPayloads = [
        { peerAnnounce: true, url: 'ws://evil.example:9000/signaling', nodeId: 'b'.repeat(64), hopId: 'h1' },
        { peerSyncRequest: true },
        { peerChainSync: true, blocks: [] },
        { peerNewBlock: '0'.repeat(258) },
        { peerRoomCreate: true, room: { broadcaster: 'fake-room', roomToken: 'x' }, hopId: 'h2' },
        { peerRoomLeave: true, broadcaster: 'fake-room', hopId: 'h3' },
        { peerUserPresence: true, id: 'u'.repeat(64), online: true, hopId: 'h4' },
        { peerSignal: true, target: 't'.repeat(64), payload: { sdpOffer: {} }, hopId: 'h5' }
    ]
    for (const msg of preAuthPayloads) {
        const preWs = await connectAndReceiveOne(nodeB.wsUrl)
        const preClose = waitForClose(preWs)
        preWs.send(JSON.stringify(msg))
        assert.equal((await preClose).code, 1008)
    }

    // Mid-handshake (after peerHello/peerChallenge, before peerAuth)
    const midIdentity = await generateNodeIdentity()
    await fetch(`${nodeB.httpUrl}/api/peers/authorize`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${ADMIN_TOKEN}`
        },
        body: JSON.stringify({ nodeId: midIdentity.nodeId })
    }).then(r => assert.equal(r.status, 200))

    const midWs = await connectAndReceiveOne(nodeB.wsUrl)
    const midClose = waitForClose(midWs)
    midWs.send(JSON.stringify({
        peerHello: true,
        protocol: 'authchainjs-peer-v1',
        nodeId: midIdentity.nodeId,
        publicKey: midIdentity.publicKey,
        challengeIdI: crypto.randomUUID(),
        nonceI: crypto.randomBytes(32).toString('hex'),
        issuedAt: Date.now()
    }))
    await new Promise(resolve => midWs.once('message', resolve))
    midWs.send(JSON.stringify({ peerUserPresence: true, id: 'z'.repeat(64), online: true, hopId: 'h-mid' }))
    assert.equal((await midClose).code, 1008)
    const midPresence = await fetch(`${nodeB.httpUrl}/api/presence/${'z'.repeat(64)}`).then(r => r.json())
    assert.equal(midPresence.online, false)

    // Scenario 8b: Forging peerWelcome AFTER receiving a valid signed peerChallenge
    // Both unsigned peerWelcome and tampered/wrong-key signed peerWelcome must be rejected with 1008
    const maliciousResponder = await generateNodeIdentity()
    await fetch(`${nodeB.httpUrl}/api/peers/authorize`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${ADMIN_TOKEN}`
        },
        body: JSON.stringify({ nodeId: maliciousResponder.nodeId })
    }).then(r => assert.equal(r.status, 200))

    for (const mode of ['unsigned-welcome', 'tampered-peers-welcome', 'wrong-signer-welcome']) {
        const mockPort = mode === 'unsigned-welcome' ? 3297 : (mode === 'tampered-peers-welcome' ? 3296 : 3295)
        const mockWss = new WebSocketServer({ host: '127.0.0.1', port: mockPort, path: '/signaling' })
        let closedCode = null
        let capturedState = null

        mockWss.on('connection', (serverWs) => {
            serverWs.on('message', async (raw) => {
                const m = JSON.parse(raw.toString('utf8'))
                if (m.peerHello) {
                    const challengeIdR = crypto.randomUUID()
                    const nonceR = crypto.randomBytes(32).toString('hex')
                    const issuedAt = Date.now()
                    const expiresAt = issuedAt + 4000
                    const payload = buildPeerPayload({
                        signerRole: 'responder',
                        signerId: maliciousResponder.nodeId,
                        peerId: m.nodeId,
                        challengeIdI: m.challengeIdI,
                        nonceI: m.nonceI,
                        challengeIdR,
                        nonceR,
                        issuedAt,
                        expiresAt
                    })
                    const sigR = await signText(maliciousResponder.keyPair.privateKey, payload)
                    capturedState = { m, challengeIdR, nonceR, issuedAt, expiresAt }
                    serverWs.send(JSON.stringify({
                        peerChallenge: true,
                        protocol: 'authchainjs-peer-v1',
                        nodeId: maliciousResponder.nodeId,
                        publicKey: maliciousResponder.publicKey,
                        challengeIdI: m.challengeIdI,
                        challengeIdR,
                        nonceR,
                        issuedAt,
                        expiresAt,
                        signature: sigR
                    }))
                    return
                }
                if (m.peerAuth && capturedState) {
                    const welcomeIssuedAt = Date.now()
                    const welcomeExpiresAt = welcomeIssuedAt + 4000
                    const signedPeers = ['ws://127.0.0.1:3995/signaling']
                    const baseMsg = {
                        peerWelcome: true,
                        protocol: 'authchainjs-peer-v1',
                        authenticated: true,
                        nodeId: maliciousResponder.nodeId,
                        challengeIdI: capturedState.m.challengeIdI,
                        challengeIdR: capturedState.challengeIdR,
                        issuedAt: welcomeIssuedAt,
                        expiresAt: welcomeExpiresAt,
                        chainLength: 10,
                        lastBlockHash: 'a'.repeat(64),
                        peers: signedPeers
                    }
                    if (mode === 'unsigned-welcome') {
                        serverWs.send(JSON.stringify({
                            ...baseMsg,
                            peers: ['ws://127.0.0.1:3994/signaling']
                        }))
                    } else if (mode === 'tampered-peers-welcome') {
                        const welcomePayload = buildPeerWelcomePayload({
                            signerId: maliciousResponder.nodeId,
                            peerId: capturedState.m.nodeId,
                            challengeIdI: capturedState.m.challengeIdI,
                            nonceI: capturedState.m.nonceI,
                            challengeIdR: capturedState.challengeIdR,
                            nonceR: capturedState.nonceR,
                            issuedAt: welcomeIssuedAt,
                            expiresAt: welcomeExpiresAt,
                            chainLength: 10,
                            lastBlockHash: 'a'.repeat(64),
                            peers: signedPeers
                        })
                        const validSigW = await signText(maliciousResponder.keyPair.privateKey, welcomePayload)
                        serverWs.send(JSON.stringify({
                            ...baseMsg,
                            peers: ['ws://127.0.0.1:3993/signaling'], // tampered after signing!
                            signature: validSigW
                        }))
                    } else {
                        const welcomePayload = buildPeerWelcomePayload({
                            signerId: maliciousResponder.nodeId,
                            peerId: capturedState.m.nodeId,
                            challengeIdI: capturedState.m.challengeIdI,
                            nonceI: capturedState.m.nonceI,
                            challengeIdR: capturedState.challengeIdR,
                            nonceR: capturedState.nonceR,
                            issuedAt: welcomeIssuedAt,
                            expiresAt: welcomeExpiresAt,
                            chainLength: 10,
                            lastBlockHash: 'a'.repeat(64),
                            peers: ['ws://127.0.0.1:3992/signaling']
                        })
                        const wrongSignerSigW = await signText(rogueIdentity.keyPair.privateKey, welcomePayload)
                        serverWs.send(JSON.stringify({
                            ...baseMsg,
                            peers: ['ws://127.0.0.1:3992/signaling'],
                            signature: wrongSignerSigW
                        }))
                    }
                }
            })
            serverWs.on('close', (code) => {
                closedCode = code
            })
        })

        const addRes = await fetch(`${nodeB.httpUrl}/api/peers`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${ADMIN_TOKEN}`
            },
            body: JSON.stringify({ url: `ws://127.0.0.1:${mockPort}/signaling` })
        })
        assert.equal(addRes.status, 202)
        await waitUntil(() => closedCode !== null, 5000)
        assert.equal(closedCode, 1008, `${mode} must close with 1008`)

        const statusAfter = await fetch(`${nodeB.httpUrl}/api/peers`).then(r => r.json())
        for (const evilPort of ['3994', '3993', '3992']) {
            assert.equal(
                statusAfter.knownBackbones.some(u => u.includes(`:${evilPort}`)),
                false,
                `${mode} must not absorb forged peer list`
            )
        }
        const outEntry = statusAfter.outbound.find(p => p.url.includes(`:${mockPort}`))
        assert.ok(!outEntry || outEntry.authenticated === false)

        await new Promise(resolve => mockWss.close(resolve))
    }

    // Scenario 8c: Revoking an active peer immediately closes its connection and blocks future handshakes
    const revokeRes = await fetch(`${nodeB.httpUrl}/api/peers/revoke`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${ADMIN_TOKEN}`
        },
        body: JSON.stringify({ nodeId: rogueIdentity.nodeId })
    })
    assert.equal(revokeRes.status, 200)
    const revokedClose = await waitForClose(validSession.ws, 4000)
    assert.equal(revokedClose.code, 1008)
    await assert.rejects(performValidPeerHandshake(nodeB.wsUrl, rogueIdentity), /1008|Closed/)

    // Scenario 10: Idle connection that never completes handshake times out (nodeA has 600ms timeout)
    const idleWs = await connectAndReceiveOne(nodeA.wsUrl, {
        headers: { 'x-authchain-node': rogueIdentity.nodeId }
    })
    const idleClose = await waitForClose(idleWs, 3000)
    assert.equal(idleClose.code, 1008)

    // Scenario 11: Private credentials at rest in security/credential.json are ALWAYS encrypted
    const storedCredB = JSON.parse(fs.readFileSync(path.join(dirB, 'security', 'credential.json'), 'utf8'))
    assert.equal(storedCredB.ecdsa[2].encrypted, true)
    assert.equal(storedCredB.ecdsa[2].alg, 'PBKDF2-AES-256-GCM')
    assert.ok(storedCredB.ecdsa[2].salt && storedCredB.ecdsa[2].iv && storedCredB.ecdsa[2].tag && storedCredB.ecdsa[2].ciphertext)
    assert.equal(storedCredB.aesgcm.encrypted, true)
    assert.equal(storedCredB.aesgcm.alg, 'PBKDF2-AES-256-GCM')
})

test('Security Suite: production wss:// requirement, fail-fast credential protection, and DNS rebinding / CIDR defense', async (t) => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'authchain-prod-sec-'))
    const prodFailDir = path.join(tmpBase, 'prod-no-secret')
    const prodOkDir = path.join(tmpBase, 'prod-ok')
    const prodPlaintextDir = path.join(tmpBase, 'prod-plaintext')
    fs.mkdirSync(prodFailDir)
    fs.mkdirSync(prodOkDir)
    fs.mkdirSync(prodPlaintextDir)

    let prodNode = null
    t.after(async () => {
        await stopServerInstance(prodNode)
        fs.rmSync(tmpBase, { recursive: true, force: true })
    })

    // 1. In NODE_ENV=production without CREDENTIAL_SECRET/FINGERPRINT, server MUST refuse to start
    const failExitCode = await new Promise((resolve) => {
        const child = spawn(process.execPath, [SERVER_ENTRY], {
            cwd: prodFailDir,
            env: {
                ...process.env,
                NODE_ENV: 'production',
                PORT: '3211',
                HOST: '127.0.0.1',
                CREDENTIAL_SECRET: '',
                FINGERPRINT: ''
            },
            stdio: ['ignore', 'pipe', 'pipe']
        })
        child.once('exit', (code) => resolve(code))
    })
    assert.notEqual(failExitCode, 0)
    assert.equal(fs.existsSync(path.join(prodFailDir, 'security', 'credential.json')), false)

    // 2. In NODE_ENV=production, unencrypted plaintext credential.json MUST be rejected
    fs.mkdirSync(path.join(prodPlaintextDir, 'security'), { recursive: true })
    fs.writeFileSync(path.join(prodPlaintextDir, 'security', 'credential.json'), JSON.stringify({
        aesgcm: 'plaintext-secret-key',
        ecdsa: {
            0: 'a'.repeat(43),
            1: 'b'.repeat(43),
            2: 'plaintext-private-d',
            3: 'a'.repeat(43),
            4: 'b'.repeat(43)
        }
    }))
    const plaintextExitCode = await new Promise((resolve) => {
        const child = spawn(process.execPath, [SERVER_ENTRY], {
            cwd: prodPlaintextDir,
            env: {
                ...process.env,
                NODE_ENV: 'production',
                PORT: '3212',
                HOST: '127.0.0.1',
                CREDENTIAL_SECRET: 'prod-strong-secret'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        })
        child.once('exit', (code) => resolve(code))
    })
    assert.notEqual(plaintextExitCode, 0)

    // 3. In NODE_ENV=production with CREDENTIAL_SECRET: boots, encrypts at rest, and enforces wss://
    const PROD_ADMIN = 'prod-admin-token'
    prodNode = startServerInstance({
        port: 3213,
        backbones: ['ws://127.0.0.1:3999/signaling'],
        tempDir: prodOkDir,
        env: {
            NODE_ENV: 'production',
            PUBLIC_URL: 'ws://127.0.0.1:3213/signaling', // insecure ws:// must not be announced
            CREDENTIAL_SECRET: 'prod-strong-secret-123',
            ADMIN_TOKEN: PROD_ADMIN
        }
    })
    await waitForHealth(prodNode.httpUrl)

    const prodPeersStatus = await fetch(`${prodNode.httpUrl}/api/peers`).then(r => r.json())
    assert.equal(prodPeersStatus.requireTlsPeers, true)
    assert.equal(prodPeersStatus.allowPrivatePeers, false)
    assert.equal(prodPeersStatus.requirePeerAuthorization, true)
    assert.deepEqual(prodPeersStatus.knownBackbones, [])
    assert.equal(prodPeersStatus.selfUrl, null)

    // POST /api/peers with ws:// MUST be rejected with 400 in production
    const wsRejectRes = await fetch(`${prodNode.httpUrl}/api/peers`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${PROD_ADMIN}`
        },
        body: JSON.stringify({ url: 'ws://93.184.216.34:3000/signaling' })
    })
    assert.equal(wsRejectRes.status, 400)

    // 4. DNS & CIDR validation + DNS rebinding (TOCTOU) protection
    const dnsTestDir = path.join(tmpBase, 'dns-sec')
    fs.mkdirSync(dnsTestDir)
    const chain = BlockchainFactory()
    const credMgr = await new Promise((resolve, reject) => {
        const cm = new Credential(chain, { securityDir: dnsTestDir })
        cm.once('done', () => resolve(cm))
        cm.once('error', reject)
    })

    // Trap server on 127.0.0.1 to detect if DNS rebinding leaks connection to loopback
    let trapHit = false
    const trapPort = 3294
    const trapWss = new WebSocketServer({ host: '127.0.0.1', port: trapPort, path: '/signaling' })
    t.after(() => trapWss.close())
    trapWss.on('connection', () => {
        trapHit = true
    })

    let lookupCount = 0
    const mockRebindLookup = async (hostname) => {
        lookupCount += 1
        if (hostname === 'mixed.attacker.example') {
            return [
                { address: '93.184.216.34', family: 4 },
                { address: '127.0.0.1', family: 4 }
            ]
        }
        if (hostname === 'metadata.attacker.example') {
            return [{ address: '169.254.169.254', family: 4 }]
        }
        if (hostname === 'ipv6mapped.attacker.example') {
            return [{ address: '::ffff:7f00:1', family: 6 }]
        }
        if (hostname === 'rebind.attacker.example') {
            // First lookup returns public IP; any unpinned second lookup would return loopback 127.0.0.1!
            return lookupCount === 1
                ? [{ address: '198.51.101.42', family: 4 }]
                : [{ address: '127.0.0.1', family: 4 }]
        }
        return []
    }

    const fedStrict = new Federation({
        chain,
        credentialManager: credMgr,
        peersStorePath: dnsTestDir,
        allowPrivatePeers: false,
        requireTlsPeers: true,
        dnsLookup: mockRebindLookup
    })
    t.after(() => fedStrict.stop())

    const blockedUrls = [
        'ws://93.184.216.34:3000/signaling', // ws:// disallowed under requireTlsPeers
        'wss://169.254.169.254/latest/meta-data',
        'wss://127.0.0.1:3000/signaling',
        'wss://10.0.0.1:3000/signaling',
        'wss://172.16.0.5:3000/signaling',
        'wss://192.168.1.5:3000/signaling',
        'wss://100.64.0.1:3000/signaling',
        'wss://0.0.0.0:3000/signaling',
        'wss://224.0.0.1:3000/signaling',
        'wss://[::1]:3000/signaling',
        'wss://[::ffff:7f00:1]:3000/signaling',
        'wss://[::ffff:a9fe:a9fe]:3000/signaling',
        'wss://[fe80::1]:3000/signaling',
        'wss://[fc00::1]:3000/signaling',
        'wss://localhost.:3000/signaling',
        'wss://internal.service.local:3000/signaling',
        'wss://mixed.attacker.example:3000/signaling',
        'wss://metadata.attacker.example:3000/signaling',
        'wss://ipv6mapped.attacker.example:3000/signaling'
    ]

    for (const url of blockedUrls) {
        assert.equal(await fedStrict.resolveAndValidatePeerUrl(url), null, `Expected ${url} to be blocked`)
    }

    // DNS rebinding test: connectPeer resolves once to public IP 198.51.101.42 and pins socket lookup,
    // never issuing a second lookup and never connecting to 127.0.0.1 trap server.
    const fedRebind = new Federation({
        chain,
        credentialManager: credMgr,
        peersStorePath: dnsTestDir,
        allowPrivatePeers: false,
        requireTlsPeers: false,
        dnsLookup: mockRebindLookup
    })
    t.after(() => fedRebind.stop())

    lookupCount = 0
    const initiated = await fedRebind.connectPeer(`ws://rebind.attacker.example:${trapPort}/signaling`)
    assert.equal(initiated, true)
    assert.equal(lookupCount, 1, 'connectPeer must resolve DNS once and pin the validated IP')
    await sleep(300)
    assert.equal(trapHit, false, 'Pinned lookup must prevent TOCTOU DNS rebinding to 127.0.0.1')
    fedRebind.stop()
})
