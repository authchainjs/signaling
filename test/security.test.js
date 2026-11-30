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

    // Scenario 3: Sending peerHello with another legitimate server's publicKey + nodeId, signed with wrong privateKey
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

    // Mid-handshake (after peerHello, before peerAuth)
    const midWs = await connectAndReceiveOne(nodeB.wsUrl)
    const midClose = waitForClose(midWs)
    const midIdentity = await generateNodeIdentity()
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

    // Scenario 8: Outbound connection rejects forged peerWelcome (malicious peer server skipping/faking peerChallenge)
    const fakeServerPort = 3299
    const fakeWss = new WebSocketServer({ host: '127.0.0.1', port: fakeServerPort, path: '/signaling' })
    t.after(() => fakeWss.close())

    let forgedClosedOnFakeServer = false
    fakeWss.on('connection', (serverWs) => {
        serverWs.on('message', (raw) => {
            const m = JSON.parse(raw.toString('utf8'))
            if (m.peerHello) {
                // Skip peerChallenge and forge peerWelcome directly
                serverWs.send(JSON.stringify({
                    peerWelcome: true,
                    protocol: 'authchainjs-peer-v1',
                    authenticated: true,
                    nodeId: 'c'.repeat(64),
                    challengeIdI: m.challengeIdI,
                    challengeIdR: crypto.randomUUID(),
                    peers: ['ws://127.0.0.1:3998/signaling']
                }))
            }
        })
        serverWs.on('close', () => {
            forgedClosedOnFakeServer = true
        })
    })

    const addPeerRes = await fetch(`${nodeB.httpUrl}/api/peers`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${ADMIN_TOKEN}`
        },
        body: JSON.stringify({ url: `ws://127.0.0.1:${fakeServerPort}/signaling` })
    })
    assert.equal(addPeerRes.status, 202)
    await waitUntil(() => forgedClosedOnFakeServer, 5000)
    const peersB = await fetch(`${nodeB.httpUrl}/api/peers`).then(r => r.json())
    assert.equal(peersB.knownBackbones.includes('ws://127.0.0.1:3998/signaling'), false)
    const fakeOutbound = peersB.outbound.find(p => p.url.includes(`:${fakeServerPort}`))
    assert.ok(!fakeOutbound || fakeOutbound.authenticated === false)

    // Scenario 10: Idle connection that never completes handshake times out (nodeA has 600ms timeout)
    const idleWs = await connectAndReceiveOne(nodeA.wsUrl, {
        headers: { 'x-authchain-node': rogueIdentity.nodeId }
    })
    const idleClose = await waitForClose(idleWs, 3000)
    assert.equal(idleClose.code, 1008)

    validSession.ws.close()
})
