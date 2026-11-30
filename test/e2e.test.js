const test = require('node:test')
const assert = require('node:assert/strict')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { webcrypto } = require('node:crypto')
const { WebSocket } = require('ws')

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
        } catch (_) {
            // server still booting
        }
        await sleep(150)
    }
    throw new Error(`Timed out waiting for ${baseUrl}/health`)
}

async function waitUntil(fn, timeoutMs = 10000, intervalMs = 150) {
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
            TOKEN_SECRET: 'test-secret-key',
            ADMIN_TOKEN: 'e2e-admin-token',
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

async function authorizePeerOnNode(baseUrl, peerNodeId) {
    const res = await fetch(`${baseUrl}/api/peers/authorize`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer e2e-admin-token'
        },
        body: JSON.stringify({ nodeId: peerNodeId })
    })
    assert.equal(res.status, 200)
    return res.json()
}

async function connectPeerOnNode(baseUrl, peerWsUrl) {
    const res = await fetch(`${baseUrl}/api/peers`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer e2e-admin-token'
        },
        body: JSON.stringify({ url: peerWsUrl })
    })
    assert.equal(res.status, 202)
    return res.json()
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

function arrayBufferToBase64Url(buffer) {
    return Buffer.from(buffer)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')
}

async function generateBrowserStyleKeys() {
    const keyPair = await webcrypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
    )
    const pubJwk = await webcrypto.subtle.exportKey('jwk', keyPair.publicKey)
    const privJwk = await webcrypto.subtle.exportKey('jwk', keyPair.privateKey)
    return {
        keyPair,
        pubJwk,
        privJwk,
        x: pubJwk.x,
        y: pubJwk.y
    }
}

async function signChallenge(privateKey, challenge) {
    const encoded = new TextEncoder().encode(challenge)
    const sig = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        privateKey,
        encoded
    )
    return arrayBufferToBase64Url(sig)
}

function connectAndAuthWs(wsUrl, { id, privateKey }) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl)
        const inbox = []
        const waiters = []

        const pushMsg = (msg) => {
            for (let i = 0; i < waiters.length; i++) {
                const w = waiters[i]
                if (w.predicate(msg)) {
                    waiters.splice(i, 1)
                    clearTimeout(w.timer)
                    w.resolve(msg)
                    return
                }
            }
            inbox.push(msg)
        }

        const waitForMsg = (predicate, timeoutMs = 8000) => {
            for (let i = 0; i < inbox.length; i++) {
                if (predicate(inbox[i])) {
                    return Promise.resolve(inbox.splice(i, 1)[0])
                }
            }
            return new Promise((res, rej) => {
                const timer = setTimeout(() => {
                    const idx = waiters.findIndex(w => w.resolve === res)
                    if (idx !== -1) waiters.splice(idx, 1)
                    rej(new Error('Timed out waiting for WebSocket message'))
                }, timeoutMs)
                waiters.push({ predicate, resolve: res, timer })
            })
        }

        ws.on('open', () => {
            ws.send(JSON.stringify({ action: 'challenge', id }))
        })

        ws.on('message', async raw => {
            const msg = JSON.parse(raw.toString('utf8'))
            if (msg.action === 'challengeIssued') {
                const signature = await signChallenge(privateKey, msg.challenge)
                ws.send(JSON.stringify({
                    action: 'verify',
                    challengeId: msg.challengeId,
                    signature
                }))
                return
            }
            if (msg.action === 'verifyResult') {
                if (!msg.authenticated) {
                    reject(new Error(msg.error || 'WS verify failed'))
                    return
                }
                resolve({ ws, auth: msg, waitForMsg })
                return
            }
            pushMsg(msg)
        })

        ws.on('error', reject)
    })
}

test('E2E: 3-node federation, blockchain replication, challenge-response auth, SDK & cross-server WebRTC signaling', async (t) => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'authchain-e2e-'))
    const dir1 = path.join(tmpBase, 'node1')
    const dir2 = path.join(tmpBase, 'node2')
    const dir3 = path.join(tmpBase, 'node3')
    fs.mkdirSync(dir1)
    fs.mkdirSync(dir2)
    fs.mkdirSync(dir3)

    const s1 = startServerInstance({ port: 3101, tempDir: dir1 })
    let s2 = null
    let s3 = null

    t.after(async () => {
        await Promise.all([
            stopServerInstance(s1),
            stopServerInstance(s2),
            stopServerInstance(s3)
        ])
        fs.rmSync(tmpBase, { recursive: true, force: true })
    })

    // 1. Wait for Node 1 and Node 2 to boot, authorize peers mutually, and converge chains
    const h1 = await waitForHealth(s1.httpUrl)
    s2 = startServerInstance({
        port: 3102,
        tempDir: dir2,
        env: { ALLOWED_PEER_IDS: h1.nodeId }
    })
    const h2 = await waitForHealth(s2.httpUrl)
    assert.equal(h1.status, 'ok')
    assert.equal(h2.status, 'ok')

    await authorizePeerOnNode(s1.httpUrl, h2.nodeId)
    await connectPeerOnNode(s2.httpUrl, s1.wsUrl)

    await waitUntil(async () => {
        const c1 = await fetch(`${s1.httpUrl}/api/chain`).then(r => r.json())
        const c2 = await fetch(`${s2.httpUrl}/api/chain`).then(r => r.json())
        return c1.length === 2 && c2.length === 2 && c1.lastBlockHash === c2.lastBlockHash
    })

    // 2. Serve & validate browser SDK (/authchain-client.js)
    const sdkRes = await fetch(`${s1.httpUrl}/authchain-client.js`)
    assert.equal(sdkRes.status, 200)
    const sdkCode = await sdkRes.text()
    assert.match(sdkCode, /class AuthChainClient/)

    // 3. Anti-spam registration checks + Register User A & User B keys
    const userA = await generateBrowserStyleKeys()
    const userB = await generateBrowserStyleKeys()
    const cryptoNode = require('node:crypto')

    const registerWithPow = async (baseUrl, keys) => {
        const regChal = await fetch(`${baseUrl}/api/keys/challenge`).then(r => r.json())
        assert.ok(regChal.challengeId && regChal.salt && regChal.difficulty >= 1)
        const prefix = '0'.repeat(regChal.difficulty)
        let nonce = 0
        while (true) {
            const h = cryptoNode.createHash('sha256').update(`${regChal.salt}:${keys.x}:${keys.y}:${nonce}`, 'utf8').digest('hex')
            if (h.startsWith(prefix)) break
            nonce += 1
        }
        const sig = await signChallenge(keys.keyPair.privateKey, `${regChal.salt}:${keys.x}:${keys.y}:${nonce}`)
        const res = await fetch(`${baseUrl}/api/keys`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ x: keys.x, y: keys.y, challengeId: regChal.challengeId, nonce, signature: sig })
        })
        assert.equal(res.status, 201)
        return res.json()
    }

    // Spam without PoW/signature must fail with 400
    const spamNoPow = await fetch(`${s1.httpUrl}/api/keys`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ x: userA.x, y: userA.y })
    })
    assert.equal(spamNoPow.status, 400)

    // Invalid PoW must fail with 400
    const badRegChal = await fetch(`${s1.httpUrl}/api/keys/challenge`).then(r => r.json())
    const badSig = await signChallenge(userA.keyPair.privateKey, `${badRegChal.salt}:${userA.x}:${userA.y}:invalid-nonce`)
    const spamBadPow = await fetch(`${s1.httpUrl}/api/keys`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ x: userA.x, y: userA.y, challengeId: badRegChal.challengeId, nonce: 'invalid-nonce', signature: badSig })
    })
    assert.equal(spamBadPow.status, 400)

    // Valid PoW signed by wrong private key must fail with 401
    const wrongOwnerChal = await fetch(`${s1.httpUrl}/api/keys/challenge`).then(r => r.json())
    let wrongNonce = 0
    while (true) {
        const h = cryptoNode.createHash('sha256').update(`${wrongOwnerChal.salt}:${userA.x}:${userA.y}:${wrongNonce}`, 'utf8').digest('hex')
        if (h.startsWith('0'.repeat(wrongOwnerChal.difficulty))) break
        wrongNonce += 1
    }
    const wrongOwnerSig = await signChallenge(userB.keyPair.privateKey, `${wrongOwnerChal.salt}:${userA.x}:${userA.y}:${wrongNonce}`)
    const spamWrongOwner = await fetch(`${s1.httpUrl}/api/keys`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ x: userA.x, y: userA.y, challengeId: wrongOwnerChal.challengeId, nonce: wrongNonce, signature: wrongOwnerSig })
    })
    assert.equal(spamWrongOwner.status, 401)

    const regA = await registerWithPow(s1.httpUrl, userA)
    assert.equal(regA.x, userA.x)
    assert.equal(regA.y, userA.y)
    assert.ok(regA.id && regA.id.length === 64)

    // Verify User A's public key replicated to Node 2 automatically
    const lookupAOnNode2 = await waitUntil(async () => {
        const res = await fetch(`${s2.httpUrl}/api/keys/${regA.id}`)
        if (!res.ok) return false
        return res.json()
    })
    assert.equal(lookupAOnNode2.found, true)
    assert.equal(lookupAOnNode2.publicKey.x, userA.x)
    assert.equal(lookupAOnNode2.publicKey.y, userA.y)

    // Register User B on Node 2 and verify replication back to Node 1
    const regB = await registerWithPow(s2.httpUrl, userB)

    const lookupBOnNode1 = await waitUntil(async () => {
        const res = await fetch(`${s1.httpUrl}/api/keys/${regB.id}`)
        if (!res.ok) return false
        return res.json()
    })
    assert.equal(lookupBOnNode1.found, true)
    assert.equal(lookupBOnNode1.publicKey.x, userB.x)

    // 4. Cryptographic challenge-response auth on Node 2 for User A (registered on Node 1)
    const challenge = await fetch(`${s2.httpUrl}/api/auth/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: regA.id })
    }).then(r => r.json())
    assert.ok(challenge.challengeId && challenge.challenge)

    // Wrong signature must fail
    const wrongSig = await signChallenge(userB.keyPair.privateKey, challenge.challenge)
    const failVerify = await fetch(`${s2.httpUrl}/api/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: challenge.challengeId, signature: wrongSig })
    })
    assert.equal(failVerify.status, 401)

    // Single-use check: challengeId was consumed, requesting a fresh one & signing with User A must succeed
    const challenge2 = await fetch(`${s2.httpUrl}/api/auth/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: regA.id })
    }).then(r => r.json())
    const validSig = await signChallenge(userA.keyPair.privateKey, challenge2.challenge)
    const okVerify = await fetch(`${s2.httpUrl}/api/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: challenge2.challengeId, signature: validSig })
    })
    assert.equal(okVerify.status, 200)
    const verifyBody = await okVerify.json()
    assert.equal(verifyBody.authenticated, true)
    assert.ok(verifyBody.token)

    // 5. Start Node 3 pointing ONLY to Node 1 -> verifies peer discovery of Node 2 + full ledger sync
    s3 = startServerInstance({
        port: 3103,
        tempDir: dir3,
        env: { ALLOWED_PEER_IDS: `${h1.nodeId},${h2.nodeId}` }
    })
    const h3 = await waitForHealth(s3.httpUrl)
    await Promise.all([
        authorizePeerOnNode(s1.httpUrl, h3.nodeId),
        authorizePeerOnNode(s2.httpUrl, h3.nodeId)
    ])
    await connectPeerOnNode(s3.httpUrl, s1.wsUrl)

    await waitUntil(async () => {
        const peers3 = await fetch(`${s3.httpUrl}/api/peers`).then(r => r.json())
        const c1 = await fetch(`${s1.httpUrl}/api/chain`).then(r => r.json())
        const c3 = await fetch(`${s3.httpUrl}/api/chain`).then(r => r.json())
        const knowsNode2 = peers3.knownBackbones.includes('ws://127.0.0.1:3102/signaling')
        return knowsNode2 && c3.length === c1.length && c3.lastBlockHash === c1.lastBlockHash
    })

    // Verify peers.json persisted on Node 3
    const persistedPeers3 = JSON.parse(fs.readFileSync(path.join(dir3, 'security', 'peers.json'), 'utf8'))
    assert.ok(persistedPeers3.includes('ws://127.0.0.1:3101/signaling'))
    assert.ok(persistedPeers3.includes('ws://127.0.0.1:3102/signaling'))

    // 6. Cross-server WebSocket Auth + WebRTC Signaling + Real RTCDataChannel P2P test
    const clientA = await connectAndAuthWs(s1.wsUrl, { id: regA.id, privateKey: userA.keyPair.privateKey })
    const clientB = await connectAndAuthWs(s2.wsUrl, { id: regB.id, privateKey: userB.keyPair.privateKey })

    t.after(() => {
        try { clientA.ws.close() } catch (_) {}
        try { clientB.ws.close() } catch (_) {}
    })

    // Client A (on Node 1) announces room -> Client B (on Node 2) receives discovery
    clientA.ws.send(JSON.stringify({
        data: {
            createOffer: true,
            roomToken: 'e2e-room',
            broadcaster: regA.id,
            credential: { id: regA.id, publicKey: { x: userA.x, y: userA.y } }
        }
    }))

    const discovered = await clientB.waitForMsg(m => m.createOffer && m.broadcaster === regA.id)
    assert.equal(discovered.roomToken, 'e2e-room')

    // Test real WebRTC P2P DataChannel if @roamhq/wrtc is loadable on this host
    let wrtc = null
    try {
        wrtc = require('@roamhq/wrtc')
    } catch (_) {
        wrtc = null
    }

    if (wrtc && wrtc.RTCPeerConnection) {
        const pcA = new wrtc.RTCPeerConnection({ iceServers: [] })
        const pcB = new wrtc.RTCPeerConnection({ iceServers: [] })

        t.after(() => {
            try { pcA.close() } catch (_) {}
            try { pcB.close() } catch (_) {}
        })

        const receivedDataPromise = new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error('RTCDataChannel P2P message timed out')), 10000)
            pcA.ondatachannel = (ev) => {
                ev.channel.onmessage = (msgEv) => {
                    clearTimeout(timer)
                    resolve(msgEv.data)
                }
            }
        })

        pcB.onicecandidate = (ev) => {
            if (ev.candidate) {
                clientB.ws.send(JSON.stringify({
                    data: { target: regA.id, from: regB.id, candidate: ev.candidate }
                }))
            }
        }
        pcA.onicecandidate = (ev) => {
            if (ev.candidate) {
                clientA.ws.send(JSON.stringify({
                    data: { target: regB.id, from: regA.id, candidate: ev.candidate }
                }))
            }
        }

        const dcB = pcB.createDataChannel('authchain-p2p')
        dcB.onopen = () => {
            dcB.send(JSON.stringify({ hello: 'p2p-across-federated-nodes' }))
        }

        const offerB = await pcB.createOffer()
        await pcB.setLocalDescription(offerB)

        // Send sdpOffer from Client B (Node 2) -> Client A (Node 1)
        clientB.ws.send(JSON.stringify({
            data: { target: regA.id, from: regB.id, sdpOffer: offerB }
        }))

        const offerMsgOnA = await clientA.waitForMsg(m => Boolean(m.sdpOffer))
        await pcA.setRemoteDescription(new wrtc.RTCSessionDescription(offerMsgOnA.sdpOffer))
        const answerA = await pcA.createAnswer()
        await pcA.setLocalDescription(answerA)

        // Send answerSdp from Client A (Node 1) -> Client B (Node 2)
        clientA.ws.send(JSON.stringify({
            data: { target: regB.id, from: regA.id, answerSdp: answerA }
        }))

        const answerMsgOnB = await clientB.waitForMsg(m => Boolean(m.answerSdp))
        await pcB.setRemoteDescription(new wrtc.RTCSessionDescription(answerMsgOnB.answerSdp))

        // Pump ICE candidates arriving via signaling
        const pumpCandidates = async (client, pc) => {
            for (let i = 0; i < 10; i++) {
                try {
                    const candMsg = await client.waitForMsg(m => Boolean(m.candidate), 400)
                    await pc.addIceCandidate(new wrtc.RTCIceCandidate(candMsg.candidate))
                } catch (_) {
                    break
                }
            }
        }

        await Promise.all([
            pumpCandidates(clientA, pcA),
            pumpCandidates(clientB, pcB)
        ])

        const p2pPayload = await receivedDataPromise
        assert.deepEqual(JSON.parse(p2pPayload), { hello: 'p2p-across-federated-nodes' })
    }
})

test('Frontend SDK (AuthChainClient): full browser flow across two federated servers + /demo check', async (t) => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'authchain-sdk-e2e-'))
    const dir1 = path.join(tmpBase, 'node1')
    const dir2 = path.join(tmpBase, 'node2')
    fs.mkdirSync(dir1)
    fs.mkdirSync(dir2)

    const s1 = startServerInstance({ port: 3111, tempDir: dir1 })
    let s2 = null

    // Provide browser globals expected by public/authchain-client.js
    const prevGlobals = {
        WebSocket: globalThis.WebSocket,
        RTCPeerConnection: globalThis.RTCPeerConnection,
        RTCSessionDescription: globalThis.RTCSessionDescription,
        RTCIceCandidate: globalThis.RTCIceCandidate
    }
    const wrtc = require('@roamhq/wrtc')
    globalThis.WebSocket = WebSocket
    globalThis.RTCPeerConnection = wrtc.RTCPeerConnection
    globalThis.RTCSessionDescription = wrtc.RTCSessionDescription
    globalThis.RTCIceCandidate = wrtc.RTCIceCandidate

    t.after(async () => {
        globalThis.WebSocket = prevGlobals.WebSocket
        globalThis.RTCPeerConnection = prevGlobals.RTCPeerConnection
        globalThis.RTCSessionDescription = prevGlobals.RTCSessionDescription
        globalThis.RTCIceCandidate = prevGlobals.RTCIceCandidate
        await Promise.all([stopServerInstance(s1), stopServerInstance(s2)])
        fs.rmSync(tmpBase, { recursive: true, force: true })
    })

    const h1 = await waitForHealth(s1.httpUrl)
    s2 = startServerInstance({
        port: 3112,
        tempDir: dir2,
        env: { ALLOWED_PEER_IDS: h1.nodeId }
    })
    const h2 = await waitForHealth(s2.httpUrl)
    await authorizePeerOnNode(s1.httpUrl, h2.nodeId)
    await connectPeerOnNode(s2.httpUrl, s1.wsUrl)

    await waitUntil(async () => {
        const c1 = await fetch(`${s1.httpUrl}/api/chain`).then(r => r.json())
        const c2 = await fetch(`${s2.httpUrl}/api/chain`).then(r => r.json())
        return c1.length === 2 && c2.length === 2 && c1.lastBlockHash === c2.lastBlockHash
    })

    // Check GET /demo HTML page
    const demoRes = await fetch(`${s1.httpUrl}/demo`)
    assert.equal(demoRes.status, 200)
    const demoHtml = await demoRes.text()
    assert.match(demoHtml, /AuthChainClient/)

    const AuthChainClient = require('../public/authchain-client.js')

    const genA = await AuthChainClient.generateKeyPair({ passphrase: 'minha-senha-secreta', iterations: 50000 })
    assert.ok(genA.encryptedPrivateKey && genA.encryptedPrivateKey.salt)
    const unlockedPrivA = await AuthChainClient.unlockPrivateKey(genA.encryptedPrivateKey, 'minha-senha-secreta')
    const genB = await AuthChainClient.generateKeyPair()

    let resolveMsgOnA
    const msgOnAPromise = new Promise(r => { resolveMsgOnA = r })
    let resolveRoomOnB
    const roomOnBPromise = new Promise(r => { resolveRoomOnB = r })
    let resolveOpenOnB
    const openOnBPromise = new Promise(r => { resolveOpenOnB = r })

    const sdkA = new AuthChainClient({
        serverUrl: s1.httpUrl,
        wsUrl: s1.wsUrl,
        iceServers: [],
        onDataMessage: (peerId, data) => resolveMsgOnA({ peerId, data })
    })

    const sdkB = new AuthChainClient({
        serverUrl: s2.httpUrl,
        wsUrl: s2.wsUrl,
        iceServers: [],
        onRoomDiscovered: (room) => resolveRoomOnB(room),
        onDataChannelOpen: (peerId) => resolveOpenOnB(peerId)
    })

    t.after(() => {
        sdkA.disconnect()
        sdkB.disconnect()
    })

    const regA = await sdkA.registerPublicKey({ x: genA.x, y: genA.y, privateKey: unlockedPrivA })
    assert.ok(regA.powAttempts >= 1)
    const regB = await sdkB.registerPublicKey({ x: genB.x, y: genB.y, privateKey: genB.keyPair.privateKey })

    // Wait for replication and test HTTP loginWithBlockchain across servers
    await waitUntil(async () => {
        const res = await fetch(`${s2.httpUrl}/api/keys/${regA.id}`)
        return res.ok
    })
    const httpLoginAOnNode2 = await sdkB.loginWithBlockchain({
        id: regA.id,
        privateKey: unlockedPrivA
    })
    assert.equal(httpLoginAOnNode2.authenticated, true)

    await sdkA.connect({ id: regA.id, privateKey: genA.keyPair.privateKey })
    await sdkB.connect({ id: regB.id, privateKey: genB.keyPair.privateKey })

    sdkA.announceRoom({ roomToken: 'sdk-room', broadcaster: regA.id })
    const discoveredRoom = await roomOnBPromise
    assert.equal(discoveredRoom.broadcaster, regA.id)

    await sdkB.connectToPeer(regA.id)
    const openedPeer = await openOnBPromise
    assert.equal(openedPeer, regA.id)

    sdkB.sendData(regA.id, { sdk: 'ok', via: 'RTCDataChannel' })
    const received = await msgOnAPromise
    assert.equal(received.peerId, regB.id)
    assert.deepEqual(received.data, { sdk: 'ok', via: 'RTCDataChannel' })
})

test('Portal, Site B signed comments, E2EE P2P Messenger (presence + callRequest/Accept + ECDH/AES-GCM), and separate ZIP downloads', async (t) => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'authchain-portal-e2e-'))
    const dir1 = path.join(tmpBase, 'node1')
    const dir2 = path.join(tmpBase, 'node2')
    fs.mkdirSync(dir1)
    fs.mkdirSync(dir2)

    const s1 = startServerInstance({ port: 3121, tempDir: dir1 })
    let s2 = null

    const prevGlobals = {
        WebSocket: globalThis.WebSocket,
        RTCPeerConnection: globalThis.RTCPeerConnection,
        RTCSessionDescription: globalThis.RTCSessionDescription,
        RTCIceCandidate: globalThis.RTCIceCandidate
    }
    const wrtc = require('@roamhq/wrtc')
    globalThis.WebSocket = WebSocket
    globalThis.RTCPeerConnection = wrtc.RTCPeerConnection
    globalThis.RTCSessionDescription = wrtc.RTCSessionDescription
    globalThis.RTCIceCandidate = wrtc.RTCIceCandidate

    t.after(async () => {
        globalThis.WebSocket = prevGlobals.WebSocket
        globalThis.RTCPeerConnection = prevGlobals.RTCPeerConnection
        globalThis.RTCSessionDescription = prevGlobals.RTCSessionDescription
        globalThis.RTCIceCandidate = prevGlobals.RTCIceCandidate
        await Promise.all([stopServerInstance(s1), stopServerInstance(s2)])
        fs.rmSync(tmpBase, { recursive: true, force: true })
    })

    const h1 = await waitForHealth(s1.httpUrl)
    s2 = startServerInstance({
        port: 3122,
        tempDir: dir2,
        env: { ALLOWED_PEER_IDS: h1.nodeId }
    })
    const h2 = await waitForHealth(s2.httpUrl)
    await authorizePeerOnNode(s1.httpUrl, h2.nodeId)
    await connectPeerOnNode(s2.httpUrl, s1.wsUrl)

    await waitUntil(async () => {
        const c1 = await fetch(`${s1.httpUrl}/api/chain`).then(r => r.json())
        const c2 = await fetch(`${s2.httpUrl}/api/chain`).then(r => r.json())
        return c1.length === 2 && c2.length === 2 && c1.lastBlockHash === c2.lastBlockHash
    })

    // 1. Verify Portal, Examples, Downloads HTML & all 4 ZIP packages
    const staticChecks = [
        '/portal/',
        '/portal/auth.html',
        '/portal/chat.html',
        '/portal/sdk/authchain.js',
        '/portal/wallet-store.js',
        '/examples/site-b/',
        '/examples/site-b/post.html',
        '/examples/plugaddin/',
        '/downloads'
    ]
    for (const route of staticChecks) {
        const res = await fetch(`${s1.httpUrl}${route}`)
        assert.equal(res.status, 200, `Expected 200 for ${route}`)
    }

    const zipExpectations = [
        { path: '/downloads/authchainjs-full-project.zip', expectedText: 'security.test.js' },
        { path: '/downloads/authchainjs-portal.zip', expectedText: 'chat.html' },
        { path: '/downloads/signaling-server.zip', expectedText: 'package.json' },
        { path: '/downloads/site-b-example.zip', expectedText: 'post.html' },
        { path: '/downloads/plugaddin-example.zip', expectedText: 'index.html' }
    ]
    for (const z of zipExpectations) {
        const res = await fetch(`${s1.httpUrl}${z.path}`)
        assert.equal(res.status, 200)
        assert.equal(res.headers.get('content-type'), 'application/zip')
        const buf = Buffer.from(await res.arrayBuffer())
        // PKZIP local file header signature 0x50 0x4b 0x03 0x04
        assert.equal(buf[0], 0x50)
        assert.equal(buf[1], 0x4b)
        assert.equal(buf[2], 0x03)
        assert.equal(buf[3], 0x04)
        assert.ok(buf.includes(Buffer.from(z.expectedText, 'utf8')), `${z.path} should contain ${z.expectedText}`)
    }

    // 2. Test Unified SDK E2EE + Presence + Call Invite/Accept across federated nodes + Signed Comments
    const { AuthChainClient } = require('../portal/sdk/authchain.js')
    const genA = await AuthChainClient.generateKeyPair({ passphrase: 'alice-pass', iterations: 20000 })
    const genB = await AuthChainClient.generateKeyPair({ passphrase: 'bob-pass', iterations: 20000 })
    const bundleA = await AuthChainClient.unlockKeyBundle(genA.encryptedPrivateKey, 'alice-pass')
    const bundleB = await AuthChainClient.unlockKeyBundle(genB.encryptedPrivateKey, 'bob-pass')

    let resolveCallReqOnB
    const callReqOnB = new Promise(r => { resolveCallReqOnB = r })
    let resolveMsgOnB
    const msgOnB = new Promise(r => { resolveMsgOnB = r })

    const alice = new AuthChainClient({ serverUrl: s1.httpUrl, wsUrl: s1.wsUrl, iceServers: [] })
    const bob = new AuthChainClient({
        serverUrl: s2.httpUrl,
        wsUrl: s2.wsUrl,
        iceServers: [],
        onCallRequest: (req) => resolveCallReqOnB(req),
        onDataMessage: (peerId, data) => resolveMsgOnB({ peerId, data })
    })

    t.after(() => {
        alice.disconnect()
        bob.disconnect()
    })

    const regA = await alice.registerPublicKey({ x: genA.x, y: genA.y, privateKey: bundleA.signingKey })
    const regB = await bob.registerPublicKey({ x: genB.x, y: genB.y, privateKey: bundleB.signingKey })

    await waitUntil(async () => {
        const res = await fetch(`${s2.httpUrl}/api/keys/${regA.id}`)
        return res.ok
    })

    // Signed comment verification on Node 2 for Alice (registered on Node 1)
    const commentPayload = JSON.stringify({ postId: 'arquitetura-p2p', content: 'Excelente arquitetura descentralizada!', createdAt: new Date().toISOString() })
    const commentSignature = await AuthChainClient.signPayload(bundleA.signingKey, commentPayload)
    const profilePayload = JSON.stringify({ id: regA.id, origin: 'http://localhost', issuedAt: new Date().toISOString(), profile: { nickname: 'Alice' } })
    const profileSignature = await AuthChainClient.signPayload(bundleA.signingKey, profilePayload)

    const commentRes = await fetch(`${s2.httpUrl}/api/demo-comments`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            postId: 'arquitetura-p2p',
            id: regA.id,
            payloadText: commentPayload,
            commentSignature,
            profileText: profilePayload,
            profileSignature
        })
    })
    assert.equal(commentRes.status, 201)
    const commentJson = await commentRes.json()
    assert.equal(commentJson.verified, true)
    assert.equal(commentJson.comment.profile.nickname, 'Alice')

    // Tampered comment signature must fail with 401
    const badCommentRes = await fetch(`${s2.httpUrl}/api/demo-comments`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            postId: 'arquitetura-p2p',
            id: regA.id,
            payloadText: JSON.stringify({ postId: 'arquitetura-p2p', content: 'Texto adulterado!' }),
            commentSignature
        })
    })
    assert.equal(badCommentRes.status, 401)

    // Alice discreet (announcePresence=false), Bob public (announcePresence=true)
    await alice.connect({ id: regA.id, privateKey: bundleA.signingKey, announcePresence: false })
    await bob.connect({ id: regB.id, privateKey: bundleB.signingKey, announcePresence: true })

    await waitUntil(async () => {
        const pBobOnNode1 = await fetch(`${s1.httpUrl}/api/presence/${regB.id}`).then(r => r.json())
        const pAliceOnNode2 = await fetch(`${s2.httpUrl}/api/presence/${regA.id}`).then(r => r.json())
        return pBobOnNode1.online === true && pAliceOnNode2.online === false
    })

    // Alice sends callRequest -> Bob accepts -> Alice connects DataChannel -> sends E2EE chunked payload
    alice.onCallAccept = async ({ from }) => {
        await alice.connectToPeer(from)
    }

    alice.sendCallRequest(regB.id, { profileText: profilePayload, profileSignature })
    const incomingReq = await callReqOnB
    assert.equal(incomingReq.from, regA.id)

    bob.acceptCall(incomingReq.from, {})

    await waitUntil(() => alice.isPeerOpen(regB.id))

    const largeSecret = 'E2EE audio/video simulated payload: ' + 'X'.repeat(35000)
    const envelope = await AuthChainClient.encryptE2EE({
        myPrivateKeyJwk: bundleA.privateKeyJwk,
        mySigningKey: bundleA.signingKey,
        peerPublicKey: { x: regB.x, y: regB.y },
        data: { kind: 'text', text: largeSecret }
    })

    await alice.sendChunkedEnvelope(regB.id, { type: 'e2ee-msg', msgId: 'e2ee-1', envelope })
    const receivedOnB = await msgOnB
    assert.equal(receivedOnB.peerId, regA.id)
    const decryptedText = await AuthChainClient.decryptE2EE({
        myPrivateKeyJwk: bundleB.privateKeyJwk,
        peerPublicKey: { x: regA.x, y: regA.y },
        envelope: receivedOnB.data.envelope
    })
    assert.deepEqual(JSON.parse(decryptedText), { kind: 'text', text: largeSecret })
})

