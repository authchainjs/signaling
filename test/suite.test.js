const { describe, it } = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const http = require('node:http')
const { WebSocket } = require('ws')

const Blockchain = require('../lib/blockchain')
const BlockStore = require('../lib/blockstore')
const Store = require('../lib/store')
const AuthChallenge = require('../lib/authchallenge')
const TokenAccess = require('../lib/tokenaccess')
const ConnectionGuard = require('../lib/connectionguard')
const Federation = require('../lib/federation')
const Credential = require('../lib/credential')
const { createHttpHandler } = require('../lib/server/http')
const { initializeSignaling } = require('../lib/server/signaling')

function makeTempDir(prefix = 'authchain-test-') {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function generateP256Identity() {
    const pair = await crypto.webcrypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
    )
    const pubJwk = await crypto.webcrypto.subtle.exportKey('jwk', pair.publicKey)
    return {
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        x: pubJwk.x,
        y: pubJwk.y
    }
}

async function signUtf8(privateKey, text) {
    const sig = await crypto.webcrypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        privateKey,
        Buffer.from(text, 'utf8')
    )
    return Buffer.from(sig).toString('base64url')
}

function solvePow(salt, x, y, difficulty) {
    const prefix = '0'.repeat(difficulty)
    let nonce = 0
    while (true) {
        const hash = crypto.createHash('sha256').update(`${salt}:${x}:${y}:${nonce}`, 'utf8').digest('hex')
        if (hash.startsWith(prefix)) {
            return nonce
        }
        nonce += 1
    }
}

function mineRawBlock(index, previousHash, x, y, timestamp, level = '02') {
    const blockIndex = String(index).padStart(13, '0')
    const normalizedTimestamp = timestamp.slice(0, 24).padEnd(24, '0')
    for (let nonce = 0; nonce <= 99999; nonce += 1) {
        const nonceText = String(nonce).padStart(5, '0')
        const hash = crypto.createHash('sha256')
            .update(blockIndex + previousHash + JSON.stringify([x, y]) + normalizedTimestamp + nonceText)
            .digest('hex')
        if (hash.startsWith('0'.repeat(Number(level)))) {
            return blockIndex + previousHash + x + y + normalizedTimestamp + level + nonceText + hash
        }
    }
    throw new Error('Unable to mine test block')
}

describe('Blockchain & BlockStore', () => {
    it('streams across multiple ledger files and slices blocks accurately', async () => {
        const dir = makeTempDir('ledger-')
        try {
            const chain = Blockchain({ path: dir, level: 2, breakpiece: 2 })
            const ids = []
            for (let i = 0; i < 5; i++) {
                const kp = await generateP256Identity()
                const res = chain.addBlock([kp.x, kp.y])
                assert.ok(res && res.raw && res.raw.length === 258)
                ids.push(res.raw)
            }

            assert.equal(chain.getLength(), 5)
            assert.deepEqual(chain.getBlocksSlice(2, 2), [ids[1], ids[2]])

            const streamed = await new Promise((resolve) => {
                chain.getChain((data) => resolve(data))
            })
            assert.equal(streamed, ids.join(''))
            assert.equal(chain.checkChain(ids), true)

            // Reject invalid timestamp format in BlockValidator
            const badTsBlock = ids[0].slice(0, 163) + 'not-a-valid-timestamp!' + ids[0].slice(187)
            assert.equal(Blockchain.BlockValidator(badTsBlock, chain.genesis), false)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    it('rejects incoming blocks that duplicate an existing X/Y identity', async () => {
        const dir = makeTempDir('duplicate-key-')
        try {
            const chain = Blockchain({ path: dir, level: 2 })
            const kp = await generateP256Identity()
            const first = chain.addBlock([kp.x, kp.y])
            const timestamp = new Date(Math.max(Date.now(), Date.parse(first.raw.slice(163, 187))))
                .toISOString()
                .slice(0, 24)
            const duplicateRaw = mineRawBlock(2, first.h, kp.x, kp.y, timestamp)

            assert.equal(Blockchain.BlockValidator(duplicateRaw, first.raw), duplicateRaw)
            assert.equal(chain.checkChain([first.raw, duplicateRaw]), false)
            assert.equal(chain.addBlock(duplicateRaw), false)
            assert.equal(await chain.addBlockAsync(duplicateRaw), false)
            assert.equal(chain.getLength(), 1)
            assert.equal(chain.findByPublicKey(kp.x, kp.y).hash, first.h)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    it('replaces blocks atomically without corrupting existing ledger on failure', async () => {
        const dir = makeTempDir('atomic-store-')
        const dir2 = makeTempDir('ledger-src-')
        try {
            const chain = Blockchain({ path: dir, level: 2, breakpiece: 2 })
            const kp1 = await generateP256Identity()
            chain.addBlock([kp1.x, kp1.y])
            assert.equal(chain.getLength(), 1)

            const kp2 = await generateP256Identity()
            const kp3 = await generateP256Identity()
            const chain2 = Blockchain({ path: dir2, level: 2, breakpiece: 2 })
            const r1 = chain2.addBlock([kp2.x, kp2.y])
            const r2 = chain2.addBlock([kp3.x, kp3.y])

            const replaced = chain.replaceChain([r1.raw, r2.raw])
            assert.equal(replaced, true)
            assert.equal(chain.getLength(), 2)
            assert.equal(chain.getLastBlockHash(), r2.h)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
            fs.rmSync(dir2, { recursive: true, force: true })
        }
    })

    it('mines concurrent blocks sequentially via worker threads in addBlockAsync', async () => {
        const dir = makeTempDir('worker-mine-')
        try {
            const chain = Blockchain({ path: dir, level: 2, breakpiece: 2 })
            const kp1 = await generateP256Identity()
            const kp2 = await generateP256Identity()
            const kp3 = await generateP256Identity()

            const [b1, b2, b3] = await Promise.all([
                chain.addBlockAsync([kp1.x, kp1.y]),
                chain.addBlockAsync([kp2.x, kp2.y]),
                chain.addBlockAsync([kp3.x, kp3.y])
            ])
            assert.ok(b1 && b2 && b3)
            assert.equal(chain.getLength(), 3)
            assert.equal(chain.checkChain(chain.getAllBlocks()), true)

            const slice = await chain.getParsedBlocksSlice(2, 2)
            assert.equal(slice.length, 2)
            assert.equal(slice[0].hash, b2.h)
            assert.equal(slice[1].hash, b3.h)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })
})

describe('AuthChallenge, TokenAccess & ConnectionGuard', () => {
    it('registers key with PoW, verifies challenge, issues JWT, and validates TokenAccess', async () => {
        const dir = makeTempDir('auth-')
        try {
            const chain = Blockchain({ path: dir, level: 2 })
            const auth = new AuthChallenge(chain, 'test-jwt-secret', {
                registerPowDifficulty: 2,
                maxTrackedIps: 5
            })

            const kp = await generateP256Identity()
            const regChallenge = auth.createRegistrationChallenge('10.0.0.1')
            const nonce = solvePow(regChallenge.salt, kp.x, kp.y, regChallenge.difficulty)
            const regSig = await signUtf8(kp.privateKey, `${regChallenge.salt}:${kp.x}:${kp.y}:${nonce}`)

            const registered = await auth.registerPublicKey({
                x: kp.x,
                y: kp.y,
                challengeId: regChallenge.challengeId,
                nonce,
                signature: regSig,
                ip: '10.0.0.1'
            })
            assert.ok(registered.x && registered.y)

            assert.equal(auth.createChallenge({ block: Number(registered.block) }), null)

            const loginChallenge = auth.createChallenge({ x: registered.x, y: registered.y })
            const loginSig = await signUtf8(kp.privateKey, loginChallenge.challenge)
            const verified = await auth.verifyChallenge(loginChallenge.challengeId, loginSig)
            assert.equal(verified.authenticated, true)
            assert.ok(verified.token)

            const jwtIdentity = auth.verifyToken(verified.token)
            assert.equal(jwtIdentity.publicKey.x, registered.x)
            assert.equal(jwtIdentity.publicKey.y, registered.y)
            assert.equal(auth.verifyToken('invalid.jwt.token'), null)

            // Reject malformed base64 and malformed DER signatures
            assert.equal(AuthChallenge.decodeSignature('not valid base64!!@@##'), null)
            assert.equal(AuthChallenge.derToP1363(new Uint8Array([0x30, 0x02, 0x01])), null)

            // TokenAccess single-use verification
            const ta = new TokenAccess('test-jwt-secret', 5000)
            const ticket = ta.generate({ x: registered.x, y: registered.y })
            assert.ok(ta.valid(ticket.uuid, ticket.token))
            assert.equal(ta.valid(ticket.uuid, ticket.token), false)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    it('enforces ConnectionGuard blockIP non-conflicting expiry and bearer WS auth', async () => {
        const guard = new ConnectionGuard('https://allowed.example', 500)
        guard.blockIP('1.2.3.4', 100)
        guard.blockIP('1.2.3.4', 500)
        await new Promise(r => setTimeout(r, 150))
        // Must still be blocked because second call extended expiry to 500ms
        assert.ok(guard.ipFinder('1.2.3.4'))
        await new Promise(r => setTimeout(r, 400))
        assert.equal(guard.ipFinder('1.2.3.4'), false)

        const dir = makeTempDir('guard-')
        try {
            const chain = Blockchain({ path: dir, level: 2 })
            const auth = new AuthChallenge(chain, 'ws-secret', { registerPowDifficulty: 1 })
            const kp = await generateP256Identity()
            const block = chain.addBlock([kp.x, kp.y])
            const ch = auth.createChallenge({ x: kp.x, y: kp.y })
            const sig = await signUtf8(kp.privateKey, ch.challenge)
            const verified = await auth.verifyChallenge(ch.challengeId, sig)

            const ta = new TokenAccess('ws-secret', 5000)
            const req = {
                headers: {
                    origin: 'https://allowed.example',
                    'sec-websocket-protocol': `bearer, ${verified.token}`
                },
                socket: { remoteAddress: '127.0.0.1' }
            }
            const allowed = await new Promise((resolve) => {
                guard.verify({ req, origin: req.headers.origin }, guard, ta, (ok) => resolve(ok), auth)
            })
            assert.equal(allowed, true)
            assert.equal(req._jwtIdentity.publicKey.x, kp.x)
            assert.equal(req._jwtIdentity.publicKey.y, kp.y)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    it('supports configurable JWT TTL and immediate jti revocation', async () => {
        const dir = makeTempDir('jwt-revoke-')
        try {
            const chain = Blockchain({ path: dir, level: 2 })
            const auth = new AuthChallenge(chain, 'revoke-secret', {
                registerPowDifficulty: 1,
                jwtExpiresIn: '15m'
            })
            const kp = await generateP256Identity()
            const reg = await chain.addBlockAsync([kp.x, kp.y])
            const ch = auth.createChallenge({ x: kp.x, y: kp.y })
            const sig = await signUtf8(kp.privateKey, ch.challenge)
            const verified = await auth.verifyChallenge(ch.challengeId, sig)

            assert.equal(verified.authenticated, true)
            assert.equal(verified.expiresIn, '15m')
            assert.equal(auth.verifyToken(verified.token).publicKey.x, kp.x)
            assert.equal(auth.verifyToken(verified.token).publicKey.y, kp.y)

            const revoked = auth.revokeToken(verified.token)
            assert.equal(revoked.revoked, true)
            assert.equal(auth.verifyToken(verified.token), null)
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })
})

describe('Store atomic replace & Federation chunked sync', () => {
    it('supports Store.replaceAll single-write updates', () => {
        const dir = makeTempDir('store-')
        try {
            const store = new Store({ path: dir, fileName: 'peers', defaults: [] })
            store.set('a')
            store.set('b')
            store.replaceAll(['b', 'c'])
            assert.deepEqual(store.getAll(), ['b', 'c'])
            const reloaded = new Store({ path: dir, fileName: 'peers', defaults: [] })
            assert.deepEqual(reloaded.getAll(), ['b', 'c'])
        } finally {
            fs.rmSync(dir, { recursive: true, force: true })
        }
    })

    it('replicates multi-chunk chains and state snapshots between two federated nodes', async () => {
        const dirA = makeTempDir('fed-a-')
        const dirB = makeTempDir('fed-b-')
        const secA = makeTempDir('sec-a-')
        const secB = makeTempDir('sec-b-')
        const origSecret = process.env.CREDENTIAL_SECRET
        process.env.CREDENTIAL_SECRET = 'test-federation-secret-1234567890123456'

        let serverA, serverB, sigA, sigB
        try {
            const chainA = Blockchain({ path: dirA, level: 2 })
            const chainB = Blockchain({ path: dirB, level: 2 })
            for (let i = 0; i < 5; i++) {
                const kp = await generateP256Identity()
                chainA.addBlock([kp.x, kp.y])
            }

            const credA = new Credential(chainA, { securityDir: secA })
            await new Promise(resolve => credA.once('done', resolve))
            const credB = new Credential(chainB, { securityDir: secB })
            await new Promise(resolve => credB.once('done', resolve))

            const guardA = new ConnectionGuard('', 900000)
            const guardB = new ConnectionGuard('', 900000)
            const taA = new TokenAccess('secret-a')
            const taB = new TokenAccess('secret-b')

            let stateA = { ready: false, rooms: {}, announcedOnline: new Set() }
            let stateB = { ready: false, rooms: {}, announcedOnline: new Set() }

            serverA = http.createServer(createHttpHandler({
                getRuntimeState: () => stateA,
                credentialManager: credA,
                connectionGuard: guardA,
                tokenAccessHandler: taA,
                adminToken: 'admin-a'
            }))
            serverB = http.createServer(createHttpHandler({
                getRuntimeState: () => stateB,
                credentialManager: credB,
                connectionGuard: guardB,
                tokenAccessHandler: taB,
                adminToken: 'admin-b'
            }))

            await new Promise(r => serverA.listen(0, '127.0.0.1', r))
            await new Promise(r => serverB.listen(0, '127.0.0.1', r))
            const portA = serverA.address().port
            const portB = serverB.address().port

            sigA = initializeSignaling({
                server: serverA,
                chain: chainA,
                credentialManager: credA,
                connectionGuard: guardA,
                tokenAccessHandler: taA,
                tokenSecret: 'secret-a',
                publicUrl: `ws://127.0.0.1:${portA}/signaling`,
                backbones: [],
                wsMaxPayload: 2 * 1024 * 1024,
                handshakeTimeoutMs: 5000,
                registerPowDifficulty: 1,
                registerRateLimitPerMin: 30,
                peersStorePath: secA,
                onReady: (s) => { stateA = s }
            })
            sigB = initializeSignaling({
                server: serverB,
                chain: chainB,
                credentialManager: credB,
                connectionGuard: guardB,
                tokenAccessHandler: taB,
                tokenSecret: 'secret-b',
                publicUrl: `ws://127.0.0.1:${portB}/signaling`,
                backbones: [],
                wsMaxPayload: 2 * 1024 * 1024,
                handshakeTimeoutMs: 5000,
                registerPowDifficulty: 1,
                registerRateLimitPerMin: 30,
                peersStorePath: secB,
                onReady: (s) => { stateB = s }
            })

            // Force small syncChunkSize to verify multi-chunk transfer
            sigA.federation.syncChunkSize = 2
            sigB.federation.syncChunkSize = 2

            // Connect user on A and announce presence + room before federation links
            const userKp = await generateP256Identity()
            const regRes = chainA.addBlock([userKp.x, userKp.y])
            const userKey = `${userKp.x}.${userKp.y}`
            const ch = sigA.authChallenge.createChallenge({ x: userKp.x, y: userKp.y })
            const chSig = await signUtf8(userKp.privateKey, ch.challenge)
            const authRes = await sigA.authChallenge.verifyChallenge(ch.challengeId, chSig)

            // Also verify HTTP /api/auth/ws-token and malformed Host handling
            const wsTicketRes = await fetch(`http://127.0.0.1:${portA}/api/auth/ws-token`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${authRes.token}` }
            })
            assert.equal(wsTicketRes.status, 200)
            const wsTicketJson = await wsTicketRes.json()
            assert.ok(wsTicketJson.uuid && wsTicketJson.token)

            const wsUser = new WebSocket(`ws://127.0.0.1:${portA}/signaling`, ['bearer', authRes.token])
            await new Promise(r => wsUser.once('open', r))
            wsUser.send(JSON.stringify({ action: 'setPresence', announce: true }))
            wsUser.send(JSON.stringify({ data: { createOffer: true, roomToken: 'room-1' } }))
            await new Promise(r => setTimeout(r, 100))

            const connected = await sigB.federation.connectPeer(`ws://127.0.0.1:${portA}/signaling`)
            assert.equal(connected, true)

            // Wait for handshake + chunked chain sync + state snapshot sync
            for (let i = 0; i < 30; i++) {
                if (chainB.getLength() >= chainA.getLength() && stateB.rooms[userKey]) {
                    break
                }
                await new Promise(r => setTimeout(r, 100))
            }

            assert.ok(chainB.getLength() >= 6)
            assert.ok(stateB.rooms[userKey])
            assert.equal(stateB.rooms[userKey].isRemote, true)
            assert.equal(sigB.federation.isUserOnlineRemotely(userKey), true)

            wsUser.close()
        } finally {
            if (sigA) sigA.stop()
            if (sigB) sigB.stop()
            if (serverA) await new Promise(r => serverA.close(r))
            if (serverB) await new Promise(r => serverB.close(r))
            if (origSecret === undefined) {
                delete process.env.CREDENTIAL_SECRET
            } else {
                process.env.CREDENTIAL_SECRET = origSecret
            }
            fs.rmSync(dirA, { recursive: true, force: true })
            fs.rmSync(dirB, { recursive: true, force: true })
            fs.rmSync(secA, { recursive: true, force: true })
            fs.rmSync(secB, { recursive: true, force: true })
        }
    })

    it('supports HTTP chain pagination, JWT logout revocation, HTTP/WS rate limits, and connection limits', async () => {
        const dir = makeTempDir('http-limits-')
        const sec = makeTempDir('sec-limits-')
        const origSecret = process.env.CREDENTIAL_SECRET
        process.env.CREDENTIAL_SECRET = 'test-http-limits-secret-12345678901234'

        let server
        let sig
        try {
            const chain = Blockchain({ path: dir, level: 2 })
            const kps = []
            for (let i = 0; i < 4; i++) {
                const kp = await generateP256Identity()
                chain.addBlock([kp.x, kp.y])
                kps.push(kp)
            }

            const cred = new Credential(chain, { securityDir: sec })
            await new Promise(resolve => cred.once('done', resolve))
            const guard = new ConnectionGuard('', 900000)
            const ta = new TokenAccess('limits-secret')
            let state = { ready: false, rooms: {}, announcedOnline: new Set() }

            server = http.createServer(createHttpHandler({
                getRuntimeState: () => state,
                credentialManager: cred,
                connectionGuard: guard,
                tokenAccessHandler: ta,
                adminToken: 'admin-limits',
                httpRateLimitPerMin: 8
            }))
            await new Promise(r => server.listen(0, '127.0.0.1', r))
            const port = server.address().port

            sig = initializeSignaling({
                server,
                chain,
                credentialManager: cred,
                connectionGuard: guard,
                tokenAccessHandler: ta,
                tokenSecret: 'limits-secret',
                publicUrl: `ws://127.0.0.1:${port}/signaling`,
                backbones: [],
                wsMaxPayload: 1024 * 1024,
                handshakeTimeoutMs: 5000,
                registerPowDifficulty: 1,
                registerRateLimitPerMin: 30,
                maxConnections: 2,
                userMsgRateLimit: 2,
                peersStorePath: sec,
                onReady: (s) => { state = s }
            })

            // 1. GET /api/chain pagination
            const pageRes = await fetch(`http://127.0.0.1:${port}/api/chain?from=2&limit=2`)
            assert.equal(pageRes.status, 200)
            const pageJson = await pageRes.json()
            assert.equal(pageJson.length, 2)
            assert.equal(pageJson.total, 5)
            assert.equal(pageJson.from, 2)
            assert.equal(pageJson.limit, 2)
            assert.equal(pageJson.hasMore, true)

            const badPage = await fetch(`http://127.0.0.1:${port}/api/chain?from=0&limit=5`)
            assert.equal(badPage.status, 400)

            // 2. Auth + POST /api/auth/logout revocation
            const userBlock = chain.findByPublicKey(kps[0].x, kps[0].y)
            const blockLookupRes = await fetch(`http://127.0.0.1:${port}/api/keys/${userBlock.index}`)
            assert.equal(blockLookupRes.status, 200)
            const blockLookupJson = await blockLookupRes.json()
            assert.equal(blockLookupJson.publicKey.x, kps[0].x)
            assert.equal(blockLookupJson.publicKey.y, kps[0].y)

            const blockAuthRes = await fetch(`http://127.0.0.1:${port}/api/auth/challenge`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ block: Number(userBlock.index) })
            })
            assert.equal(blockAuthRes.status, 404)

            const chRes = await fetch(`http://127.0.0.1:${port}/api/auth/challenge`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ x: kps[0].x, y: kps[0].y })
            })
            assert.equal(chRes.status, 200)
            const chJson = await chRes.json()
            const loginSig = await signUtf8(kps[0].privateKey, chJson.challenge)

            const verRes = await fetch(`http://127.0.0.1:${port}/api/auth/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ challengeId: chJson.challengeId, signature: loginSig })
            })
            assert.equal(verRes.status, 200)
            const verJson = await verRes.json()
            assert.ok(verJson.token)

            // Valid WS connection works before logout and tests userMsgRateLimit + maxConnections
            const ws1 = new WebSocket(`ws://127.0.0.1:${port}/signaling`, ['bearer', verJson.token])
            await new Promise(r => ws1.once('open', r))
            const ws2 = new WebSocket(`ws://127.0.0.1:${port}/signaling`, ['bearer', verJson.token])
            await new Promise(r => ws2.once('open', r))

            // 3rd WS rejected by MAX_WS_CONNECTIONS=2 (503)
            const ws3Status = await new Promise((resolve) => {
                const ws3 = new WebSocket(`ws://127.0.0.1:${port}/signaling`, ['bearer', verJson.token])
                ws3.once('unexpected-response', (_req, res) => resolve(res.statusCode))
                ws3.once('error', () => resolve('error'))
                ws3.once('open', () => {
                    ws3.close()
                    resolve(200)
                })
            })
            assert.equal(ws3Status, 503)

            // Per-socket user message rate limit (limit=2 -> 3rd message closes with 1008)
            const closedCodePromise = new Promise((resolve) => {
                ws1.once('close', (code) => resolve(code))
            })
            ws1.send(JSON.stringify({ action: 'setPresence', announce: true }))
            ws1.send(JSON.stringify({ action: 'setPresence', announce: false }))
            ws1.send(JSON.stringify({ action: 'setPresence', announce: true }))
            const closeCode = await closedCodePromise
            assert.equal(closeCode, 1008)
            ws2.close()

            // Logout revokes JWT
            const logoutRes = await fetch(`http://127.0.0.1:${port}/api/auth/logout`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${verJson.token}` }
            })
            assert.equal(logoutRes.status, 200)
            const logoutJson = await logoutRes.json()
            assert.equal(logoutJson.revoked, true)

            const ticketAfterLogout = await fetch(`http://127.0.0.1:${port}/api/auth/ws-token`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${verJson.token}` }
            })
            assert.equal(ticketAfterLogout.status, 401)

            // 3. HTTP rate limiter returns 429 once window cap (8) is reached
            let got429 = false
            for (let i = 0; i < 6; i++) {
                const r = await fetch(`http://127.0.0.1:${port}/api/chain?from=1&limit=1`)
                if (r.status === 429) {
                    got429 = true
                    break
                }
            }
            assert.equal(got429, true)
        } finally {
            if (sig) sig.stop()
            if (server) await new Promise(r => server.close(r))
            if (origSecret === undefined) {
                delete process.env.CREDENTIAL_SECRET
            } else {
                process.env.CREDENTIAL_SECRET = origSecret
            }
            fs.rmSync(dir, { recursive: true, force: true })
            fs.rmSync(sec, { recursive: true, force: true })
        }
    })

    it('performs delta sync, fork reconciliation, cross-node signaling relay, peer revocation, and prod SSRF checks', async () => {
        const dirA = makeTempDir('fed2-a-')
        const dirB = makeTempDir('fed2-b-')
        const secA = makeTempDir('sec2-a-')
        const secB = makeTempDir('sec2-b-')
        const origSecret = process.env.CREDENTIAL_SECRET
        const origEnv = process.env.NODE_ENV
        process.env.CREDENTIAL_SECRET = 'test-federation-2-secret-1234567890123'

        let serverA, serverB, sigA, sigB
        try {
            // Production SSRF/TLS policy enforcement check
            process.env.NODE_ENV = 'production'
            const prodTmpDir = makeTempDir('prod-tmp-')
            const prodChain = Blockchain({ path: prodTmpDir, level: 2 })
            const prodFedDir = makeTempDir('prod-sec-')
            const prodCred = new Credential(prodChain, { securityDir: prodFedDir })
            await new Promise(resolve => prodCred.once('done', resolve))
            const prodFed = new Federation({
                chain: prodChain,
                credentialManager: prodCred,
                peersStorePath: prodFedDir,
                allowPrivatePeers: true,
                requireTlsPeers: false
            })
            assert.equal(prodFed.requireTlsPeers, true)
            assert.equal(prodFed.allowPrivatePeers, false)
            assert.equal(prodFed.validatePeerUrl('ws://public.example.com/signaling'), null)
            assert.equal(prodFed.validatePeerUrl('wss://127.0.0.1/signaling'), null)
            assert.equal(prodFed.validatePeerUrl('wss://169.254.169.254/signaling'), null)
            assert.ok(prodFed.validatePeerUrl('wss://node.example.com/signaling'))
            // Production federation endpoints used by the wallet and its deployed nodes.
            assert.ok(prodFed.validatePeerUrl('wss://signaling-um.onrender.com/signaling'))
            assert.ok(prodFed.validatePeerUrl('wss://dptrulazr7rr-production-t3m1ce63.us-central1.suga.run/signaling'))
            assert.ok(prodFed.validatePeerUrl('wss://expert-orbit-p6x794pjj426jj5-3000.app.github.dev/signaling'))
            assert.ok(prodFed.validatePeerUrl('wss://tfo6f8oi9abi-production-t3m1ce63.us-central1.suga.run/signaling'))
            prodFed.stop()
            fs.rmSync(prodTmpDir, { recursive: true, force: true })
            fs.rmSync(prodFedDir, { recursive: true, force: true })
            process.env.NODE_ENV = 'test'

            // Setup shared prefix blocks so A & B share blocks 1..2 (testing delta sync), then diverge slightly
            const chainA = Blockchain({ path: dirA, level: 2 })
            const chainB = Blockchain({ path: dirB, level: 2 })
            const sharedKps = []
            for (let i = 0; i < 2; i++) {
                const kp = await generateP256Identity()
                const blk = chainA.addBlock([kp.x, kp.y])
                chainB.addBlock(blk.raw)
                sharedKps.push(kp)
            }

            // Add 3 more blocks to A
            const userAKp = await generateP256Identity()
            const userABlock = chainA.addBlock([userAKp.x, userAKp.y])
            for (let i = 0; i < 2; i++) {
                const kp = await generateP256Identity()
                chainA.addBlock([kp.x, kp.y])
            }

            const credA = new Credential(chainA, { securityDir: secA })
            await new Promise(resolve => credA.once('done', resolve))
            // Initialize credB on chainB BEFORE fork test, then also test a delta sync peer first:
            // First create userB on chainB (diverged fork block) to trigger full sync + fork reconciliation!
            const userBKp = await generateP256Identity()
            const credB = new Credential(chainB, { securityDir: secB })
            await new Promise(resolve => credB.once('done', resolve))
            chainB.addBlock([userBKp.x, userBKp.y])

            const guardA = new ConnectionGuard('', 900000)
            const guardB = new ConnectionGuard('', 900000)
            const taA = new TokenAccess('sec-a')
            const taB = new TokenAccess('sec-b')
            let stateA = { ready: false, rooms: {}, announcedOnline: new Set() }
            let stateB = { ready: false, rooms: {}, announcedOnline: new Set() }

            serverA = http.createServer(createHttpHandler({
                getRuntimeState: () => stateA,
                credentialManager: credA,
                connectionGuard: guardA,
                tokenAccessHandler: taA
            }))
            serverB = http.createServer(createHttpHandler({
                getRuntimeState: () => stateB,
                credentialManager: credB,
                connectionGuard: guardB,
                tokenAccessHandler: taB
            }))
            await new Promise(r => serverA.listen(0, '127.0.0.1', r))
            await new Promise(r => serverB.listen(0, '127.0.0.1', r))
            const portA = serverA.address().port
            const portB = serverB.address().port

            sigA = initializeSignaling({
                server: serverA,
                chain: chainA,
                credentialManager: credA,
                connectionGuard: guardA,
                tokenAccessHandler: taA,
                tokenSecret: 'sec-a',
                publicUrl: `ws://127.0.0.1:${portA}/signaling`,
                allowedPeerIds: [credB.credential().nodeKeyId],
                handshakeTimeoutMs: 5000,
                peersStorePath: secA,
                onReady: (s) => { stateA = s }
            })
            sigB = initializeSignaling({
                server: serverB,
                chain: chainB,
                credentialManager: credB,
                connectionGuard: guardB,
                tokenAccessHandler: taB,
                tokenSecret: 'sec-b',
                publicUrl: `ws://127.0.0.1:${portB}/signaling`,
                allowedPeerIds: [credA.credential().nodeKeyId],
                handshakeTimeoutMs: 5000,
                peersStorePath: secB,
                onReady: (s) => { stateB = s }
            })

            await sigB.federation.connectPeer(`ws://127.0.0.1:${portA}/signaling`)

            // Wait for fork reconciliation: userB key must survive on BOTH chains after B adopts A's longer chain
            for (let i = 0; i < 40; i++) {
                if (chainB.findByPublicKey(userBKp.x, userBKp.y) &&
                    chainA.findByPublicKey(userBKp.x, userBKp.y) &&
                    chainB.findByPublicKey(userAKp.x, userAKp.y) &&
                    sigB.federation.getPeersStatus().outbound.some(p => p.authenticated)) {
                    break
                }
                await new Promise(r => setTimeout(r, 100))
            }

            const userBOnA = chainA.findByPublicKey(userBKp.x, userBKp.y)
            const userBOnB = chainB.findByPublicKey(userBKp.x, userBKp.y)
            assert.ok(userBOnA, 'Fork-reconciled userB key must replicate back to A')
            assert.ok(userBOnB, 'Fork-reconciled userB key must survive on B')

            // Cross-node WebRTC peerSignal relay between User A (on A) and User B (on B)
            const chA = sigA.authChallenge.createChallenge({ x: userAKp.x, y: userAKp.y })
            const authA = await sigA.authChallenge.verifyChallenge(chA.challengeId, await signUtf8(userAKp.privateKey, chA.challenge))
            const chB = sigB.authChallenge.createChallenge({ x: userBKp.x, y: userBKp.y })
            const authB = await sigB.authChallenge.verifyChallenge(chB.challengeId, await signUtf8(userBKp.privateKey, chB.challenge))

            const wsA = new WebSocket(`ws://127.0.0.1:${portA}/signaling`, ['bearer', authA.token])
            const wsB = new WebSocket(`ws://127.0.0.1:${portB}/signaling`, ['bearer', authB.token])
            await Promise.all([
                new Promise(r => wsA.once('open', r)),
                new Promise(r => wsB.once('open', r))
            ])

            wsB.send(JSON.stringify({ action: 'setPresence', announce: true }))
            wsB.send(JSON.stringify({ data: { createOffer: true, roomToken: 'cross-node-room' } }))
            await new Promise(r => setTimeout(r, 100))

            const receivedSignal = new Promise((resolve) => {
                wsB.on('message', (raw) => {
                    const parsed = JSON.parse(raw.toString())
                    if (parsed.sdpOffer) {
                        resolve(parsed)
                    }
                })
            })
            wsA.send(JSON.stringify({
                data: {
                    target: `${userBKp.x}.${userBKp.y}`,
                    sdpOffer: { type: 'offer', sdp: 'v=0\r\n' },
                    roomToken: 'cross-node-room'
                }
            }))
            const relayed = await receivedSignal
            assert.equal(relayed.from, `${userAKp.x}.${userAKp.y}`)
            assert.deepEqual(relayed.sdpOffer, { type: 'offer', sdp: 'v=0\r\n' })

            // Verify revokePeer drops the active peer connection immediately
            sigA.federation.envAllowedPeerIds.delete(credB.credential().nodeKeyId)
            sigA.federation.authorizePeer(credB.credential().nodeKeyId)
            sigA.federation.revokePeer(credB.credential().nodeKeyId)
            for (let i = 0; i < 20; i++) {
                if (sigA.federation.getPeersStatus().inbound.filter(p => p.authenticated).length === 0) {
                    break
                }
                await new Promise(r => setTimeout(r, 50))
            }
            assert.equal(sigA.federation.getPeersStatus().inbound.filter(p => p.authenticated).length, 0)

            wsA.close()
            wsB.close()
        } finally {
            process.env.NODE_ENV = origEnv
            if (sigA) sigA.stop()
            if (sigB) sigB.stop()
            if (serverA) await new Promise(r => serverA.close(r))
            if (serverB) await new Promise(r => serverB.close(r))
            if (origSecret === undefined) {
                delete process.env.CREDENTIAL_SECRET
            } else {
                process.env.CREDENTIAL_SECRET = origSecret
            }
            fs.rmSync(dirA, { recursive: true, force: true })
            fs.rmSync(dirB, { recursive: true, force: true })
            fs.rmSync(secA, { recursive: true, force: true })
            fs.rmSync(secB, { recursive: true, force: true })
        }
    })

    it('uses delta sync (isDelta) when peer shares a matching prefix', async () => {
        const dA = makeTempDir('delta-clean-a-')
        const dB = makeTempDir('delta-clean-b-')
        const sA = makeTempDir('sec-clean-a-')
        const sB = makeTempDir('sec-clean-b-')
        const origSecret = process.env.CREDENTIAL_SECRET
        process.env.CREDENTIAL_SECRET = 'test-delta-secret-1234567890123456789'

        let serverA, serverB, sigA, sigB
        try {
            const cA = Blockchain({ path: dA, level: 2 })
            const cB = Blockchain({ path: dB, level: 2 })
            const crA = new Credential(cA, { securityDir: sA })
            await new Promise(r => crA.once('done', r))
            cB.addBlock(cA.getLastBlock())
            const crB = new Credential(cB, { securityDir: sB })
            await new Promise(r => crB.once('done', r))
            cA.addBlock(cB.getLastBlock())

            for (let i = 0; i < 3; i++) {
                const kp = await generateP256Identity()
                cA.addBlock([kp.x, kp.y])
            }
            assert.equal(cA.getLength(), 5)
            assert.equal(cB.getLength(), 2)

            const gA = new ConnectionGuard('', 900000)
            const gB = new ConnectionGuard('', 900000)
            const tA = new TokenAccess('da')
            const tB = new TokenAccess('db')
            let stA = { ready: false, rooms: {}, announcedOnline: new Set() }
            let stB = { ready: false, rooms: {}, announcedOnline: new Set() }

            serverA = http.createServer(createHttpHandler({
                getRuntimeState: () => stA,
                credentialManager: crA,
                connectionGuard: gA,
                tokenAccessHandler: tA
            }))
            serverB = http.createServer(createHttpHandler({
                getRuntimeState: () => stB,
                credentialManager: crB,
                connectionGuard: gB,
                tokenAccessHandler: tB
            }))
            await new Promise(r => serverA.listen(0, '127.0.0.1', r))
            await new Promise(r => serverB.listen(0, '127.0.0.1', r))
            const pA = serverA.address().port
            const pB = serverB.address().port

            sigA = initializeSignaling({
                server: serverA,
                chain: cA,
                credentialManager: crA,
                connectionGuard: gA,
                tokenAccessHandler: tA,
                tokenSecret: 'da',
                publicUrl: `ws://127.0.0.1:${pA}/signaling`,
                allowedPeerIds: [crB.credential().nodeKeyId],
                handshakeTimeoutMs: 5000,
                peersStorePath: sA,
                onReady: (s) => { stA = s }
            })
            sigB = initializeSignaling({
                server: serverB,
                chain: cB,
                credentialManager: crB,
                connectionGuard: gB,
                tokenAccessHandler: tB,
                tokenSecret: 'db',
                publicUrl: `ws://127.0.0.1:${pB}/signaling`,
                allowedPeerIds: [crA.credential().nodeKeyId],
                handshakeTimeoutMs: 5000,
                peersStorePath: sB,
                onReady: (s) => { stB = s }
            })

            sigA.federation.syncChunkSize = 2
            let deltaMessageSeen = false
            const origHandle = sigB.federation.handlePeerMessage.bind(sigB.federation)
            sigB.federation.handlePeerMessage = async (ws, msg, entry) => {
                if (msg && msg.peerChainSync && msg.isDelta === true) {
                    deltaMessageSeen = true
                }
                return origHandle(ws, msg, entry)
            }

            await sigB.federation.connectPeer(`ws://127.0.0.1:${pA}/signaling`)
            for (let i = 0; i < 30; i++) {
                if (cB.getLength() === 5 && deltaMessageSeen) {
                    break
                }
                await new Promise(r => setTimeout(r, 100))
            }
            assert.equal(deltaMessageSeen, true)
            assert.equal(cB.getLength(), 5)
            assert.equal(cB.getLastBlockHash(), cA.getLastBlockHash())
        } finally {
            if (sigA) sigA.stop()
            if (sigB) sigB.stop()
            if (serverA) await new Promise(r => serverA.close(r))
            if (serverB) await new Promise(r => serverB.close(r))
            if (origSecret === undefined) {
                delete process.env.CREDENTIAL_SECRET
            } else {
                process.env.CREDENTIAL_SECRET = origSecret
            }
            fs.rmSync(dA, { recursive: true, force: true })
            fs.rmSync(dB, { recursive: true, force: true })
            fs.rmSync(sA, { recursive: true, force: true })
            fs.rmSync(sB, { recursive: true, force: true })
        }
    })
})
