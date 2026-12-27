/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0
 */

require('dotenv').config()

const REQUIRED_SECRET_PATTERN = /^[0-9a-fA-F]{64}$/
const REQUIRED_SECRET_NAMES = ['FINGERPRINT', 'CREDENTIAL_SECRET']
const invalidSecrets = REQUIRED_SECRET_NAMES.filter(name =>
    typeof process.env[name] !== 'string' || !REQUIRED_SECRET_PATTERN.test(process.env[name])
)

if (invalidSecrets.length > 0) {
    invalidSecrets.forEach(name => {
        console.error(
            `[FATAL] Missing or invalid environment variable "${name}". Expected exactly 64 hexadecimal characters (32 bytes).`
        )
    })
    process.exit(1)
}

const crypto = require('node:crypto')
const http = require('node:http')

const {
    ConnectionGuard: ConnGuard,
    TokenAccess: SocketTokenAccess,
    Credential: Credential,
    Logger
} = require('./lib')
const { createHttpHandler } = require('./lib/server/http')
const { initializeSignaling } = require('./lib/server/signaling')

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
const HTTP_RATE_LIMIT = process.env.HTTP_RATE_LIMIT !== undefined
    ? Number(process.env.HTTP_RATE_LIMIT)
    : 120
const MAX_WS_CONNECTIONS = process.env.MAX_WS_CONNECTIONS !== undefined
    ? Number(process.env.MAX_WS_CONNECTIONS)
    : 2000
const USER_MSG_RATE_LIMIT = process.env.USER_MSG_RATE_LIMIT !== undefined
    ? Number(process.env.USER_MSG_RATE_LIMIT)
    : 200
const BACKBONES = (process.env.BACKBONES || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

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
    announcedOnline: new Set(),
    wss: null
}

let signalingHandle = null

const server = http.createServer(createHttpHandler({
    getRuntimeState: () => runtimeState,
    credentialManager: CredentialManager,
    connectionGuard: ConnectionGuard,
    tokenAccessHandler: TokenAccessHandler,
    adminToken: ADMIN_TOKEN,
    httpRateLimitPerMin: HTTP_RATE_LIMIT
}))

CredentialManager.on('done', (_credential, _fingerprint, _keys, chain) => {
    signalingHandle = initializeSignaling({
        server,
        chain,
        credentialManager: CredentialManager,
        connectionGuard: ConnectionGuard,
        tokenAccessHandler: TokenAccessHandler,
        tokenSecret: TOKEN_SECRET,
        publicUrl: PUBLIC_URL,
        backbones: BACKBONES,
        allowedPeerIds: ALLOWED_PEER_IDS,
        wsMaxPayload: WS_MAX_PAYLOAD,
        handshakeTimeoutMs: HANDSHAKE_TIMEOUT_MS,
        registerPowDifficulty: REGISTER_POW_DIFFICULTY,
        registerRateLimitPerMin: REGISTER_RATE_LIMIT,
        maxConnections: MAX_WS_CONNECTIONS,
        userMsgRateLimit: USER_MSG_RATE_LIMIT,
        onReady(state) {
            runtimeState = state
        }
    })
})

CredentialManager.on('error', err => {
    Logger.error('credential.init.failed', { error: err && err.message })
    process.exit(1)
})

let shuttingDown = false
function shutdown(signal) {
    if (shuttingDown) {
        return
    }
    shuttingDown = true
    Logger.info('server.shutdown', { signal })
    if (signalingHandle && typeof signalingHandle.stop === 'function') {
        signalingHandle.stop()
    }
    server.close(() => {
        process.exit(0)
    })
    const forceTimer = setTimeout(() => {
        process.exit(0)
    }, 5000)
    if (typeof forceTimer.unref === 'function') {
        forceTimer.unref()
    }
}

process.on('SIGINT', () => shutdown('SIGINT'))
process.on('SIGTERM', () => shutdown('SIGTERM'))

server.listen(PORT, HOST, () => {
    Logger.info('server.listening', { url: `http://${HOST}:${PORT}` })
})
