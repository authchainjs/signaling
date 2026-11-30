/**
 * AuthChainJS Unified Browser SDK
 * - ECDSA P-256 KeyGen & PBKDF2+Salt Encrypted Storage
 * - End-to-End Encryption (ECDH P-256 + AES-256-GCM + ECDSA Auth)
 * - WebRTC DataChannel P2P Messaging (with Chunked Media + Backpressure)
 * - Multi-Page Site Integration (AuthChain.init, Popup Auth, Action Signing, Plugin Linking & User Popover Card)
 * @license The MIT License (MIT)
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory()
    } else {
        const exported = factory()
        root.AuthChainClient = exported.AuthChainClient
        root.AuthChain = exported.AuthChain
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    function getCrypto() {
        if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
            return globalThis.crypto
        }
        throw new Error('WebCrypto API (crypto.subtle) is not available in this context')
    }

    function arrayBufferToBase64Url(buffer) {
        const bytes = new Uint8Array(buffer)
        let binary = ''
        const chunk = 0x8000
        for (let i = 0; i < bytes.length; i += chunk) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk))
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
    }

    function base64UrlToUint8Array(str) {
        const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/')
        const padLen = (4 - (normalized.length % 4)) % 4
        const binary = atob(normalized + '='.repeat(padLen))
        const out = new Uint8Array(binary.length)
        for (let i = 0; i < binary.length; i++) {
            out[i] = binary.charCodeAt(i)
        }
        return out
    }

    function bufferToHex(buffer) {
        const bytes = new Uint8Array(buffer)
        let hex = ''
        for (let i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, '0')
        }
        return hex
    }

    async function deriveProtectionKey(passphrase, saltBytes, iterations = 300000) {
        const crypto = getCrypto()
        const baseKey = await crypto.subtle.importKey(
            'raw',
            new TextEncoder().encode(passphrase),
            { name: 'PBKDF2' },
            false,
            ['deriveKey']
        )
        return crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: saltBytes,
                iterations,
                hash: 'SHA-256'
            },
            baseKey,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        )
    }

    function escapeHtml(str) {
        return String(str == null ? '' : str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
    }

    class AuthChainClient {
        constructor(options = {}) {
            const httpBase = (options.serverUrl || (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000')).replace(/\/+$/, '')
            const defaultWs = httpBase.replace(/^http/i, 'ws') + '/signaling'

            this.serverUrl = httpBase
            this.wsUrl = options.wsUrl || defaultWs
            this.iceServers = options.iceServers || [
                { urls: 'stun:stun.l.google.com:19302' },
                { urls: 'stun:stun.services.mozilla.com' }
            ]

            this.ws = null
            this.identity = null
            this.token = null
            this.socketId = null
            this.broadcasterId = null
            this.pool = null
            this.backbones = []

            this.peers = new Map()
            this.dataChannels = new Map()
            this.remoteRooms = new Map()
            this.incomingChunks = new Map()

            this.onRoomDiscovered = options.onRoomDiscovered || (() => {})
            this.onPeerLeft = options.onPeerLeft || (() => {})
            this.onDataChannelOpen = options.onDataChannelOpen || (() => {})
            this.onDataChannelClose = options.onDataChannelClose || (() => {})
            this.onDataMessage = options.onDataMessage || (() => {})
            this.onCallRequest = options.onCallRequest || (() => {})
            this.onCallAccept = options.onCallAccept || (() => {})
            this.onCallReject = options.onCallReject || (() => {})
            this.onPresenceUpdate = options.onPresenceUpdate || (() => {})
            this.onPresenceSnapshot = options.onPresenceSnapshot || (() => {})
            this.onError = options.onError || ((err) => console.error('[AuthChainClient]', err))
        }

        static async sha256Hex(input) {
            const crypto = getCrypto()
            const bytes = input instanceof Uint8Array
                ? input
                : (input instanceof ArrayBuffer ? new Uint8Array(input) : new TextEncoder().encode(String(input)))
            const digest = await crypto.subtle.digest('SHA-256', bytes)
            return bufferToHex(digest)
        }

        static async generateKeyPair({ passphrase = null, iterations = 300000 } = {}) {
            const crypto = getCrypto()
            const keyPair = await crypto.subtle.generateKey(
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['sign', 'verify']
            )
            const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey)
            const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey)

            let encryptedPrivateKey = null
            if (passphrase && typeof passphrase === 'string') {
                const salt = crypto.getRandomValues(new Uint8Array(16))
                const iv = crypto.getRandomValues(new Uint8Array(12))
                const aesKey = await deriveProtectionKey(passphrase, salt, iterations)
                const plaintext = new TextEncoder().encode(JSON.stringify(privateKeyJwk))
                const ciphertext = await crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv },
                    aesKey,
                    plaintext
                )
                encryptedPrivateKey = {
                    kdf: 'PBKDF2',
                    hash: 'SHA-256',
                    iterations,
                    salt: arrayBufferToBase64Url(salt),
                    iv: arrayBufferToBase64Url(iv),
                    ciphertext: arrayBufferToBase64Url(ciphertext)
                }
            }

            return {
                keyPair,
                publicKeyJwk,
                privateKeyJwk,
                encryptedPrivateKey,
                x: publicKeyJwk.x,
                y: publicKeyJwk.y
            }
        }

        static async unlockKeyBundle(encryptedPrivateKey, passphrase) {
            const crypto = getCrypto()
            const salt = base64UrlToUint8Array(encryptedPrivateKey.salt)
            const iv = base64UrlToUint8Array(encryptedPrivateKey.iv)
            const ciphertext = base64UrlToUint8Array(encryptedPrivateKey.ciphertext)
            const iterations = encryptedPrivateKey.iterations || 300000

            const aesKey = await deriveProtectionKey(passphrase, salt, iterations)
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv },
                aesKey,
                ciphertext
            )
            const privateKeyJwk = JSON.parse(new TextDecoder().decode(decrypted))
            const signingKey = await crypto.subtle.importKey(
                'jwk',
                privateKeyJwk,
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['sign']
            )
            return {
                signingKey,
                privateKeyJwk,
                x: privateKeyJwk.x,
                y: privateKeyJwk.y
            }
        }

        static async unlockPrivateKey(encryptedPrivateKey, passphrase) {
            const bundle = await AuthChainClient.unlockKeyBundle(encryptedPrivateKey, passphrase)
            return bundle.signingKey
        }

        static async importKeyPair({ publicKeyJwk, privateKeyJwk }) {
            const crypto = getCrypto()
            const publicKey = publicKeyJwk
                ? await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
                : null
            const privateKey = privateKeyJwk
                ? await crypto.subtle.importKey('jwk', privateKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])
                : null
            return { publicKey, privateKey }
        }

        static async signChallenge(privateKey, challengeText) {
            const crypto = getCrypto()
            const encoded = new TextEncoder().encode(String(challengeText))
            const signature = await crypto.subtle.sign(
                { name: 'ECDSA', hash: { name: 'SHA-256' } },
                privateKey,
                encoded
            )
            return arrayBufferToBase64Url(signature)
        }

        static async signPayload(privateKey, payload) {
            const text = typeof payload === 'string' ? payload : JSON.stringify(payload)
            return AuthChainClient.signChallenge(privateKey, text)
        }

        static async verifyPayload(publicKeyXY, payload, signatureB64u) {
            if (!publicKeyXY || !publicKeyXY.x || !publicKeyXY.y || !signatureB64u) {
                return false
            }
            try {
                const crypto = getCrypto()
                const pubKey = await crypto.subtle.importKey(
                    'jwk',
                    { kty: 'EC', crv: 'P-256', key_ops: ['verify'], x: publicKeyXY.x, y: publicKeyXY.y },
                    { name: 'ECDSA', namedCurve: 'P-256' },
                    false,
                    ['verify']
                )
                const text = typeof payload === 'string' ? payload : JSON.stringify(payload)
                const sigBytes = base64UrlToUint8Array(signatureB64u)
                return crypto.subtle.verify(
                    { name: 'ECDSA', hash: { name: 'SHA-256' } },
                    pubKey,
                    sigBytes,
                    new TextEncoder().encode(text)
                )
            } catch (_) {
                return false
            }
        }

        /**
         * Deriva chave simétrica AES-256-GCM compartilhada usando ECDH P-256
         * com a chave privada local e as coordenadas públicas (x, y) do contato.
         */
        static async deriveSharedAesKey(myPrivateKeyJwk, peerPublicXY) {
            const crypto = getCrypto()
            const cleanPrivateJwk = {
                kty: 'EC',
                crv: 'P-256',
                x: myPrivateKeyJwk.x,
                y: myPrivateKeyJwk.y,
                d: myPrivateKeyJwk.d
            }
            const cleanPeerJwk = {
                kty: 'EC',
                crv: 'P-256',
                x: peerPublicXY.x,
                y: peerPublicXY.y
            }
            const myEcdhPriv = await crypto.subtle.importKey(
                'jwk',
                cleanPrivateJwk,
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                ['deriveKey']
            )
            const peerEcdhPub = await crypto.subtle.importKey(
                'jwk',
                cleanPeerJwk,
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                []
            )
            return crypto.subtle.deriveKey(
                { name: 'ECDH', public: peerEcdhPub },
                myEcdhPriv,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            )
        }

        static async encryptE2EE({ myPrivateKeyJwk, mySigningKey, peerPublicKey, data }) {
            const crypto = getCrypto()
            const aesKey = await AuthChainClient.deriveSharedAesKey(myPrivateKeyJwk, peerPublicKey)
            const iv = crypto.getRandomValues(new Uint8Array(12))
            const plainBytes = data instanceof Uint8Array
                ? data
                : (data instanceof ArrayBuffer ? new Uint8Array(data) : new TextEncoder().encode(typeof data === 'string' ? data : JSON.stringify(data)))
            const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBytes)
            const ivB64 = arrayBufferToBase64Url(iv)
            const cipherB64 = arrayBufferToBase64Url(cipherBuf)
            const signature = await AuthChainClient.signChallenge(mySigningKey, `${ivB64}.${cipherB64}`)
            return {
                alg: 'ECDH-P256-AES256GCM+ECDSA',
                iv: ivB64,
                ciphertext: cipherB64,
                signature
            }
        }

        static async decryptE2EE({ myPrivateKeyJwk, peerPublicKey, envelope, asBytes = false }) {
            if (!envelope || !envelope.iv || !envelope.ciphertext || !envelope.signature) {
                throw new Error('Envelope E2EE incompleto')
            }
            const authentic = await AuthChainClient.verifyPayload(
                peerPublicKey,
                `${envelope.iv}.${envelope.ciphertext}`,
                envelope.signature
            )
            if (!authentic) {
                throw new Error('Assinatura E2EE inválida — remetente não verificado')
            }
            const crypto = getCrypto()
            const aesKey = await AuthChainClient.deriveSharedAesKey(myPrivateKeyJwk, peerPublicKey)
            const iv = base64UrlToUint8Array(envelope.iv)
            const cipherBytes = base64UrlToUint8Array(envelope.ciphertext)
            const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBytes)
            const plainBytes = new Uint8Array(plainBuf)
            return asBytes ? plainBytes : new TextDecoder().decode(plainBytes)
        }

        static async solveRegistrationProof({ salt, difficulty = 4, x, y, privateKey }) {
            const crypto = getCrypto()
            const encoder = new TextEncoder()
            const requiredPrefix = '0'.repeat(Math.max(0, difficulty))
            let nonce = 0
            let hash = ''

            while (true) {
                const candidatePayload = `${salt}:${x}:${y}:${nonce}`
                const digest = await crypto.subtle.digest('SHA-256', encoder.encode(candidatePayload))
                hash = bufferToHex(digest)
                if (difficulty === 0 || hash.startsWith(requiredPrefix)) {
                    break
                }
                nonce += 1
            }

            const proofPayload = `${salt}:${x}:${y}:${nonce}`
            const signature = await AuthChainClient.signChallenge(privateKey, proofPayload)

            return {
                nonce,
                hash,
                attempts: nonce + 1,
                signature
            }
        }

        async registerPublicKey(arg1, arg2, arg3) {
            const opts = (arg1 && typeof arg1 === 'object')
                ? arg1
                : { x: arg1, y: arg2, privateKey: arg3 }

            const { x, y, privateKey, onChallenge } = opts
            if (!privateKey) {
                throw new Error('registerPublicKey requer privateKey para assinar a prova de posse e resolver o PoW anti-spam')
            }

            const challengeRes = await fetch(`${this.serverUrl}/api/keys/challenge`)
            const regChallenge = await challengeRes.json()
            if (!challengeRes.ok) {
                throw new Error(regChallenge.error || 'Falha ao obter desafio/salt de registro')
            }

            if (typeof onChallenge === 'function') {
                onChallenge(regChallenge)
            }

            const proof = await AuthChainClient.solveRegistrationProof({
                salt: regChallenge.salt,
                difficulty: regChallenge.difficulty,
                x,
                y,
                privateKey
            })

            const res = await fetch(`${this.serverUrl}/api/keys`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    x,
                    y,
                    challengeId: regChallenge.challengeId,
                    nonce: proof.nonce,
                    signature: proof.signature
                })
            })
            const data = await res.json()
            if (!res.ok) {
                throw new Error(data.error || 'Falha ao registrar chave na blockchain')
            }
            this.identity = { id: data.id, block: data.block, x: data.x, y: data.y }
            return {
                ...data,
                powAttempts: proof.attempts,
                powDifficulty: regChallenge.difficulty
            }
        }

        async loginWithBlockchain({ id, block, x, y, privateKey }) {
            const challengeRes = await fetch(`${this.serverUrl}/api/auth/challenge`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id, block, x, y })
            })
            const challengeData = await challengeRes.json()
            if (!challengeRes.ok) {
                throw new Error(challengeData.error || 'Falha ao obter desafio criptografico')
            }

            const signature = await AuthChainClient.signChallenge(privateKey, challengeData.challenge)

            const verifyRes = await fetch(`${this.serverUrl}/api/auth/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    challengeId: challengeData.challengeId,
                    signature
                })
            })
            const verifyData = await verifyRes.json()
            if (!verifyRes.ok || !verifyData.authenticated) {
                throw new Error(verifyData.error || 'Assinatura invalida')
            }

            this.identity = {
                id: verifyData.id,
                block: verifyData.block,
                x: verifyData.publicKey.x,
                y: verifyData.publicKey.y
            }
            this.token = verifyData.token
            return verifyData
        }

        connect(authOptions = {}) {
            return new Promise((resolve, reject) => {
                const ws = new WebSocket(this.wsUrl)
                this.ws = ws
                let settled = false

                const fail = (err) => {
                    if (!settled) {
                        settled = true
                        reject(err)
                    }
                    this.onError(err)
                }

                ws.onopen = () => {
                    if (authOptions.privateKey && (authOptions.id || authOptions.block !== undefined || (authOptions.x && authOptions.y))) {
                        ws.send(JSON.stringify({
                            action: 'challenge',
                            id: authOptions.id,
                            block: authOptions.block,
                            x: authOptions.x,
                            y: authOptions.y
                        }))
                    } else {
                        ws.send(JSON.stringify({
                            setupconn: true,
                            targetpool: authOptions.targetpool || null
                        }))
                    }
                }

                ws.onmessage = async (event) => {
                    let msg
                    try {
                        msg = JSON.parse(event.data)
                    } catch (_) {
                        return
                    }

                    if (msg.action === 'challengeIssued') {
                        try {
                            const signature = await AuthChainClient.signChallenge(authOptions.privateKey, msg.challenge)
                            ws.send(JSON.stringify({
                                action: 'verify',
                                challengeId: msg.challengeId,
                                signature,
                                announcePresence: Boolean(authOptions.announcePresence)
                            }))
                        } catch (err) {
                            fail(err)
                        }
                        return
                    }

                    if (msg.action === 'challengeError') {
                        fail(new Error(msg.error || 'Identidade nao encontrada'))
                        return
                    }

                    if (msg.action === 'verifyResult') {
                        if (!msg.authenticated) {
                            fail(new Error(msg.error || 'Falha na verificacao criptografica'))
                            return
                        }
                        this.identity = {
                            id: msg.id,
                            block: msg.block,
                            x: msg.publicKey.x,
                            y: msg.publicKey.y
                        }
                        this.token = msg.token
                        this.socketId = msg.socketId || this.socketId
                        this.broadcasterId = msg.id
                        if (!settled) {
                            settled = true
                            resolve({ authenticated: true, id: msg.id, block: msg.block, socketId: this.socketId, token: msg.token })
                        }
                        return
                    }

                    if (msg.action === 'presenceUpdate') {
                        this.onPresenceUpdate({ id: msg.id, online: Boolean(msg.online) })
                        return
                    }

                    if (msg.action === 'presenceSnapshot') {
                        this.onPresenceSnapshot(msg.presence || {})
                        return
                    }

                    if (msg.auth && msg.pool) {
                        this.pool = msg.pool
                        this.backbones = msg.list || []
                        this.socketId = msg.socketId || this.socketId
                        ws.send(JSON.stringify({ open: true, auth: msg.auth }))
                        if (!settled) {
                            settled = true
                            resolve({ authenticated: true, pool: msg.pool, backbones: this.backbones, socketId: this.socketId })
                        }
                        return
                    }

                    if (msg.callRequest && msg.from) {
                        this.onCallRequest({ from: msg.from, ...msg.callRequest })
                        return
                    }

                    if (msg.callAccept && msg.from) {
                        this.onCallAccept({ from: msg.from, ...msg.callAccept })
                        return
                    }

                    if (msg.callReject && msg.from) {
                        this.onCallReject({ from: msg.from, ...msg.callReject })
                        return
                    }

                    if (msg.createOffer && msg.broadcaster) {
                        this.remoteRooms.set(msg.broadcaster, msg)
                        this.onRoomDiscovered(msg)
                        return
                    }

                    if (msg.userLeft) {
                        this.remoteRooms.delete(msg.userLeft)
                        this._cleanupPeer(msg.userLeft)
                        this.onPeerLeft(msg.userLeft)
                        return
                    }

                    if (msg.sdpOffer && msg.from) {
                        await this._handleIncomingOffer(msg.from, msg.sdpOffer)
                        return
                    }

                    if (msg.answerSdp && msg.from) {
                        const pc = this.peers.get(msg.from)
                        if (pc) {
                            await pc.setRemoteDescription(new RTCSessionDescription(msg.answerSdp))
                        }
                        return
                    }

                    if (msg.candidate && msg.from) {
                        const pc = this.peers.get(msg.from)
                        if (pc) {
                            await pc.addIceCandidate(new RTCIceCandidate(msg.candidate))
                        }
                    }
                }

                ws.onerror = () => fail(new Error('Erro de conexao WebSocket'))
                ws.onclose = () => {
                    if (!settled) {
                        fail(new Error('WebSocket fechado antes da autenticacao'))
                    }
                }
            })
        }

        setPresence(announce) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                return
            }
            this.ws.send(JSON.stringify({ action: 'setPresence', announce: Boolean(announce) }))
        }

        checkPresence(ids) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                return
            }
            this.ws.send(JSON.stringify({ action: 'checkPresence', ids: Array.isArray(ids) ? ids : [] }))
        }

        sendCallRequest(targetId, payload = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            this.ws.send(JSON.stringify({
                data: {
                    target: targetId,
                    from: this._getSelfSignalId(),
                    callRequest: { ...payload, at: Date.now() }
                }
            }))
        }

        acceptCall(targetId, payload = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            this.ws.send(JSON.stringify({
                data: {
                    target: targetId,
                    from: this._getSelfSignalId(),
                    callAccept: { ...payload, at: Date.now() }
                }
            }))
        }

        rejectCall(targetId, reason = 'rejected') {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                return
            }
            this.ws.send(JSON.stringify({
                data: {
                    target: targetId,
                    from: this._getSelfSignalId(),
                    callReject: { reason, at: Date.now() }
                }
            }))
        }

        announceRoom({ roomToken = 'default-room', broadcaster = null, credential = null } = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            const id = broadcaster || (this.identity && this.identity.id) || this.socketId
            this.broadcasterId = id
            this.ws.send(JSON.stringify({
                data: {
                    createOffer: true,
                    roomToken,
                    broadcaster: id,
                    credential: credential || this.identity || { id }
                }
            }))
            return id
        }

        async connectToPeer(targetId, { channelLabel = 'authchain-data' } = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            const pc = this._createPeerConnection(targetId)
            const channel = pc.createDataChannel(channelLabel)
            this._wireDataChannel(targetId, channel)

            const offer = await pc.createOffer()
            await pc.setLocalDescription(offer)

            this.ws.send(JSON.stringify({
                data: {
                    target: targetId,
                    from: this._getSelfSignalId(),
                    sdpOffer: offer
                }
            }))
            return channel
        }

        isPeerOpen(targetId) {
            const channel = this.dataChannels.get(targetId)
            return Boolean(channel && channel.readyState === 'open')
        }

        sendData(targetId, payload) {
            const channel = this.dataChannels.get(targetId)
            if (!channel || channel.readyState !== 'open') {
                throw new Error(`DataChannel com ${targetId} nao esta aberto`)
            }
            const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload)
            if (serialized.length <= 24000) {
                channel.send(serialized)
                return
            }
            // Auto-chunk large JSON/text payloads (e.g. encrypted audio/video envelopes)
            const transferId = `tx_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
            const chunkSize = 20000
            const totalChunks = Math.ceil(serialized.length / chunkSize)
            for (let i = 0; i < totalChunks; i++) {
                const slice = serialized.slice(i * chunkSize, (i + 1) * chunkSize)
                channel.send(JSON.stringify({
                    __authchainChunk: true,
                    transferId,
                    index: i,
                    total: totalChunks,
                    data: slice
                }))
            }
        }

        async sendChunkedEnvelope(targetId, envelopeObj, onProgress) {
            const channel = this.dataChannels.get(targetId)
            if (!channel || channel.readyState !== 'open') {
                throw new Error(`DataChannel com ${targetId} nao esta aberto`)
            }
            const serialized = JSON.stringify(envelopeObj)
            const chunkSize = 20000
            if (serialized.length <= chunkSize) {
                channel.send(serialized)
                if (onProgress) onProgress(1)
                return
            }
            const transferId = `tx_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
            const totalChunks = Math.ceil(serialized.length / chunkSize)
            for (let i = 0; i < totalChunks; i++) {
                while (channel.bufferedAmount > 512 * 1024) {
                    if (channel.readyState !== 'open') {
                        throw new Error('DataChannel fechado durante transferencia')
                    }
                    await new Promise(r => setTimeout(r, 25))
                }
                const slice = serialized.slice(i * chunkSize, (i + 1) * chunkSize)
                channel.send(JSON.stringify({
                    __authchainChunk: true,
                    transferId,
                    index: i,
                    total: totalChunks,
                    data: slice
                }))
                if (onProgress) {
                    onProgress((i + 1) / totalChunks)
                }
            }
        }

        _getSelfSignalId() {
            return this.broadcasterId || (this.identity && this.identity.id) || this.socketId
        }

        _createPeerConnection(remoteId) {
            this._cleanupPeer(remoteId)
            const pc = new RTCPeerConnection({ iceServers: this.iceServers })
            this.peers.set(remoteId, pc)

            pc.onicecandidate = (event) => {
                if (event.candidate && this.ws && this.ws.readyState === WebSocket.OPEN) {
                    this.ws.send(JSON.stringify({
                        data: {
                            target: remoteId,
                            from: this._getSelfSignalId(),
                            candidate: event.candidate
                        }
                    }))
                }
            }

            pc.ondatachannel = (event) => {
                this._wireDataChannel(remoteId, event.channel)
            }

            return pc
        }

        _wireDataChannel(remoteId, channel) {
            this.dataChannels.set(remoteId, channel)
            channel.onopen = () => {
                this.onDataChannelOpen(remoteId, channel)
            }
            channel.onmessage = (event) => {
                let parsed = event.data
                try {
                    parsed = JSON.parse(event.data)
                } catch (_) {
                    // keep plain string
                }
                if (parsed && parsed.__authchainChunk && parsed.transferId) {
                    let entry = this.incomingChunks.get(parsed.transferId)
                    if (!entry) {
                        entry = { total: parsed.total, parts: new Array(parsed.total), received: 0 }
                        this.incomingChunks.set(parsed.transferId, entry)
                    }
                    if (!entry.parts[parsed.index]) {
                        entry.parts[parsed.index] = parsed.data
                        entry.received += 1
                    }
                    if (entry.received >= entry.total) {
                        this.incomingChunks.delete(parsed.transferId)
                        const fullText = entry.parts.join('')
                        let finalParsed = fullText
                        try {
                            finalParsed = JSON.parse(fullText)
                        } catch (_) {}
                        this.onDataMessage(remoteId, finalParsed, fullText)
                    }
                    return
                }
                this.onDataMessage(remoteId, parsed, event.data)
            }
            channel.onclose = () => {
                this.dataChannels.delete(remoteId)
                this.onDataChannelClose(remoteId)
            }
        }

        async _handleIncomingOffer(remoteId, sdpOffer) {
            const pc = this._createPeerConnection(remoteId)
            await pc.setRemoteDescription(new RTCSessionDescription(sdpOffer))
            const answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)

            this.ws.send(JSON.stringify({
                data: {
                    target: remoteId,
                    from: this._getSelfSignalId(),
                    answerSdp: answer
                }
            }))
        }

        _cleanupPeer(remoteId) {
            const ch = this.dataChannels.get(remoteId)
            if (ch) {
                try { ch.close() } catch (_) {}
                this.dataChannels.delete(remoteId)
            }
            const pc = this.peers.get(remoteId)
            if (pc) {
                try { pc.close() } catch (_) {}
                this.peers.delete(remoteId)
            }
        }

        disconnect() {
            for (const remoteId of Array.from(this.peers.keys())) {
                this._cleanupPeer(remoteId)
            }
            if (this.ws) {
                this.ws.close()
                this.ws = null
            }
        }
    }

    /**
     * AuthChain — SDK declarativo para Sites B (MPAs, Blogs, Plugins)
     * Carregado via <script src="https://authchainjs.github.io/sdk/authchain.js">
     */
    const AuthChain = (() => {
        function detectDefaultPortalUrl() {
            if (typeof document !== 'undefined') {
                const scripts = document.querySelectorAll('script[src]')
                for (let i = scripts.length - 1; i >= 0; i--) {
                    const src = scripts[i].getAttribute('src') || ''
                    if (src.includes('sdk/authchain.js')) {
                        try {
                            const u = new URL(src, window.location.href)
                            return u.href.replace(/\/sdk\/authchain\.js.*$/, '').replace(/\/+$/, '')
                        } catch (_) {}
                    }
                }
            }
            return 'https://authchainjs.github.io'
        }

        const state = {
            portalUrl: detectDefaultPortalUrl(),
            nodes: [],
            activeNodeUrl: null,
            scopes: ['nickname', 'avatar', 'publicEmail', 'links'],
            storageKey: 'authchain_site_session_v1',
            session: null,
            targetEl: null,
            popoverHost: null,
            popoverOpen: false,
            listeners: new Set()
        }

        function loadSession() {
            if (typeof localStorage === 'undefined') {
                return null
            }
            try {
                const raw = localStorage.getItem(state.storageKey)
                if (!raw) return null
                const parsed = JSON.parse(raw)
                if (parsed && parsed.id) {
                    state.session = parsed
                    return parsed
                }
            } catch (_) {}
            return null
        }

        function saveSession(session) {
            state.session = session
            if (typeof localStorage !== 'undefined') {
                if (session) {
                    localStorage.setItem(state.storageKey, JSON.stringify(session))
                } else {
                    localStorage.removeItem(state.storageKey)
                }
            }
            syncTargetState()
            for (const cb of state.listeners) {
                try { cb(session) } catch (_) {}
            }
        }

        function syncTargetState() {
            if (!state.targetEl) return
            state.targetEl.dataset.authchainState = state.session ? 'authenticated' : 'guest'
        }

        async function resolveHealthyNode(preferredNode) {
            const candidates = []
            if (preferredNode) candidates.push(preferredNode)
            if (state.activeNodeUrl) candidates.push(state.activeNodeUrl)
            for (const n of state.nodes) {
                if (n && !candidates.includes(n)) candidates.push(n)
            }
            if (typeof window !== 'undefined' && candidates.length === 0) {
                candidates.push(window.location.origin)
            }
            for (const rawUrl of candidates) {
                const base = String(rawUrl).replace(/\/+$/, '')
                try {
                    const res = await fetch(`${base}/health`)
                    if (res.ok) {
                        const info = await res.json()
                        if (info && info.ready) {
                            state.activeNodeUrl = base
                            return base
                        }
                    }
                } catch (_) {}
            }
            if (candidates[0]) {
                return String(candidates[0]).replace(/\/+$/, '')
            }
            throw new Error('Nenhum nó AuthChainJS configurado ou acessível')
        }

        function closePopover() {
            if (state.popoverHost) {
                state.popoverHost.remove()
                state.popoverHost = null
            }
            state.popoverOpen = false
        }

        function openPopover() {
            if (!state.targetEl || !state.session) return
            closePopover()

            const rect = state.targetEl.getBoundingClientRect()
            const host = document.createElement('div')
            host.setAttribute('data-authchain-popover', 'true')
            host.style.position = 'fixed'
            host.style.zIndex = '2147483640'
            const top = Math.min(window.innerHeight - 320, rect.bottom + 8)
            const left = Math.max(12, Math.min(window.innerWidth - 332, rect.left))
            host.style.top = `${Math.max(12, top)}px`
            host.style.left = `${left}px`

            const shadow = host.attachShadow({ mode: 'open' })
            const s = state.session
            const profile = s.profile || {}
            const nickname = profile.nickname || `Identidade ${s.id.slice(0, 8)}`
            const initials = nickname.slice(0, 2).toUpperCase()
            const links = profile.links || {}
            const linkEntries = Object.entries(links).filter(([, v]) => Boolean(v))

            shadow.innerHTML = `
              <style>
                :host { all: initial; font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif; }
                .card {
                  width: 316px; background: #ffffff; color: #0f172a;
                  border: 1px solid #e2e8f0; border-radius: 10px;
                  box-shadow: 0 12px 28px rgba(15, 23, 42, 0.14);
                  padding: 16px; box-sizing: border-box;
                }
                .top { display: flex; align-items: center; gap: 12px; padding-bottom: 12px; border-bottom: 1px solid #f1f5f9; }
                .avatar {
                  width: 44px; height: 44px; border-radius: 8px; flex-shrink: 0;
                  background: #0f172a; color: #ffffff; display: flex; align-items: center;
                  justify-content: center; font-weight: 700; font-size: 14px; overflow: hidden;
                }
                .avatar img { width: 100%; height: 100%; object-fit: cover; display: block; }
                .name { font-size: 15px; font-weight: 700; margin: 0 0 2px 0; color: #0f172a; }
                .meta { font-size: 12px; color: #64748b; font-family: ui-monospace, monospace; }
                .section { padding: 10px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; color: #334155; }
                .row { margin: 4px 0; word-break: break-word; }
                .links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 6px; }
                .links a { color: #2563eb; text-decoration: none; font-size: 12px; font-weight: 600; }
                .links a:hover { text-decoration: underline; }
                .actions { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; padding-top: 12px; }
                button {
                  cursor: pointer; border-radius: 7px; font-size: 12px; font-weight: 600;
                  padding: 8px 10px; border: 1px solid #cbd5e1; background: #ffffff; color: #0f172a;
                  font-family: inherit;
                }
                button:hover { background: #f8fafc; }
                button.primary { background: #0f172a; color: #ffffff; border-color: #0f172a; grid-column: span 2; }
                button.primary:hover { background: #1e293b; }
                button.danger { color: #b91c1c; border-color: #fecaca; }
                button.danger:hover { background: #fef2f2; }
              </style>
              <div class="card">
                <div class="top">
                  <div class="avatar" id="avatarSlot">${profile.avatar ? `<img src="${escapeHtml(profile.avatar)}" referrerpolicy="no-referrer" alt="${escapeHtml(nickname)}" />` : escapeHtml(initials)}</div>
                  <div style="min-width:0;flex:1;">
                    <p class="name">${escapeHtml(nickname)}</p>
                    <div class="meta">Bloco #${escapeHtml(s.block)} · ${escapeHtml(s.id.slice(0, 12))}...</div>
                  </div>
                </div>
                <div class="section">
                  ${profile.publicEmail ? `<div class="row">${escapeHtml(profile.publicEmail)}</div>` : ''}
                  ${profile.bio ? `<div class="row" style="color:#475569;">${escapeHtml(profile.bio)}</div>` : ''}
                  ${linkEntries.length ? `<div class="links">${linkEntries.map(([k, v]) => `<a href="${escapeHtml(v)}" target="_blank" rel="noopener noreferrer">${escapeHtml(k)}</a>`).join('')}</div>` : '<div class="row" style="color:#64748b;">Identidade verificada na blockchain</div>'}
                  ${Array.isArray(s.plugins) && s.plugins.length ? `<div class="row" style="margin-top:6px;color:#475569;">Plugins autorizados: ${s.plugins.length}</div>` : ''}
                </div>
                <div class="actions">
                  <button type="button" class="primary" id="btnOpenChat">Abrir Mensageiro P2P</button>
                  <button type="button" id="btnWallet">Carteira</button>
                  <button type="button" class="danger" id="btnLogout">Sair</button>
                </div>
              </div>
            `

            const avatarImg = shadow.querySelector('#avatarSlot img')
            if (avatarImg) {
                avatarImg.onerror = () => {
                    shadow.getElementById('avatarSlot').textContent = initials
                }
            }

            shadow.getElementById('btnOpenChat').onclick = () => {
                closePopover()
                AuthChain.openChat()
            }
            shadow.getElementById('btnWallet').onclick = () => {
                closePopover()
                window.open(`${state.portalUrl}/index.html`, 'authchain_wallet')
            }
            shadow.getElementById('btnLogout').onclick = () => {
                closePopover()
                AuthChain.logout()
            }

            document.body.appendChild(host)
            state.popoverHost = host
            state.popoverOpen = true
        }

        function openPopupHandshake({ mode, scopes, payload, reason, plugin }) {
            return new Promise(async (resolve, reject) => {
                const portalOrigin = new URL(state.portalUrl, window.location.href).origin
                const nodeHint = await resolveHealthyNode().catch(() => '')
                const query = new URLSearchParams({
                    mode,
                    origin: window.location.origin,
                    node: nodeHint
                })
                if (scopes && scopes.length) {
                    query.set('scopes', scopes.join(','))
                }
                if (reason) {
                    query.set('reason', reason)
                }

                const popup = window.open(
                    `${state.portalUrl}/auth.html?${query.toString()}`,
                    'authchain_auth_popup',
                    'width=460,height=680,resizable=yes,scrollbars=yes'
                )
                if (!popup) {
                    reject(new Error('Popup bloqueado pelo navegador. Permita popups para continuar.'))
                    return
                }

                let settled = false
                let pendingChallenge = null

                const cleanup = () => {
                    window.removeEventListener('message', onMsg)
                    clearInterval(closeTimer)
                }

                const closeTimer = setInterval(() => {
                    if (popup.closed && !settled) {
                        settled = true
                        cleanup()
                        reject(new Error('Autenticação cancelada pelo usuário'))
                    }
                }, 300)

                const onMsg = async (event) => {
                    if (event.origin !== portalOrigin || event.source !== popup) {
                        return
                    }
                    const msg = event.data
                    if (!msg || typeof msg !== 'object') {
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_POPUP_READY') {
                        if (mode === 'sign') {
                            popup.postMessage({ type: 'AUTHCHAIN_SIGN_REQUEST', payload, reason }, portalOrigin)
                        } else if (mode === 'plugin') {
                            popup.postMessage({ type: 'AUTHCHAIN_PLUGIN_REQUEST', plugin }, portalOrigin)
                        }
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_IDENTITY_READY' && mode === 'login') {
                        try {
                            const nodeUrl = await resolveHealthyNode(msg.nodeUrl)
                            const chalRes = await fetch(`${nodeUrl}/api/auth/challenge`, {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({ id: msg.id })
                            })
                            const chalData = await chalRes.json()
                            if (!chalRes.ok) {
                                throw new Error(chalData.error || 'Identidade não encontrada na blockchain')
                            }
                            pendingChallenge = { ...chalData, nodeUrl }
                            popup.postMessage({
                                type: 'AUTHCHAIN_SIGN_CHALLENGE',
                                challengeId: chalData.challengeId,
                                challenge: chalData.challenge
                            }, portalOrigin)
                        } catch (err) {
                            popup.postMessage({ type: 'AUTHCHAIN_ERROR', error: err.message }, portalOrigin)
                            if (!settled) {
                                settled = true
                                cleanup()
                                reject(err)
                            }
                        }
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_LOGIN_SIGNED' && mode === 'login') {
                        try {
                            if (!pendingChallenge) {
                                throw new Error('Desafio não inicializado')
                            }
                            const verifyRes = await fetch(`${pendingChallenge.nodeUrl}/api/auth/verify`, {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({
                                    challengeId: pendingChallenge.challengeId,
                                    signature: msg.signature
                                })
                            })
                            const verifyData = await verifyRes.json()
                            if (!verifyRes.ok || !verifyData.authenticated) {
                                throw new Error(verifyData.error || 'Falha na verificação criptográfica')
                            }

                            let verifiedProfile = {}
                            if (msg.profileText && msg.profileSignature) {
                                const validProfile = await AuthChainClient.verifyPayload(
                                    verifyData.publicKey,
                                    msg.profileText,
                                    msg.profileSignature
                                )
                                if (!validProfile) {
                                    throw new Error('Assinatura do perfil inválida')
                                }
                                const parsedProfile = JSON.parse(msg.profileText)
                                verifiedProfile = parsedProfile.profile || {}
                            }

                            const session = {
                                id: verifyData.id,
                                block: verifyData.block,
                                publicKey: verifyData.publicKey,
                                token: verifyData.token,
                                serverUrl: pendingChallenge.nodeUrl,
                                profile: verifiedProfile,
                                profileText: msg.profileText || null,
                                profileSignature: msg.profileSignature || null,
                                plugins: Array.isArray(msg.plugins) ? msg.plugins : [],
                                authenticatedAt: Date.now()
                            }
                            saveSession(session)
                            settled = true
                            cleanup()
                            try { popup.close() } catch (_) {}
                            resolve(session)
                        } catch (err) {
                            if (!settled) {
                                settled = true
                                cleanup()
                                reject(err)
                            }
                        }
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_ACTION_SIGNED' && mode === 'sign') {
                        settled = true
                        cleanup()
                        try { popup.close() } catch (_) {}
                        resolve(msg.result)
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_PLUGIN_RESULT' && mode === 'plugin') {
                        settled = true
                        cleanup()
                        try { popup.close() } catch (_) {}
                        resolve(msg.result)
                        return
                    }

                    if (msg.type === 'AUTHCHAIN_CANCELLED') {
                        if (!settled) {
                            settled = true
                            cleanup()
                            try { popup.close() } catch (_) {}
                            reject(new Error(msg.error || 'Operação cancelada'))
                        }
                    }
                }

                window.addEventListener('message', onMsg)
            })
        }

        if (typeof document !== 'undefined') {
            document.addEventListener('click', (e) => {
                if (!state.popoverOpen) return
                const insidePopover = state.popoverHost && (e.target === state.popoverHost || state.popoverHost.contains(e.target))
                const insideTarget = state.targetEl && (e.target === state.targetEl || state.targetEl.contains(e.target))
                if (!insidePopover && !insideTarget) {
                    closePopover()
                }
            })
            document.addEventListener('keydown', (e) => {
                if (e.key === 'Escape' && state.popoverOpen) {
                    closePopover()
                }
            })
        }

        return {
            init(options = {}) {
                if (options.portalUrl) {
                    state.portalUrl = String(options.portalUrl).replace(/\/+$/, '')
                }
                if (Array.isArray(options.nodes)) {
                    state.nodes = options.nodes.slice()
                } else if (options.serverUrl) {
                    state.nodes = [options.serverUrl]
                }
                if (Array.isArray(options.scopes)) {
                    state.scopes = options.scopes.slice()
                }
                if (options.storageKey) {
                    state.storageKey = String(options.storageKey)
                }
                if (typeof options.onAuthChange === 'function') {
                    state.listeners.add(options.onAuthChange)
                }

                loadSession()

                if (typeof document !== 'undefined' && options.target) {
                    const el = typeof options.target === 'string'
                        ? document.querySelector(options.target)
                        : options.target
                    // Silencioso se o elemento não existir na página
                    if (el && typeof el.addEventListener === 'function') {
                        state.targetEl = el
                        syncTargetState()
                        el.addEventListener('click', (ev) => {
                            ev.preventDefault()
                            if (state.session) {
                                if (state.popoverOpen) {
                                    closePopover()
                                } else {
                                    openPopover()
                                }
                            } else {
                                AuthChain.login().catch(() => {})
                            }
                        })
                    }
                }

                if (typeof options.onAuthChange === 'function') {
                    options.onAuthChange(state.session)
                }
                return state.session
            },

            getSession() {
                return state.session || loadSession()
            },

            onAuthChange(cb) {
                if (typeof cb === 'function') {
                    state.listeners.add(cb)
                    cb(AuthChain.getSession())
                }
                return () => state.listeners.delete(cb)
            },

            login(opts = {}) {
                const scopes = Array.isArray(opts.scopes) ? opts.scopes : state.scopes
                return openPopupHandshake({ mode: 'login', scopes })
            },

            logout() {
                closePopover()
                saveSession(null)
            },

            signAction(payload, opts = {}) {
                return openPopupHandshake({
                    mode: 'sign',
                    payload,
                    reason: opts.reason || 'Assinar ação criptográfica'
                })
            },

            requestPluginInstall(pluginDescriptor) {
                return openPopupHandshake({
                    mode: 'plugin',
                    plugin: pluginDescriptor
                })
            },

            openChat(targetId = '') {
                const query = targetId ? `?to=${encodeURIComponent(targetId)}` : ''
                return window.open(`${state.portalUrl}/chat.html${query}`, 'authchain_messenger')
            },

            openWallet() {
                return window.open(`${state.portalUrl}/index.html`, 'authchain_wallet')
            },

            async resolveNode(preferred) {
                return resolveHealthyNode(preferred)
            },

            async verifySignedData(serverUrl, { id, payload, signature }) {
                const base = (serverUrl || await resolveHealthyNode()).replace(/\/+$/, '')
                const res = await fetch(`${base}/api/keys/${encodeURIComponent(id)}`)
                if (!res.ok) {
                    return { valid: false, error: 'Chave pública não encontrada na blockchain' }
                }
                const keyData = await res.json()
                const valid = await AuthChainClient.verifyPayload(keyData.publicKey, payload, signature)
                return { valid, identity: keyData }
            }
        }
    })()

    return { AuthChainClient, AuthChain }
}))
