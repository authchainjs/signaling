/**
 * AuthChainJS Browser Client SDK
 * - ECDSA P-256 Key Generation & PBKDF2+Salt Encrypted Storage (WebCrypto)
 * - Client-Side Proof-of-Work + Ownership Proof for Anti-Spam Ledger Registration
 * - End-to-End Encryption (ECDH P-256 + AES-256-GCM + ECDSA)
 * - Challenge-Response Auth, Presence, Direct Call Handshake & WebRTC DataChannel P2P
 * @license The MIT License (MIT)
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory()
    } else {
        root.AuthChainClient = factory()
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
            return { signingKey, privateKeyJwk, x: privateKeyJwk.x, y: privateKeyJwk.y }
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

        static async deriveSharedAesKey(myPrivateKeyJwk, peerPublicXY) {
            const crypto = getCrypto()
            const myEcdhPriv = await crypto.subtle.importKey(
                'jwk',
                { kty: 'EC', crv: 'P-256', x: myPrivateKeyJwk.x, y: myPrivateKeyJwk.y, d: myPrivateKeyJwk.d },
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                ['deriveKey']
            )
            const peerEcdhPub = await crypto.subtle.importKey(
                'jwk',
                { kty: 'EC', crv: 'P-256', x: peerPublicXY.x, y: peerPublicXY.y },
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
            return { alg: 'ECDH-P256-AES256GCM+ECDSA', iv: ivB64, ciphertext: cipherB64, signature }
        }

        static async decryptE2EE({ myPrivateKeyJwk, peerPublicKey, envelope, asBytes = false }) {
            const authentic = await AuthChainClient.verifyPayload(
                peerPublicKey,
                `${envelope.iv}.${envelope.ciphertext}`,
                envelope.signature
            )
            if (!authentic) {
                throw new Error('Assinatura E2EE inválida')
            }
            const crypto = getCrypto()
            const aesKey = await AuthChainClient.deriveSharedAesKey(myPrivateKeyJwk, peerPublicKey)
            const plainBuf = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: base64UrlToUint8Array(envelope.iv) },
                aesKey,
                base64UrlToUint8Array(envelope.ciphertext)
            )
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

            return { nonce, hash, attempts: nonce + 1, signature }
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
            return { ...data, powAttempts: proof.attempts, powDifficulty: regChallenge.difficulty }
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
                body: JSON.stringify({ challengeId: challengeData.challengeId, signature })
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
            if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(JSON.stringify({ action: 'setPresence', announce: Boolean(announce) }))
            }
        }

        checkPresence(ids) {
            if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(JSON.stringify({ action: 'checkPresence', ids: Array.isArray(ids) ? ids : [] }))
            }
        }

        sendCallRequest(targetId, payload = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            this.ws.send(JSON.stringify({
                data: { target: targetId, from: this._getSelfSignalId(), callRequest: { ...payload, at: Date.now() } }
            }))
        }

        acceptCall(targetId, payload = {}) {
            if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
                throw new Error('WebSocket nao esta conectado')
            }
            this.ws.send(JSON.stringify({
                data: { target: targetId, from: this._getSelfSignalId(), callAccept: { ...payload, at: Date.now() } }
            }))
        }

        rejectCall(targetId, reason = 'rejected') {
            if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(JSON.stringify({
                    data: { target: targetId, from: this._getSelfSignalId(), callReject: { reason, at: Date.now() } }
                }))
            }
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
                data: { target: targetId, from: this._getSelfSignalId(), sdpOffer: offer }
            }))
            return channel
        }

        sendData(targetId, payload) {
            const channel = this.dataChannels.get(targetId)
            if (!channel || channel.readyState !== 'open') {
                throw new Error(`DataChannel com ${targetId} nao esta aberto`)
            }
            const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload)
            channel.send(serialized)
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
                        data: { target: remoteId, from: this._getSelfSignalId(), candidate: event.candidate }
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
                } catch (_) {}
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
                data: { target: remoteId, from: this._getSelfSignalId(), answerSdp: answer }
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

    return AuthChainClient
}))
