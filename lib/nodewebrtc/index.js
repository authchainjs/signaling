/**
 * @copyright Copyright (c) 2018 Lauro Moraes - [https://github.com/subversivo58]
 * @license The MIT License (MIT)             - [https://github.com/authchainjs/signaling/blob/master/LICENSE]
 * @version 0.1.0 [development stage]         - [https://github.com/authchainjs/signaling/blob/master/VERSIONING.md]
 */

const EventEmitter = require('node:events')
const UTILS = require('../utils/')

let WebRTC = null
try {
    WebRTC = require('@roamhq/wrtc')
} catch (_) {
    try {
        WebRTC = require('wrtc')
    } catch (__) {
        WebRTC = null
    }
}

const TextSender = {
    send(config) {
        let initialText = config.text
        const packetSize = 13000
        let textToTransfer = ''
        let isobject = false

        if (typeof initialText !== 'string') {
            isobject = true
            initialText = JSON.stringify(initialText)
        }

        const uuid = UTILS.uuid(true)
        const sendingTime = Date.now()

        const sendText = (textMessage, text) => {
            const data = {
                type: 'text',
                uuid: uuid,
                sendingTime: sendingTime
            }

            if (textMessage) {
                text = textMessage
                data.packets = parseInt(text.length / packetSize, 10)
            }

            if (text.length > packetSize) {
                data.message = text.slice(0, packetSize)
            } else {
                data.message = text
                data.last = true
                data.isobject = isobject
            }

            config.channel.send(JSON.stringify(data))

            textToTransfer = text.slice(data.message.length)
            if (textToTransfer.length) {
                setTimeout(() => {
                    sendText(null, textToTransfer)
                }, 100)
            }
        }
        sendText(initialText)
    }
}

const TextReceiver = function () {
    const content = {}
    return {
        receive(data, onmessage, userid) {
            const uuid = data.uuid
            if (!content[uuid]) {
                content[uuid] = []
            }

            content[uuid].push(data.message)
            if (data.last) {
                let message = content[uuid].join('')
                if (data.isobject) {
                    message = JSON.parse(message)
                }

                const receivingTime = Date.now()
                const latency = receivingTime - data.sendingTime
                onmessage(message, userid, latency)

                delete content[uuid]
            }
        }
    }
}

const Message = new TextReceiver()

class NodeWebRTC extends EventEmitter {
    constructor(credential, fingerprint, configuration) {
        super()
        this.credential = credential
        this.fingerprint = fingerprint
        this.iceServers = configuration.iceServers
        this.constraints = configuration.constraints
        this.peers = {}
        this.channels = {}
        this.sdps = {}
        this.ices = {}
    }

    createOffer(roomToken, remote, sdpreturn, icereturn) {
        if (!WebRTC || !WebRTC.RTCPeerConnection) {
            throw new Error('WebRTC native module (@roamhq/wrtc) is not available in this environment')
        }

        this.ices[remote] = 1

        this.peers[remote] = new WebRTC.RTCPeerConnection({
            iceServers: this.iceServers
        })

        this.peers[remote].onicecandidate = event => {
            if (!event.candidate) {
                return
            } else if (this.ices[remote] === 2) {
                icereturn(event.candidate)
            } else {
                this.ices[remote] += 1
            }
        }

        this.peers[remote].ondatachannel = event => {
            event.channel.binaryType = 'arraybuffer'
            this.emit('ondatachannel', message => {
                TextSender.send({
                    text: message,
                    channel: event.channel
                })
            })
        }

        this.channels[remote] = this.peers[remote].createDataChannel(JSON.stringify({
            channel: roomToken,
            userid: remote,
            mode: 'server',
            credential: this.credential,
            fingerprint: this.fingerprint,
            avatar: '🤖'
        }), {})

        this.channels[remote].onopen = () => {}
        this.channels[remote].onclose = () => {}
        this.channels[remote].onmessage = event => {
            try {
                const data = JSON.parse(event.data)
                if (data.type === 'text') {
                    Message.receive(data, message => {
                        this.emit('onmessage', message)
                    }, remote)
                } else {
                    throw new Error('Invalid data "type" ... only standard "text"')
                }
            } catch (e) {
                this.emit('error', e)
            }
        }
        this.channels[remote].onerror = event => {
            this.emit('error', event)
        }

        const offerOptions = (this.constraints && this.constraints.mandatory)
            ? {
                offerToReceiveAudio: Boolean(this.constraints.mandatory.OfferToReceiveAudio),
                offerToReceiveVideo: Boolean(this.constraints.mandatory.OfferToReceiveVideo),
                iceRestart: Boolean(this.constraints.mandatory.iceRestart)
            }
            : {}

        this.peers[remote].createOffer(offerOptions).then(sdp => {
            this.sdps[remote] = sdp
            return this.peers[remote].setLocalDescription(sdp)
        }).then(() => {
            sdpreturn(this.sdps[remote])
        }).catch(err => {
            this.emit('error', err)
        })
    }

    addAnswerSdp(remote, sdp) {
        if (this.peers[remote]) {
            return this.peers[remote].setRemoteDescription(sdp)
        }
        return Promise.resolve()
    }

    addIceCandidate(remote, icecandidate) {
        if (this.peers[remote] && WebRTC && WebRTC.RTCIceCandidate) {
            return this.peers[remote].addIceCandidate(new WebRTC.RTCIceCandidate(icecandidate))
        }
        return Promise.resolve()
    }

    getSdp(remote) {
        return this.sdps[remote]
    }

    clearOffer(remote) {
        if (this.channels[remote]) {
            this.channels[remote].close()
            this.channels[remote] = null
            delete this.channels[remote]
        }
        if (this.peers[remote]) {
            this.peers[remote].close()
            this.peers[remote] = null
            delete this.peers[remote]
        }
        if (this.sdps[remote]) {
            this.sdps[remote] = null
            delete this.sdps[remote]
        }
        if (this.ices[remote]) {
            this.ices[remote] = null
            delete this.ices[remote]
        }
    }
}

module.exports = NodeWebRTC
