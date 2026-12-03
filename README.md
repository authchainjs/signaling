# AuthChainJS Signaling

AuthChainJS Signaling is a distributed server for **blockchain-based cryptographic authentication**, **WebSocket signaling**, and **peer-to-peer communication through WebRTC (`RTCDataChannel`)**.

Each user generates their own cryptographic key pair (**ECDSA P-256**) in the browser. Only the public key coordinates (`x`, `y`) are registered on the blockchain. Authentication is performed through single-use cryptographic challenges signed with the user's private key. Private keys are never transmitted to the server, and traditional passwords are not required by the authentication protocol.

Multiple signaling servers can connect through a distributed federation network, allowing blockchain replication and WebRTC signaling between users connected to different nodes.

---

## 1. Requirements and Installation

### Requirements

- **Node.js:** `>= 20.0.0` (tested with Node.js 22).
- Persistent local filesystem storage.
- Network access for HTTP, WebSocket, and peer-to-peer communication.

### Installation

Clone the repository and install its dependencies:

```bash
git clone https://github.com/authchainjs/signaling.git
cd signaling
npm install