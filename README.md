# [AuthChainJS Signaling](https://github.com/authchainjs/signaling)

AuthChainJS Signaling is a standalone distributed server for **cryptographic identity authentication**, **WebSocket-based WebRTC signaling**, **online presence**, and **federated blockchain replication**.

The server maintains a blockchain ledger containing public identity keys and node credentials. Users register ECDSA P-256 public keys and authenticate by signing single-use cryptographic challenges. Private user keys remain client-side and are never sent to the server.

Multiple Signaling nodes can establish mutually authenticated federation connections. Connected nodes replicate ledger blocks and exchange signaling, room, and presence events, allowing users connected to different nodes to communicate through the same network.

This repository contains the server and its runtime libraries. It does not require a wallet, browser SDK, portal, or another AuthChainJS application to run.

---

## Project Overview

The server provides the infrastructure required to:

- Register public identity keys on a local blockchain ledger.
- Verify ownership of registered keys through challenge-response authentication.
- Issue short-lived authentication tokens after successful signature verification.
- Accept authenticated WebSocket connections from users.
- Relay WebRTC session descriptions and ICE candidates between users.
- Manage signaling rooms and online presence.
- Connect independent Signaling nodes through a federated network.
- Replicate blockchain blocks and exchange federated room, signaling, and presence events.
- Persist node credentials, ledger data, and federation peer configuration on the local filesystem.

The server does not create or store users' private identity keys. Client applications are responsible for generating and protecting those keys and for signing the challenges issued by the server.

## Main Features

### Cryptographic Identity

- ECDSA using the P-256 curve.
- Public-key registration with proof of ownership.
- Registration challenges with configurable Proof-of-Work difficulty.
- Single-use authentication challenges.
- Signature verification against public keys stored in the ledger.
- Short-lived JWT issuance after successful authentication. The token carries the public key coordinates `x` and `y` as claims, and identity is always resolved from them.
- A user's identity is the pair of P-256 public key coordinates `x` and `y`. It never depends on a block hash, block index, or chain position, so it stays the same across block re-mining and chain reorganizations. Coordinates are case-sensitive Base64URL and are never lowercased.

### Blockchain Ledger

- Local append-only identity ledger.
- Fixed-format block validation and hash chaining.
- Persistent block storage.
- Identity lookup by public key coordinates `x` and `y`. Block indexes remain available as chain metadata, not as identities.
- Each X/Y pair is accepted only once in the whole chain, including chains received from federated nodes.
- Block replication between federated nodes.

### WebSocket Signaling

- Authenticated user connections.
- WebRTC offer, answer, and ICE candidate relay.
- Room creation and removal.
- Direct call invitation, acceptance, and rejection signaling.
- Connection heartbeat and authentication timeout.
- Origin restrictions and connection-level controls.

### Federation

- Multiple independent Signaling nodes.
- Mutual cryptographic authentication between nodes.
- Administrative peer authorization records and management endpoints (not required for federation admission).
- Ledger synchronization and block propagation.
- Federated room discovery and signaling relay.
- Presence propagation across connected nodes.
- Persisted peer configuration and automatic reconnection.

### Presence

- Explicit user opt-in to announce online status.
- Individual and bulk presence queries.
- Local presence updates.
- Federated presence propagation.

## Architecture

The server is organized around a small HTTP and WebSocket entry point and independent internal libraries.

[![Architecture diagram of authchainjs/signaling](https://gitdiagram.com/authchainjs/signaling/diagram.png)](https://gitdiagram.com/authchainjs/signaling?utm_source=readme&utm_medium=picture)

| Component | Responsibility |
| --- | --- |
| `index.js` | HTTP API, WebSocket server, user signaling, presence, and federation orchestration. |
| `lib/authchallenge/` | Public-key registration, Proof-of-Work validation, challenge issuance, and signature verification. |
| `lib/blockchain/` | Blockchain construction, block validation, indexing, and ledger operations. |
| `lib/blockstore/` | Persistent block storage and ledger file management. |
| `lib/connectionguard/` | WebSocket origin checks, peer connection admission, and IP blocking. |
| `lib/credential/` | Node cryptographic identity, encrypted private credential storage, and initialization. |
| `lib/federation/` | Peer management, mutual authentication, delta/chunked ledger replication, and federated events. |
| `lib/logger/` | Structured JSON logger with configurable `LOG_LEVEL`. |
| `lib/server/` | Modular HTTP API router and WebSocket signaling coordinator. |
| `lib/sha256/` | SHA-256 hashing utilities. |
| `lib/store/` | JSON-backed local persistence. |
| `lib/tokenaccess/` | Temporary single-use WebSocket access-token handling. |
| `lib/utils/` | Shared utility functions. |
| `lib/webcrypto/` | Cryptographic operations based on Node.js Web Crypto capabilities. |

The HTTP and WebSocket server uses the `ws` package. The runtime is implemented in Node.js and does not require a native Node WebRTC peer-connection package: WebRTC negotiation is relayed between connected clients.

## Requirements

- **Node.js:** version 20 or later.
- **npm:** installed with Node.js.
- **Persistent filesystem:** required for the ledger, node credentials, and federation configuration.
- **Network access:** HTTP and WebSocket connectivity; peer-to-peer media/data connectivity is negotiated by the connected clients.
- **Production deployment:** a public HTTPS/WSS endpoint and persistent storage.

The server uses the local filesystem for persistent state. A deployment environment with an ephemeral filesystem can lose its ledger, node credentials, and saved peer configuration when the instance is replaced or restarted.

## Installation and Startup

Clone the repository:

```bash
git clone https://github.com/authchainjs/signaling.git
cd signaling
```

Install the dependencies:

```bash
npm install
```

Start the server:

```bash
npm start
```

The default listener is:

```text
http://0.0.0.0:3000
```

The server exposes its health information at `/` and `/health`. The WebSocket endpoint is available at `/signaling`.

Both health routes return the same JSON status object. Its current fields are:

```json
{
    "status": "ok",
    "service": "authchainjs-signaling",
    "version": "0.1.0",
    "ready": true,
    "nodeId": "node-public-key-identifier",
    "chainBlockId": "node-identity-block-id",
    "blockLength": 1,
    "lastBlockHash": "latest-block-hash-or-null",
    "peersConnected": 0,
    "roomsCount": 0,
    "websocketPath": "/signaling"
}
```

`nodeId` is the stable node identifier derived from the node's P-256 public key. `chainBlockId` is the hash of the ledger block containing that node public key. Both are `null` until credential initialization completes. `blockLength` is the number of stored ledger blocks, excluding the genesis block. `lastBlockHash` is the hash at the current end of the local ledger. `peersConnected` counts authenticated inbound and outbound federation connections. `roomsCount` is the number of active local and federated signaling rooms. `ready` indicates that credential and ledger initialization has completed; `status`, `service`, and `version` identify the service response, and `websocketPath` identifies the WebSocket endpoint.

For local development, the equivalent command is:

```bash
npm run dev
```

## Configuration

Configuration is provided through environment variables. A `.env` file can be used because the server loads environment variables with `dotenv`.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP server port. |
| `HOST` | `0.0.0.0` | Network interface used by the HTTP server. |
| `DATA_DIR` | `./data` | Root directory for the blockchain ledger and security files. |
| `NODE_ENV` | — | Set to `production` to enable production federation requirements. |
| `PUBLIC_URL` | — | Public WebSocket URL advertised by this node, including the `/signaling` path when used by federation peers. |
| `ALLOW_ORIGIN` | unrestricted | Comma-separated list of allowed browser origins. |
| `TRUST_PROXY` | `false` | Trust `X-Forwarded-For` and `X-Real-IP` headers when behind a trusted reverse proxy. |
| `TOKEN_SECRET` | generated at startup | Secret used for temporary WebSocket access tokens and authentication JWTs. Set a stable secret when tokens must remain verifiable across restarts. |
| `ADMIN_TOKEN` | — | Bearer token required by administrative peer-management endpoints. |
| `WS_MAX_PAYLOAD` | `2097152` | Maximum WebSocket message payload in bytes. |
| `HANDSHAKE_TIMEOUT_MS` | `15000` | WebSocket authentication and peer-handshake timeout in milliseconds. |
| `REGISTER_POW_DIFFICULTY` | `4` | Registration Proof-of-Work difficulty. The effective value is limited to the range 0–8. |
| `REGISTER_RATE_LIMIT` | `30` | Registration request limit per IP within a rolling minute. |
| `FINGERPRINT` | required | Exactly 64 hexadecimal characters (32 bytes). Used as the deterministic seed for the node's ECDSA P-256 key pair. It must remain unchanged to reproduce the same node identity. |
| `CREDENTIAL_SECRET` | required | Exactly 64 hexadecimal characters (32 bytes). Independently encrypts the node's private credential material at rest. It is not derived from or interchangeable with `FINGERPRINT`. |
| `BACKBONES` | — | Comma-separated WebSocket URLs of federation nodes to connect to. |
| `ALLOWED_PEER_IDS` | — | Comma-separated node identity IDs exposed by the administrative peer-authorization registry. This list does not gate federation admission. |
| `REQUIRE_TLS_PEERS` | `false` outside production | Require secure WebSocket URLs for federation peers. Production always requires TLS. |
| `ALLOW_PRIVATE_PEERS` | `true` outside production | Allow private-network federation targets. Production disables private peers. |
| `ALLOW_PEER_DISCOVERY` | `true` outside production | Allow absorbing and dialing newly discovered federation peer URLs automatically. |
| `LOG_LEVEL` | `info` | Structured JSON log level (`debug`, `info`, `warn`, `error`, `silent`). |
| `JWT_TTL` | `1h` | Lifetime for issued authentication JWTs (`jsonwebtoken` duration string). |
| `HTTP_RATE_LIMIT` | `120` | Maximum HTTP requests per IP per minute on `/api/chain` and `/api/auth/*`. |
| `MAX_WS_CONNECTIONS` | `2000` | Maximum concurrent WebSocket connections before returning `503`. |
| `USER_MSG_RATE_LIMIT` | `200` | Maximum authenticated user WebSocket messages per 10-second window. |

### Production configuration

At minimum, provide the two required 32-byte hexadecimal values and configure the public endpoint when the node must advertise an address to other nodes:

```env
NODE_ENV=production
PORT=3000
HOST=0.0.0.0
FINGERPRINT=64-character-hexadecimal-value
CREDENTIAL_SECRET=a-different-64-character-hexadecimal-value
PUBLIC_URL=wss://signaling.example.com/signaling
TOKEN_SECRET=replace-with-a-long-random-secret
ADMIN_TOKEN=replace-with-an-administrative-token
ALLOW_ORIGIN=https://your-application.example.com
BACKBONES=wss://another-node.example.com/signaling
```

The example values are placeholders, not usable secrets. Generate independent random values for `FINGERPRINT` and `CREDENTIAL_SECRET`, keep them stable for the lifetime of the node, and do not commit them to source control. Each node in a federation must have its own pair of values.

In production, federation requires secure WebSocket transport and disallows private peer addresses. Federation admission is based on the mutual cryptographic handshake; a pre-approved node ID is not required.

## Persistent Data

`DATA_DIR` selects the root directory for runtime data. Its default is `./data`. The server creates the required subdirectories when needed.

| Path relative to `DATA_DIR` | Contents |
| --- | --- |
| `files/ledger/` | Blockchain ledger blocks. |
| `security/credential.json` | Encrypted node credential material and node identity metadata. |
| `security/peers.json` | Persisted federation peer URLs. |
| `security/authorized-peers.json` | Persisted administrative peer-authorization records. These records do not gate federation admission. |

The configured data directory must be writable. Use persistent storage when the node is expected to retain its ledger, credentials, and saved peer configuration across restarts or instance replacement. If the directory is ephemeral or is discarded, the node can lose its local ledger and stored state.

Back up the ledger and security directory together. The encrypted private credentials can only be recovered with the same `CREDENTIAL_SECRET`. The same `FINGERPRINT` is also required to derive and verify the node's deterministic ECDSA key pair. Losing or changing either value can prevent the stored credentials from being used.

## HTTP API

All endpoints return JSON. The server responds to CORS preflight requests with `OPTIONS`.

### Health and ledger

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Server health and node status. |
| `GET` | `/health` | Same health response as the root endpoint. |
| `GET` | `/api/chain` | Ledger length, hashes, and parsed blocks. Supports pagination via `?from=1&limit=100` (`limit` 1–1000). |

### Identity registration and authentication

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET`, `POST` | `/api/keys/challenge` | Issue a registration challenge containing a salt, difficulty, and expiration. |
| `POST` | `/api/keys` | Register a public ECDSA P-256 key after Proof-of-Work and ownership-signature validation. |
| `GET` | `/api/keys/:x.:y` | Look up a registered identity by its public key coordinates X and Y. Also accepts a block index for chain metadata. |
| `POST` | `/api/auth/challenge` | Issue a single-use authentication challenge for a registered identity. |
| `POST` | `/api/auth/verify` | Verify the challenge signature and return the authentication result and JWT. |
| `POST` | `/api/auth/ws-token` | Exchange a Bearer JWT for a short-lived single-use WebSocket upgrade ticket. |
| `POST` | `/api/auth/logout` | Revoke the active Bearer JWT (`jti`) until its expiration. |

The registration endpoint accepts public key coordinates as `x` and `y`, or as `publicKey.x` and `publicKey.y`. The registration request also requires `challengeId`, `nonce`, and `signature`.

The authentication challenge request identifies the registered identity using the lookup fields supported by the challenge manager. The verification request contains `challengeId` and `signature`.

### Federation peer management

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/peers` | Return the local node's federation configuration, ledger summary, authorized-peer registry, and inbound/outbound peer connection status. |
| `POST` | `/api/peers` | Validate and initiate a connection to a federation peer. |
| `POST` | `/api/peers/authorize` | Authorize one or more peer node IDs. |
| `POST` | `/api/peers/revoke` | Revoke authorization for a peer node ID. |
| `DELETE` | `/api/peers/authorize` | Revoke authorization for a peer node ID. |

Peer authorization, revocation, and dynamic peer connection require the HTTP header:

```http
Authorization: Bearer ADMIN_TOKEN
```

The authorization request accepts either `nodeId` or an array of `nodeIds`. Revocation accepts `nodeId`. Dynamic connection accepts a peer WebSocket `url`.

The `GET /api/peers` response contains:

- `selfNodeId`, `selfChainId`, and `selfUrl`: this node's identifier, credential block hash, and advertised WebSocket URL.
- `requireTlsPeers`, `allowPrivatePeers`, and `requirePeerAuthorization`: the active federation policy flags.
- `authorizedPeers`: the administrative authorization registry; it does not control federation admission.
- `knownBackbones`: configured or persisted peer URLs.
- `chainLength` and `lastBlockHash`: this node's current ledger summary.
- `outbound` and `inbound`: arrays of outgoing and incoming peer connections. Each entry reports `url`, `nodeId`, `connected`, `authenticated`, and the peer's last reported `chainLength`. An inbound `url` can be `null` when the remote node has not announced a public URL.

### Rooms and presence

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/rooms` | List active local and federated signaling rooms. |
| `GET` | `/api/presence/:x.:y` | Check the announced online status of one identity, identified by its X and Y coordinates. |
| `POST` | `/api/presence` | Check the announced online status of multiple identities, each identified by its X and Y coordinates. |

The bulk presence endpoint accepts a JSON body containing an `ids` array.

## WebSocket Protocol

The WebSocket endpoint is:

```text
ws://HOST:PORT/signaling
```

Use `wss://` when connecting through a TLS-enabled production endpoint.

The server authenticates user sockets through the same blockchain-backed challenge-response mechanism exposed by the HTTP API, or directly on upgrade using `Authorization: Bearer <jwt>`, `Sec-WebSocket-Protocol: bearer, <jwt>`, or a single-use ticket from `POST /api/auth/ws-token`. When using challenge/verify over WebSocket, a client must register or identify its public key, request an authentication challenge, sign the challenge with its private key, and submit the signature for verification before sending user signaling messages.

### Client authentication actions

| Action | Purpose |
| --- | --- |
| `registerChallenge` | Request a one-time registration challenge. |
| `registerKey` | Submit public key coordinates, proof-of-work nonce, challenge ID, and ownership signature. |
| `challenge` | Request an authentication challenge for a registered identity. |
| `verify` | Submit the signature for the issued authentication challenge. |
| `setPresence` | Enable or disable public online presence for the authenticated identity. |
| `checkPresence` | Request a presence snapshot for a list of identity IDs. |

Responses use corresponding action names such as `registerChallengeIssued`, `registerKeyResult`, `challengeIssued`, `verifyResult`, `presenceAck`, and `presenceSnapshot`. Errors are returned through action-specific error responses.

### Signaling messages

Authenticated user sockets can exchange signaling payloads containing:

- `sdpOffer` — WebRTC session offer.
- `answerSdp` — WebRTC session answer.
- `candidate` — ICE candidate.
- `callRequest` — direct call invitation.
- `callAccept` — direct call acceptance.
- `callReject` — direct call rejection.
- `createOffer` — announce a signaling room.

Direct signaling messages include a `target` identity. The server derives the sender identity from the authenticated socket rather than trusting a client-supplied sender ID. Messages are delivered locally or forwarded through the federation network when the destination belongs to another node.

The server relays WebRTC negotiation data; the peer-to-peer connection itself is established by the clients.

## Federation

A node can establish federation connections through the comma-separated `BACKBONES` environment variable or the administrative `POST /api/peers` endpoint. Configured and saved peer URLs are loaded at startup. Outbound connections are retried automatically after disconnection. `PUBLIC_URL` supplies the node's advertised WebSocket URL when it is publicly reachable.

Federation uses the `authchainjs-peer-v1` protocol. Nodes authenticate each other using ECDSA P-256 challenge-response signatures. The peer's node identifier is checked against its public key. A successful cryptographic handshake is sufficient for federation admission; the administrative authorized-peer registry and `ALLOWED_PEER_IDS` do not gate admission.

### Peer discovery

`ALLOW_PEER_DISCOVERY` controls whether a node accepts and dials peer URLs announced by other authenticated peers. It defaults to enabled outside production and disabled in production. Explicitly configured `BACKBONES` remain the way to seed known federation connections. Peer URLs are validated before use. Production federation requires secure WebSocket transport and rejects private-network peer addresses.

### Ledger synchronization

During the authenticated handshake, peers exchange their ledger length and last-block hash. The federation manager uses this information to determine whether synchronization should be requested. Ledger replication supports complete, chunked transfers and incremental synchronization; received blocks are validated against the ledger rules before being accepted. New locally registered identity blocks are broadcast to authenticated peers.

When a valid incoming chain replaces the local chain, the node rebuilds its ledger indexes. The credential manager then checks that the local node's public key is present and registers it again if it is absent. Synchronization depends on an authenticated peer being reachable; this protocol description does not imply that a node can recover data while all peers are unavailable.

### Federated events

Federation also relays:

- Signaling room creation and removal.
- WebRTC signaling payloads addressed to users on another node.
- Announced user presence changes.

## Security Model

The server applies several controls at different layers:

- Public identity registration requires proof-of-work and proof of private-key ownership.
- Authentication challenges are single-use and expire.
- User authentication signatures are verified against public keys in the blockchain.
- Private identity keys are not transmitted to the server.
- Node private credentials are encrypted before being persisted.
- Startup requires valid `FINGERPRINT` and `CREDENTIAL_SECRET` values. The former seeds the node's deterministic ECDSA key pair; the latter encrypts private credential material at rest.
- Administrative peer-management routes require a bearer token.
- WebSocket connections can be restricted by origin.
- Unauthenticated sockets are subject to handshake timeouts and connection controls.
- Federation peers use mutual cryptographic authentication. A pre-approved node ID is not required for admission.
- Production federation requires TLS and rejects private peer addresses.
- WebSocket message size and registration request rates are configurable.

Deploy the server behind a correctly configured HTTPS/WSS reverse proxy when TLS is terminated outside the Node.js process. Set `TRUST_PROXY=true` only when the server is behind a trusted proxy that overwrites forwarding headers.

## Development and Validation

Check JavaScript syntax across the server and runtime libraries:

```bash
npm run check
```

Run the automated test suite:

```bash
npm test
```

Start the development server:

```bash
npm run dev
```

The repository's runtime entry point is `index.js`. The `check` script validates JavaScript syntax across the server and library source files, and `npm test` executes the unit and integration suite in `test/suite.test.js`.

## Project Structure

```text
signaling/
├── index.js
├── package.json
├── LICENSE
├── README.md
├── lib/
│   ├── authchallenge/
│   ├── blockchain/
│   ├── blockstore/
│   ├── connectionguard/
│   ├── credential/
│   ├── federation/
│   ├── sha256/
│   ├── store/
│   ├── tokenaccess/
│   ├── utils/
│   ├── webcrypto/
│   └── index.js
└── .gitignore
```

Runtime data directories such as `data/files/` and `data/security/` are created as needed and are not source-code directories.

## License

MIT License

Copyright (c) 2018 - 2026 Lauro Moraes [[AKA Subversivo58]](https://github.com/subversivo58)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
