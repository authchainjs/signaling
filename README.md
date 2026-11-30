# AuthChainJS Signaling

Servidor distribuído de **autenticação criptográfica baseada em blockchain**, **sinalização WebSocket** e **comunicação P2P via WebRTC (`RTCDataChannel`)**.

Cada usuário gera seu próprio par de chaves criptográficas (**ECDSA P-256**) no navegador e registra apenas as coordenadas públicas `(x, y)` no livro-razão (blockchain). Para provar identidade ou fazer login, um desafio criptográfico único é gerado e o usuário o assina com sua chave privada — sem nunca enviar a chave privada ou usar senhas tradicionais. Múltiplos servidores podem ser conectados entre si em malha distribuída para replicar o ledger e retransmitir sinais WebRTC entre usuários de nós diferentes.

---

## 1. Requisitos e Instalação

- **Node.js**: `>= 20.0.0` (testado para Node 22)
- Instalar dependências:

```bash
npm install
```

- Iniciar um servidor:

```bash
npm start
```

---

## 2. Variáveis de Ambiente

Copie `.env.example` para `.env` (ou passe via linha de comando):

| Variável | Padrão | Descrição |
|---|---|---|
| `PORT` | `3000` | Porta HTTP e WebSocket (`/signaling`). |
| `HOST` | `0.0.0.0` | Interface de rede para escuta. |
| `ALLOW_ORIGIN` | *(vazio)* | Origens permitidas separadas por vírgula (ex.: `https://app.com,http://localhost:5173`). Vazio permite qualquer origem. |
| `TOKEN_SECRET` | `secret` | Segredo usado para assinar JWTs de sessão e handshake. |
| `FINGERPRINT` | *(aleatório)* | Semente hexadecimal opcional (32 chars) para derivar a chave `AES-GCM` do nó na primeira execução. |
| `PUBLIC_URL` | *(vazio)* | URL WebSocket pública anunciada por este nó para outros servidores (ex.: `ws://localhost:3000/signaling`). |
| `BACKBONES` | *(vazio)* | Lista separada por vírgula de URLs WebSocket de outros servidores para replicar o ledger e retransmitir sinais. |
| `REGISTER_POW_DIFFICULTY` | `4` | Quantidade de zeros hexadecimais iniciais exigidos no Proof-of-Work do navegador para registrar chaves no ledger. |
| `REGISTER_RATE_LIMIT` | `30` | Limite máximo de requisições de registro por minuto por IP. |

---

## 3. Como Funciona a Arquitetura

### 3.1. O Ledger / Blockchain (Blocos de 258 bytes)
- O `GenesisBlock` atua como âncora inicial fixa (`index = 0000000000000`).
- Cada registro no ledger armazena um bloco fixo de **258 bytes** em `./files/ledger/ledger-*.db`:
  - `13` chars: índice (`0000000000001`, ...)
  - `64` chars: `previousHash`
  - `43` chars: coordenada pública `x` (ECDSA P-256 JWK Base64URL)
  - `43` chars: coordenada pública `y` (ECDSA P-256 JWK Base64URL)
  - `24` chars: `timestamp` ISO
  - `2` chars: nível de dificuldade Proof-of-Work (`02`)
  - `5` chars: `nonce` minerado
  - `64` chars: `hash` SHA-256 do bloco (`id` da identidade)

### 3.2. Proteção Local (PBKDF2 + Salt), Anti-Spam (PoW) e Autenticação por Desafio
1. O navegador gera um par de chaves **ECDSA P-256** via `crypto.subtle` (opcionalmente protegendo a chave privada com **`PBKDF2` + `Salt` + alto número de iterações** e `AES-GCM`).
2. Para registrar `(x, y)` na blockchain, o navegador pede um `salt` único em `GET /api/keys/challenge`, resolve o **Proof-of-Work** (`SHA-256(salt:x:y:nonce)` começando com `N` zeros) e assina `${salt}:${x}:${y}:${nonce}` com sua chave privada, provando posse e pagando custo computacional real anti-spam.
3. O servidor valida o PoW e a assinatura em `POST /api/keys` (ou WebSocket `registerKey`), minera o bloco e replica para os servidores pares.
4. Para autenticar posteriormente, um desafio único é emitido (`POST /api/auth/challenge` ou WebSocket `challenge`), assinado pela chave privada do navegador e verificado contra a chave pública armazenada no ledger (`POST /api/auth/verify` ou WebSocket `verify`).

### 3.3. Rede Distribuída (Servidor ↔ Servidor)
Quando dois ou mais servidores se conectam via `BACKBONES` (ou `POST /api/peers`):
1. **Descoberta e Persistência**: No handshake (`peerHello` / `peerWelcome`), eles trocam suas listas de `PUBLIC_URL` conhecidas, salvam em `./security/peers.json` e anunciam novos nós (`peerAnnounce`) aos demais servidores conectados.
2. **Replicação da Blockchain**: Se um servidor possuir uma cadeia válida mais longa (regra de consenso em `checkChain` / `replaceChain`), os demais sincronizam o ledger e mantêm suas próprias chaves registradas. Novos blocos minerados são propagados em tempo real (`peerNewBlock`).
3. **Sinalização WebRTC entre Servidores**: Salas (`createOffer`) e sinais (`sdpOffer`, `answerSdp`, `candidate`, `userLeft`) são retransmitidos pela malha entre servidores, permitindo conexão P2P entre usuários ligados a servidores diferentes.

#### Exemplo: Ligando 2 servidores distintos em rede
Em dois diretórios separados (ou containers/máquinas diferentes):

```bash
# Nó 1
PORT=3000 PUBLIC_URL=ws://localhost:3000/signaling npm start

# Nó 2 (conecta no Nó 1 e replica o ledger)
PORT=3001 PUBLIC_URL=ws://localhost:3001/signaling BACKBONES=ws://localhost:3000/signaling npm start
```

---

## 4. API HTTP (REST)

| Método | Rota | Descrição |
|---|---|---|
| `GET` | `/` ou `/health` | Status do nó, `nodeId`, altura da blockchain e peers conectados. |
| `GET` | `/demo` | Página HTML interativa para testar geração de chaves, blockchain, desafio e WebRTC P2P no navegador. |
| `GET` | `/authchain-client.js` | Biblioteca JavaScript pronta para uso no navegador (`AuthChainClient`). |
| `GET` | `/api/chain` | Lista todos os blocos do ledger replicado. |
| `GET` | `/api/keys/challenge` | Emite `challengeId`, `salt` e `difficulty` para o Proof-of-Work anti-spam de registro. |
| `GET` | `/api/keys/:idOrIndex` | Consulta uma chave pública pelo hash `id` (64 chars) ou índice do bloco. |
| `POST` | `/api/keys` | Valida PoW + assinatura de posse (`{ x, y, challengeId, nonce, signature }`), minera e replica o bloco. |
| `POST` | `/api/auth/challenge` | Gera desafio único para `{ id }`, `{ block }` ou `{ x, y }`. |
| `POST` | `/api/auth/verify` | Verifica `{ challengeId, signature }` contra a blockchain e retorna JWT. |
| `GET` | `/api/peers` | Lista conexões de federação (`outbound`, `inbound` e `knownBackbones`). |
| `POST` | `/api/peers` | Conecta dinamicamente a outro servidor enviando `{ "url": "ws://..." }`. |
| `GET` | `/api/rooms` | Lista salas WebRTC ativas (locais e federadas). |
| `GET` | `/api/presence/:id` | Verifica se uma identidade optou por anunciar status online na rede. |
| `POST` | `/api/demo-comments` | Verifica assinatura ECDSA de comentários + perfil contra a blockchain. |
| `GET` | `/portal/` | Portal estático completo da Carteira (`index.html`, `auth.html`, `chat.html`, `sdk/authchain.js`). |
| `GET` | `/examples/site-b/` | Exemplo Multi-Page (MPA) do Site B com comentários assinados. |
| `GET` | `/examples/plugaddin/` | Exemplo de plugin desacoplado usando `wallet.plugins[]`. |
| `GET` | `/downloads` | Central de download dos pacotes `.zip` separados (`authchainjs-portal.zip`, `signaling-server.zip`, `site-b-example.zip`, `plugaddin-example.zip`). |

---

## 4.1. Pacotes Separados (Portal `authchainjs.github.io`, Site B e Plugins)

- **`/portal/` (`authchainjs-portal.zip`):** 100% estático para publicar direto no GitHub Pages (`authchainjs.github.io`):
  - `index.html`: Carteira local (`PBKDF2+Salt`), perfil (`nickname`, `avatar` redimensionado em `<canvas>`, `publicEmail`, `links`, `bio`), contatos + presença configurável, array `plugins[]` e backup/restore `.json`.
  - `auth.html`: Popup de login, criação rápida na 1ª visita, consentimento de escopos, assinatura de ações (`signAction`) e vínculo de plugins.
  - `chat.html`: Mensageiro P2P em janela dedicada (não cai ao navegar no Site B) com aprovação de contatos, E2EE (`ECDH P-256 + AES-256-GCM + ECDSA`), chunks de áudio/vídeo e fila offline local no `IndexedDB`.
  - `sdk/authchain.js`: SDK unificado (`AuthChain.init({ target: '#meu-botao', scopes })`) que observa o botão do Site B sem alterar seu visual, mantém sessão no MPA e abre o cardzinho do usuário em Shadow DOM após autenticado.
- **`/examples/site-b/` (`site-b-example.zip`):** Exemplo MPA (`index.html` + `post.html`) com comentários assinados.
- **`/examples/plugaddin/` (`plugaddin-example.zip`):** Exemplo de integração externa com `wallet.plugins[]`.

---

## 5. Como Conectar no Frontend (JavaScript)

O servidor já disponibiliza a biblioteca oficial pronta para navegador em **`/authchain-client.js`** (ou `/sdk/authchain-client.js`).

### Opção A — Usando a biblioteca `AuthChainClient` (Recomendado)

Inclua o script diretamente do servidor no seu HTML (ou importe em seu projeto JS):

```html
<script src="http://localhost:3000/authchain-client.js"></script>
<script>
async function iniciar() {
  // 1. Instanciar o cliente apontando para qualquer nó da rede
  const client = new AuthChainClient({
    serverUrl: 'http://localhost:3000',
    wsUrl: 'ws://localhost:3000/signaling',

    // Disparado quando outro usuário (neste ou em outro servidor) anuncia uma sala
    onRoomDiscovered: async (room) => {
      console.log('Peer descoberto:', room.broadcaster, room);
      // Conectar via WebRTC DataChannel com esse peer:
      await client.connectToPeer(room.broadcaster);
    },

    // Disparado quando o canal P2P (RTCDataChannel) abre
    onDataChannelOpen: (peerId) => {
      console.log('DataChannel aberto com:', peerId);
      client.sendData(peerId, { tipo: 'ola', mensagem: 'Conectado via P2P!' });
    },

    // Disparado ao receber mensagens P2P diretamente do outro navegador
    onDataMessage: (peerId, data) => {
      console.log('Mensagem P2P de', peerId, ':', data);
    },

    onPeerLeft: (peerId) => {
      console.log('Peer desconectou:', peerId);
    }
  });

  // 2. Gerar chaves ECDSA P-256 no navegador protegidas por PBKDF2 + Salt (ou desbloquear do localStorage)
  let saved = localStorage.getItem('authchain_keys');
  let keys;

  if (!saved) {
    const generated = await AuthChainClient.generateKeyPair({
      passphrase: 'senha-forte-do-usuario',
      iterations: 300000
    });
    localStorage.setItem('authchain_keys', JSON.stringify({
      publicKeyJwk: generated.publicKeyJwk,
      encryptedPrivateKey: generated.encryptedPrivateKey
    }));
    keys = {
      publicKey: generated.keyPair.publicKey,
      privateKey: generated.keyPair.privateKey,
      x: generated.x,
      y: generated.y
    };
  } else {
    const parsed = JSON.parse(saved);
    const privateKey = await AuthChainClient.unlockPrivateKey(parsed.encryptedPrivateKey, 'senha-forte-do-usuario');
    const imported = await AuthChainClient.importKeyPair({ publicKeyJwk: parsed.publicKeyJwk });
    keys = {
      publicKey: imported.publicKey,
      privateKey,
      x: parsed.publicKeyJwk.x,
      y: parsed.publicKeyJwk.y
    };
  }

  // 3. Resolver PoW anti-spam + assinar posse e registrar (x, y) na blockchain
  const registro = await client.registerPublicKey({
    x: keys.x,
    y: keys.y,
    privateKey: keys.privateKey
  });
  console.log('Identidade na blockchain:', registro.id, 'Bloco:', registro.block);

  // 4. Conectar no WebSocket autenticando via desafio criptográfico
  const sessao = await client.connect({
    id: registro.id,
    privateKey: keys.privateKey
  });
  console.log('Autenticado no WebSocket:', sessao);

  // 5. Anunciar presença/sala para receber conexões WebRTC DataChannel
  client.announceRoom({
    roomToken: 'sala-geral',
    broadcaster: registro.id
  });
}

iniciar().catch(console.error);
</script>
```

---

### Opção B — JavaScript Vanilla Puro (Sem Biblioteca)

Se você quiser integrar manualmente com `fetch`, `crypto.subtle`, `WebSocket` e `RTCPeerConnection`:

#### 1. Gerar par de chaves ECDSA P-256 no navegador
```js
const keyPair = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' },
  true,
  ['sign', 'verify']
);

const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
// Coordenadas públicas (43 chars Base64URL cada):
const { x, y } = publicJwk;
```

#### 2. Enviar coordenadas `(x, y)` para a Blockchain
```js
const regRes = await fetch('http://localhost:3000/api/keys', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ x, y })
});
const { id, block } = await regRes.json();
// `id` é o hash SHA-256 de 64 chars do seu bloco no ledger
```

#### 3. Autenticar por Desafio Criptográfico (HTTP ou WebSocket)
**Via HTTP (para login em APIs / intermediários):**
```js
// Pedir desafio
const { challengeId, challenge } = await fetch('http://localhost:3000/api/auth/challenge', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ id })
}).then(r => r.json());

// Assinar o desafio com a chave privada no navegador
const sigBuffer = await crypto.subtle.sign(
  { name: 'ECDSA', hash: { name: 'SHA-256' } },
  keyPair.privateKey,
  new TextEncoder().encode(challenge)
);
const signature = btoa(String.fromCharCode(...new Uint8Array(sigBuffer)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Validar assinatura contra a chave pública da blockchain
const auth = await fetch('http://localhost:3000/api/auth/verify', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ challengeId, signature })
}).then(r => r.json());
// auth -> { authenticated: true, id, block, publicKey, token }
```

#### 4. Conectar no WebSocket e trocar dados via WebRTC `RTCDataChannel`
```js
const ws = new WebSocket('ws://localhost:3000/signaling');
const peers = new Map();

ws.onopen = () => {
  // Inicia autenticação por desafio diretamente pelo WebSocket
  ws.send(JSON.stringify({ action: 'challenge', id }));
};

ws.onmessage = async (event) => {
  const msg = JSON.parse(event.data);

  // 1) Recebeu desafio -> assina e envia verify
  if (msg.action === 'challengeIssued') {
    const sigBuf = await crypto.subtle.sign(
      { name: 'ECDSA', hash: { name: 'SHA-256' } },
      keyPair.privateKey,
      new TextEncoder().encode(msg.challenge)
    );
    const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    ws.send(JSON.stringify({ action: 'verify', challengeId: msg.challengeId, signature: sig }));
  }

  // 2) Autenticado -> anuncia sua sala para os outros peers
  if (msg.action === 'verifyResult' && msg.authenticated) {
    ws.send(JSON.stringify({
      data: {
        createOffer: true,
        roomToken: 'sala-geral',
        broadcaster: id,
        credential: { id, publicKey: { x, y } }
      }
    }));
  }

  // 3) Outro peer anunciou sala -> abre RTCPeerConnection + RTCDataChannel e envia sdpOffer
  if (msg.createOffer && msg.broadcaster !== id) {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    peers.set(msg.broadcaster, pc);

    const dc = pc.createDataChannel('chat');
    dc.onopen = () => dc.send('Olá via WebRTC DataChannel!');
    dc.onmessage = (e) => console.log('Recebido P2P:', e.data);

    pc.onicecandidate = (e) => {
      if (e.candidate) {
        ws.send(JSON.stringify({ data: { target: msg.broadcaster, from: id, candidate: e.candidate } }));
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    ws.send(JSON.stringify({ data: { target: msg.broadcaster, from: id, sdpOffer: offer } }));
  }

  // 4) Recebeu sdpOffer -> cria resposta e escuta ondatachannel
  if (msg.sdpOffer && msg.from) {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    peers.set(msg.from, pc);

    pc.ondatachannel = (ev) => {
      ev.channel.onmessage = (e) => console.log('Recebido P2P:', e.data);
      ev.channel.onopen = () => ev.channel.send('Resposta P2P recebida!');
    };
    pc.onicecandidate = (e) => {
      if (e.candidate) {
        ws.send(JSON.stringify({ data: { target: msg.from, from: id, candidate: e.candidate } }));
      }
    };

    await pc.setRemoteDescription(new RTCSessionDescription(msg.sdpOffer));
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    ws.send(JSON.stringify({ data: { target: msg.from, from: id, answerSdp: answer } }));
  }

  // 5) Recebeu answerSdp ou ICE candidate
  if (msg.answerSdp && msg.from && peers.has(msg.from)) {
    await peers.get(msg.from).setRemoteDescription(new RTCSessionDescription(msg.answerSdp));
  }
  if (msg.candidate && msg.from && peers.has(msg.from)) {
    await peers.get(msg.from).addIceCandidate(new RTCIceCandidate(msg.candidate));
  }
};
```

---

## 6. Verificação de Sintaxe (Sem Executar o Servidor)

```bash
npm run lint
```
