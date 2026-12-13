# 3S – Secure Streaming Solution (Work Assignments 1 and 2)

Computer Systems Security (SSC), MEI – FCT NOVA · Group 79449 / 72966

Secure Proxy, Secure Stream Server and Authentication Server built on top of the
provided insecure `ProxySocketServer` / `OriginSocketServer`.

* **WA1** replaced the clear HTTP request between the proxy and the server by the
  **Secure Streaming Protocol** (handshake Types 1–3, encrypted stream Types 4–5,
  alerts Type 255), with the cryptographic configuration read from files.
* **WA2** adds an **Authentication Server (AS)** inspired by **FIDO2** and removes
  every static key between the proxy and the server:
  * users are registered, modified and deleted on the AS with **ECDSA-signed,
    ECIES-encrypted** requests (password verifier: **Argon2id**);
  * the proxy authenticates the user on the AS with a **two-message protocol**
    (multi-factor: ECDSA signature + password) and receives a signed
    **Authentication-Proof Credential** (JWS / ES256 token);
  * for every movie, the proxy and the Stream Server run a **mutually
    authenticated handshake** (token + ECDSA signatures + ephemeral **ECDH** +
    **HKDF**) that negotiates one of three **TLS 1.3 ciphersuites** and derives
    fresh session keys, one per direction.

All commands below were tested on Windows (PowerShell); the Linux/macOS
variants only change the classpath separator (`:` instead of `;`).

Every change to the provided code (`OriginSocketServer`, `ProxySocketServer` and the
shared classes of Part I) is marked with `// WA1` or `// WA2`. The folder `authserver/` and the
classes `CipherSuites` and `StreamKeys` are new in WA2; `Handshake`, `HandshakeTest` and `CryptoSuiteTest` were rewritten for it.

The reports are in the repository root: `79449-72966-WA1-Report.pdf` and
`79449-72966-WA2-Report.pdf`.

---

## 1. Requirements

| Requirement | Notes |
|---|---|
| Java JDK **17 or newer** | uses `HexFormat`, text blocks and `switch ->` |
| `lib/bcprov-jdk18on-1.86.jar` | Bouncy Castle provider, **included** and **required** (Argon2id, ECIES, HKDF, RC6, AES/CCM, AES-CMAC) |
| A web browser | Chrome / Edge / Firefox, to play the video |
| `curl` (optional) | for the command-line tests (included in Windows 10/11 as `curl.exe`) |

No other external libraries are used.

## 2. Project structure

```
WA1-Materials/                  <- project root: run every command from here
├── authserver/                 WA2 – Authentication Server and its clients
│   ├── AuthServer.java           server (port 5555): REGISTER, MODIFY, DELETE, AUTH
│   ├── Common.java               constants, Argon2id, requests, users.txt access
│   ├── Jws.java                  signed credentials (JWS compact, ES256)
│   ├── ASKeys.java               creates the AS key pair (as.key / as.pub)
│   ├── Enroll.java, Modify.java, Delete.java   user management clients
│   ├── Login.java                authentication protocol (also used by the proxy)
│   ├── Unblock.java              administrator tool (re-activates a blocked account)
│   └── users.txt                 user repository (created by the AS, not in Git)
├── common/                     shared code (protocol, crypto)
│   ├── Handshake.java            WA2 handshake: token + ECDSA + ECDH + HKDF (Types 1, 2, 3)
│   ├── CipherSuites.java         WA2: the three TLS 1.3 ciphersuites
│   ├── SecureChannel.java        Header ‖ Payload messages, SEQ, AAD, alerts, one key per direction
│   ├── CryptoSuite.java          AEAD encryption with a fresh nonce per message
│   ├── SecureOutputStream.java   server side: blocks -> Type 4, close() -> Type 5 (END)
│   ├── SecureInputStream.java    proxy side: decrypts/verifies Type 4, ends only on a valid Type 5
│   └── CryptoConfig.java, Protocol.java, Message.java, Utils.java, ChannelTest.java, *Exception.java
├── streamserver/               Secure Stream Server
│   ├── OriginSocketServer.java   provided code + lines marked // WA1 / // WA2
│   ├── StreamKeys.java           WA2: creates the Stream Server key pair (ss.key / ss.pub)
│   ├── ciphersuites.txt          WA2: ciphersuites accepted by the server, by preference
│   ├── suites-256only.txt        WA2: test policy (AES-256 only)
│   └── media/                    movies (dante.mp4, ...)
├── streamproxy/                Secure Proxy
│   ├── ProxySocketServer.java    provided code + lines marked // WA1 / // WA2
│   ├── ProxyMetrics.java         instrumentation metrics (assignment §4), with the ciphersuite
│   ├── ciphersuites.txt          WA2: ciphersuites proposed by the proxy, by preference
│   ├── suites-*.txt              WA2: test proposals (AES-128 only, ChaCha20 only, AES-128 + ChaCha20)
│   └── <user>.key/.salt/.pub/.cnt  user files created by Enroll / Login (not in Git)
├── examples/                   WA1 crypto-layer configurations (used only by the WA1 test tools)
├── tools/                      test and attack tools (see §9)
├── results/                    outputs of the tests reported in the reports (wa2-*.txt for WA2)
└── lib/bcprov-jdk18on-1.86.jar Bouncy Castle
```

**Keys are never committed.** The `.gitignore` excludes `users.txt`, every
`.key`, `.pub`, `.salt` and `.cnt` file. Each installation creates its own keys (§4).

## 3. Compile

Run from `WA1-Materials` (the same commands on Windows and Linux; on Windows
the jar path may also be written `lib\bcprov-jdk18on-1.86.jar`):

```
javac -cp lib/bcprov-jdk18on-1.86.jar -d authserver/out   authserver/*.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d streamserver/out common/*.java streamserver/*.java authserver/Jws.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d streamproxy/out  common/*.java streamproxy/*.java authserver/Common.java authserver/Jws.java authserver/Login.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d tools/out        common/*.java authserver/Jws.java tools/*.java
```

## 4. First-time setup (keys and users)

The classpaths below use the Windows separator `;` and must be quoted; on
Linux/macOS use `:` (for example `-cp authserver/out:lib/bcprov-jdk18on-1.86.jar`).

**1. Authentication Server keys** – `authserver/as.key` (private) and `as.pub`
copied to `authserver/`, `streamproxy/` and `streamserver/`:
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" ASKeys
```

**2. Stream Server keys** – `streamserver/ss.key` (private) and `ss.pub` copied
to `streamserver/` and `streamproxy/`:
```powershell
java -cp "streamserver/out;lib/bcprov-jdk18on-1.86.jar" StreamKeys
```
Both tools **never overwrite** an existing key: to create a new key pair, delete
the old private key first.

**3. Start the Authentication Server** (keep it running):
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" AuthServer
```
Expected: `Authentication Server listening on port 5555`.

**4. Enroll a user** (another terminal):
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" Enroll alice@fct.unl.pt alice alice2026 role=student
```
Expected: `Server response: OK` and `streamproxy/alice.key, .salt and .pub created`.
The arguments are `<email> <username> <password> <k1=v1,k2=v2> [maxFailed=3] [host]`;
at least one attribute is required.

## 5. Run the complete system (one machine)

Use one terminal for each component, all in `WA1-Materials`.

**Terminal 1 – Authentication Server** (if not already running):
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" AuthServer
```

**Terminal 2 – Secure Stream Server** (`[port] [mediaDir] [ciphersuites file]`):
```powershell
java -cp "streamserver/out;lib/bcprov-jdk18on-1.86.jar" OriginSocketServer 8081 streamserver/media streamserver/ciphersuites.txt
```
Expected:
```
Origin server on http://localhost:8081/media/<file.mp4>  (dir: ...\streamserver\media)
Secure Stream Server accepts: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256
```

**Terminal 3 – Secure Proxy**
(`<port> <originHost> <originPort> <ciphersuites> <email> <username> <k1=v1,...> [asHost]`):
```powershell
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
```
The proxy asks for the user's password (not echoed), authenticates on the AS
and only then starts. Expected:
```
Password:
Server response: OK
Proxy on http://localhost:8080/  ->  http://localhost:8081
Secure Proxy proposes: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256
Authenticated as alice@fct.unl.pt (proxy-8080), token valid for 150 s
Pause between blocks: 0 ms
```
If the password, the attributes or the account state are wrong, it prints
`Proxy not started: authentication refused by the Authentication Server` and
exits (the reason is only logged by the AS). The token is renewed automatically,
without asking the password again, when less than 10 s of validity remain.

**Browser** – open <http://localhost:8080/>, write `dante.mp4` in the *File* box
and press **Load**. The video plays and seeking works. For each request the
Stream Server prints `alice@fct.unl.pt requested dante.mp4 with TLS_AES_256_GCM_SHA384`
and the proxy prints its metrics, for example for a full download:
```
[metrics] dante.mp4  HTTP 200  COMPLETE (END verified)
   ciphersuite               : TLS_AES_256_GCM_SHA384
   encrypted blocks received : 25335
   decrypted blocks forwarded: 25334
   media bytes forwarded     : 25941346  (asked 25941346, original file 25941346)
   bytes received (network)  : 27081898
   throughput                : ... kB/s  (25941346 bytes in ... s)
```
The first Type 4 block carries the HTTP response headers, so a complete movie gives one
more block received than forwarded; the END message (Type 5) is not counted.
`INCOMPLETE (... connection ... aborted)` lines are normal: they are Range
requests that the browser cancels itself (to seek or because it has enough
data). Only `ERROR ...` lines mean a protocol or security failure.

**Command-line check that the movie arrives unchanged** (the proxy relays movies under `/video/`):
```powershell
curl.exe -s -o $env:TEMP\r.mp4 http://localhost:8080/video/dante.mp4
(Get-FileHash $env:TEMP\r.mp4).Hash -eq (Get-FileHash streamserver\media\dante.mp4).Hash   # True
```

## 6. User management and authentication

All clients send their request signed with ECDSA (P-256) and encrypted with
ECIES for the AS; the AS answer is signed with `as.key`.

| Operation | Command | Signed with |
|---|---|---|
| Register | `Enroll <email> <username> <password> <k1=v1,...> [maxFailed] [host]` | the **new** user key (proof of possession) |
| Modify | `Modify <email> <username> <newUsername\|-> <k1=v1,...\|-> <newPassword\|-> [host]` (`-` = keep) | the registered key |
| Delete | `Delete <email> <username> [host]` (also deletes the local user files) | the registered key |
| Authenticate only | `Login <email> <username> <k1=v1,...> <proxyName> [30..150 s] [host]` – prints the token | the registered key (Claiming Credential) |
| Unblock | `Unblock <email>` – run **on the AS host** | administrator |

Example (`authserver/out` + jar on the classpath, as in §4):
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" Login alice@fct.unl.pt alice role=student test-proxy 120
```

**User repository** – one line per user in `authserver/users.txt`:
`email;username;attributes;status;failed;maxFailed;kdf;hash;salt;publicKey;counter`
(password verifier: Argon2id v1.3, t=3, m=64 MiB, p=2, 32-byte hash, 16-byte salt).

**Authentication protocol (2 messages)**

1. Proxy → AS: ECIES( Claiming Credential ‖ user public key ). The Claiming
   Credential is a JWS (`typ` 3S-CC) signed by the user with `sub`, `uid`,
   `attr`, `nonce`, `pwd` (Argon2id hash), `nbf`, `exp`, `iat`, `cnt`
   (signature counter), `proxy` and `aud`.
2. AS → Proxy: status, AS signature, and the **Authentication-Proof Credential**
   (JWS, `typ` 3S-APC, signed by the AS) with `iss`, `sub`, `uid`, `proxy`,
   `pkid`, `upk`, `aud` = `3S-StreamServer`, `nbf`, `exp`, `iat`, `nonce`,
   `cch` (SHA-256 of the Claiming Credential) and `jti`.

**Account policy** – the AS counts a failure only after the signature and the
freshness of the request are valid (so nobody can block another user's
account). After `maxFailed` consecutive failures (default 3) the account is
`BLOCKED` and even the right password is refused until the administrator runs
`Unblock`. A successful authentication resets the failures.

**Departure from FIDO2** – because the protocol has only two messages, the
challenge (nonce) is generated by the proxy instead of the server; freshness
comes from the timestamp (60 s), the server cache of seen nonces and the
signature counter, which must always increase.

## 7. Handshake and ciphersuites

For every movie the proxy and the Stream Server run a three-message handshake:

| Message | Content | Protection |
|---|---|---|
| Type 1 (proxy → server) | token ‖ proposed ciphersuites ‖ ephemeral ECDH key ‖ Np ‖ time ‖ SEQX | signed by the **user** key (verified with the `upk` inside the token) |
| Type 2 (server → proxy) | chosen ciphersuite (0 = rejected) ‖ ephemeral ECDH key ‖ Ns ‖ Np ‖ SEQX+1 | signed with `ss.key` over the message and SHA-256 of Type 1 |
| Type 3 (proxy → server) | E( SEQX+2 ‖ Ns ‖ movie and Range ) | encrypted with the new proxy-to-server key |

Session keys: `HKDF(ECDH secret, salt = Hash(Type 1 ‖ Type 2), "3S server-to-proxy key" / "3S proxy-to-server key")`.
The movie is then sent as Type 4 blocks and a Type 5 END, as in WA1, with the
server-to-proxy key.

**Supported ciphersuites** (no keys in any file – only names):

| Ciphersuite | Code | Key | Status |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` (`TLS_AES_GCM_SHA256` in the assignment, both names accepted) | 0x1301 | 128 bits | mandatory |
| `TLS_AES_256_GCM_SHA384` | 0x1302 | 256 bits | recommended |
| `TLS_CHACHA20_POLY1305_SHA256` | 0x1303 | 256 bits | recommended |

The proxy proposes the list in its file; the server chooses the **first
ciphersuite of its own policy** that the proxy proposed. To change them, give
another file as argument (no recompilation):

| Proxy file | Server file | Result |
|---|---|---|
| `streamproxy/ciphersuites.txt` | `streamserver/ciphersuites.txt` | `TLS_AES_256_GCM_SHA384` |
| `streamproxy/suites-128.txt` | `streamserver/ciphersuites.txt` | `TLS_AES_128_GCM_SHA256` |
| `streamproxy/suites-chacha.txt` | `streamserver/ciphersuites.txt` | `TLS_CHACHA20_POLY1305_SHA256` |
| `streamproxy/suites-128-chacha.txt` | `streamserver/ciphersuites.txt` | `TLS_CHACHA20_POLY1305_SHA256` (the server policy decides) |
| `streamproxy/suites-128.txt` | `streamserver/suites-256only.txt` | rejected: `CONFIG_REJECTED`, HTTP 502 in the browser |

## 8. Running on different physical machines

The three components communicate over TCP and can run on different hosts.

| Host | Needs | Opens port |
|---|---|---|
| Authentication Server | `authserver/` (with `as.key`, `users.txt`) | 5555 |
| Stream Server | `streamserver/` with `ss.key`, `as.pub` and the movies | 8081 |
| Proxy | `streamproxy/` with `as.pub`, `ss.pub` and the user files (`.key`, `.salt`, `.pub`) | 8080 (local) |

1. Copy the project to each machine and compile there (§3).
2. Run `ASKeys` on the AS host and `StreamKeys` on the server host; copy
   `as.pub` to the proxy and server hosts, and `ss.pub` to the proxy host.
3. Enroll the user on the proxy host, giving the AS address as the last argument:
   `Enroll alice@fct.unl.pt alice <password> role=student 3 192.168.1.10`.
4. Start the proxy with the server address and the AS address:
   ```powershell
   java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 192.168.1.20 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student 192.168.1.10
   ```
5. Allow incoming TCP on 5555 (AS) and 8081 (server) in their firewalls; the
   clocks of the machines must be synchronised (freshness window of 60 s).

## 9. Tools and tests

All tools run from `WA1-Materials` with the classpath `"tools/out;lib/bcprov-jdk18on-1.86.jar"`
(Linux: `tools/out:lib/bcprov-jdk18on-1.86.jar`). The outputs reported in the
WA2 report are in `results/wa2-*.txt`.

| Tool | Command | Expected result |
|---|---|---|
| Handshake attacks (WA2) | `HandshakeTest alice@fct.unl.pt alice` (after §4; no server needs to run) | 11 tests, `ALL TESTS PASSED` |
| Ciphersuites (WA2) | `CryptoSuiteTest` | for each of the 3 suites: round-trip, fresh nonce, tampering rejected, +28 bytes per block, `ALL TESTS PASSED` |
| Stream attacks | `StreamMallory <port> <serverHost> <serverPort> <attack> [N=50]` (§9.2) | every attack detected |
| Concurrent sessions | `ConcurrencyTest <mediaDir> <port:movie> ...` (§9.3) | `hash OK` for every client |
| Protocol messages (WA1 layer) | `ChannelTest examples/aes-ctr-hmac.config` | replay, reorder, drop, type change, bit flip... detected |
| Configurations (WA1 layer) | `ConfigTest examples/aes-ccm.config` | `VALID`, or `REFUSED: <reason>` for `INVALIDO-*` |
| Key generation (WA1 layer) | `GenerateKey AES 256` | a random key in hex and Base64 |

### 9.1 Handshake attacks (`HandshakeTest`)

Runs a real Stream Server and proxy over sockets, with a Mallory relay. The test
plays the role of the AS (it uses `authserver/as.key`) to build expired and
forged tokens.

| # | Test | Detected as |
|---|---|---|
| 1 | normal handshake through Mallory | OK |
| 2 | no common ciphersuite | `CONFIG_REJECTED` |
| 3 | token signed by a fake AS | `BAD_TOKEN` |
| 4 | expired token | `BAD_TOKEN` |
| 5 | token for another audience | `BAD_TOKEN` |
| 6 | stolen token, Type 1 signed by Mallory | `BAD_SIGNATURE` |
| 7 | Mallory downgrades the proposal in Type 1 | `BAD_SIGNATURE` |
| 8 | Mallory downgrades the choice in Type 2 | `BAD_SIGNATURE` |
| 9 | fake Stream Server | `BAD_SIGNATURE` |
| 10 | replay of a recorded Type 1 | `BAD_SEQUENCE` |
| 11 | Type 3 sent first | `UNEXPECTED_MESSAGE` |

### 9.2 Man-in-the-middle on the real stream (`StreamMallory`)

Mallory sits between the proxy and the server and attacks the 50th Type 4 message.
```powershell
# 1. AS and Stream Server (port 8081) as in §5
# 2. Mallory, port 8082 -> server 8081, with one attack:
java -cp "tools/out;lib/bcprov-jdk18on-1.86.jar" StreamMallory 8082 localhost 8081 flip
# 3. proxy connected to Mallory (originPort 8082):
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8082 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
# 4. request
curl.exe -s -o NUL http://localhost:8080/video/dante.mp4
```

| Attack | Threat | Proxy metrics |
|---|---|---|
| `none` | – | `COMPLETE (END verified)` |
| `eavesdrop` | eavesdropping | `COMPLETE`; Mallory finds **nothing** in clear (movie name, HTTP headers, MP4 signature) |
| `flip` | modification | `ERROR INTEGRITY_FAILURE` |
| `drop` | deletion | `ERROR BAD_SEQUENCE ... (reordered or missing message)` |
| `dup` | replay | `ERROR BAD_SEQUENCE ... (replayed or duplicated message)` |
| `swap` | reordering | `ERROR BAD_SEQUENCE ... (reordered or missing message)` |
| `type` | change of the clear header (Type 4 → 5) | `ERROR INTEGRITY_FAILURE` |
| `inject` | forged block | `ERROR INTEGRITY_FAILURE` |
| `cut` | truncation (END removed) | `INCOMPLETE` – the stream is not accepted as complete |

### 9.3 Concurrent sessions (`ConcurrencyTest`)

Start the AS, one server and two proxies – the second **a few seconds after the
first** (two proxies of the same user started at the same instant send the same
signature counter, and the AS refuses the second, as FIDO2 does for a cloned
authenticator):
```powershell
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8090 localhost 8081 streamproxy/suites-chacha.txt alice@fct.unl.pt alice role=student
java -cp "tools/out;lib/bcprov-jdk18on-1.86.jar" ConcurrencyTest streamserver/media 8080:dante.mp4 8090:dante.mp4 8080:dante.mp4
```
The downloads run one after the other and then at the same time; each movie is
compared with the original (SHA-256). Expected: `hash OK` for every client and
`ALL 3 CONCURRENT STREAMS OK`.

### 9.4 Throughput per ciphersuite

With the proxy started with one of the ciphersuite files of §7, one warm-up
download and five measured downloads:
```powershell
curl.exe -s -o NUL http://localhost:8080/video/dante.mp4
1..5 | ForEach-Object { curl.exe -s -o NUL -w '%{time_total} s  %{speed_download} B/s\n' http://localhost:8080/video/dante.mp4 }
```

### 9.5 Playout pacing (proxy options, from WA1)

| Option | Meaning |
|---|---|
| `-Ddelay=<ms>` | fixed pause before each 1024-byte block (the original `Thread.sleep`) |
| `-Drate=<kB/s>` | send at this average rate (1 kB = 1000 bytes) |
| `-Dburst=<kB>` | with `-Drate`: the first kB of each request are sent at full speed (fast start) |

On Windows PowerShell write the options quoted, before `-cp`: `java "-Drate=250" "-Dburst=2000" -cp ...`.

## 10. Results

| File(s) | Content |
|---|---|
| `results/wa2-handshake-test.txt` | the 11 handshake attacks |
| `results/wa2-ciphersuite-test.txt` | the 3 ciphersuites (crypto layer) |
| `results/wa2-ciphersuite-negotiation.txt` | the 5 negotiation tests of §7 (with metrics and the HTTP 502) |
| `results/wa2-mallory-attacks.txt`, `results/wa2-mallory-proxy.txt` | the 9 stream attacks (Mallory and proxy views) |
| `results/wa2-auth-failures.txt` | wrong password, blocked account, `Unblock`, wrong attribute |
| `results/wa2-concurrency-test.txt` | concurrent sessions with two proxies and two ciphersuites |
| `results/wa2-throughput-*.txt` | throughput measurements per ciphersuite |
| the other files of `results/` | WA1 tests (crypto configurations, handshake, stream, Mallory, concurrency, pacing) |

## 11. Movies

| File | Size | Duration | Included |
|---|---|---|---|
| `dante.mp4` | 25.9 MB | 1 min 55 s | yes (provided with the assignment) |
| `sintel.mp4` | 7.6 MB | 52 s | no – Sintel trailer 480p, Blender Foundation (CC BY), <https://durian.blender.org/download/> |
| `caminandes.mp4` | 126 MB | 2 min 26 s | no – *Caminandes: Gran Dillama*, Blender Foundation (CC BY), `caminandes_gran_dillama.mp4.zip` from <https://cdimage.debian.org/mirror/blender.org/demo/movies> |

Any MP4 file that the browser can play can be added to `streamserver/media/`
(use a file name without spaces).

## 12. Security notes and known limitations

* **No static keys** between the proxy and the Stream Server: every session
  derives new keys from ephemeral ECDH (forward secrecy). The WA1 files
  `proxycrypto.config` and `sservercrypto.config` were removed.
* **Public keys are distributed manually** (`as.pub`, `ss.pub`), without X.509
  certificates or revocation.
* **The token travels in clear** in handshake Type 1: an eavesdropper sees the
  user's email and public key, but cannot use the token without the user's
  private key.
* **Private keys and `users.txt` are stored unprotected** on disk (PKCS#8 files
  without a password); `users.txt` holds Argon2id hashes, not passwords.
* **`Enroll` and `Modify` receive the password as a command-line argument**
  (it can stay in the shell history); the proxy and `Login` read it from the
  console without echo.
* **Seen nonces are kept in memory**: they are lost if a server restarts. A
  replayed Type 1 within 60 s would then reach the server, but the attacker
  cannot produce a valid Type 3 without the proxy's ECDH private key.
* **Clocks must be synchronised**: freshness uses a 60-second window.
* **Truncation after the HTTP headers**: when the END message is removed the
  proxy detects and reports `INCOMPLETE`, but the browser has already received
  the `200 OK` headers and is not notified.
* Alert messages (Type 255) are not authenticated; an attacker on the path can
  already cut the connection, so this only affects the reported reason.
* No Docker containers are provided; the programs run directly with `java`.