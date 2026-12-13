# 3S: Secure Streaming Solution (Work Assignments 1 and 2)

Computer Systems Security (SSC), MEI, FCT NOVA. Group 79449 / 72966.

We started from the insecure `ProxySocketServer` / `OriginSocketServer` we were given and built a secure proxy, a secure stream server and an authentication server on top of them.

In WA1 we replaced the clear HTTP request between proxy and server with the Secure Streaming Protocol: a handshake (Types 1 to 3), an encrypted stream (Types 4 and 5) and alerts (Type 255). The crypto configuration was read from files.

In WA2 we added an Authentication Server (AS), inspired by FIDO2, and got rid of all static keys between proxy and server:

* Users are registered, modified and deleted on the AS. These requests are signed with ECDSA and encrypted with ECIES, and the password verifier is Argon2id.
* The proxy authenticates the user with a two-message protocol using two factors (ECDSA signature and password). It gets back a token signed by the AS (JWS, ES256), which we call the Authentication-Proof Credential.
* For every movie, proxy and Stream Server do a mutually authenticated handshake (token, ECDSA signatures, ephemeral ECDH and HKDF). It picks one of three TLS 1.3 ciphersuites and derives new session keys, one for each direction.

We tested the commands on Windows (PowerShell). On Linux/macOS, use `:` instead of `;` in the classpath.

Changes to the provided code (`OriginSocketServer`, `ProxySocketServer` and the shared classes from Part I) are marked with `// WA1` or `// WA2`. The `authserver/` folder and the classes `CipherSuites` and `StreamKeys` are new in WA2. We rewrote `Handshake`, `HandshakeTest` and `CryptoSuiteTest` for it.

The reports are in the repository root: `79449-72966-WA1-Report.pdf` and `79449-72966-WA2-Report.pdf`.

---

## 1. Requirements

| Requirement | Notes |
|---|---|
| Java JDK 17 or newer | we use `HexFormat`, text blocks and `switch ->` |
| `lib/bcprov-jdk18on-1.86.jar` | Bouncy Castle, included in the repository. Needed for Argon2id, ECIES, HKDF, RC6, AES/CCM and AES-CMAC |
| A web browser | Chrome, Edge or Firefox, to play the video |
| `curl` (optional) | for the command line tests (Windows 10/11 already has `curl.exe`) |

There are no other external libraries.

## 2. Project structure

```
WA1-Materials/                  project root, run every command from here
├── authserver/                 WA2: Authentication Server and its clients
│   ├── AuthServer.java           server (port 5555): REGISTER, MODIFY, DELETE, AUTH
│   ├── Common.java               constants, Argon2id, requests, users.txt access
│   ├── Jws.java                  signed credentials (JWS compact, ES256)
│   ├── ASKeys.java               creates the AS key pair (as.key / as.pub)
│   ├── Enroll.java, Modify.java, Delete.java   user management clients
│   ├── Login.java                authentication protocol (the proxy uses it too)
│   ├── Unblock.java              admin tool to re-activate a blocked account
│   └── users.txt                 user repository (created by the AS, not in Git)
├── common/                     shared code (protocol, crypto)
│   ├── Handshake.java            WA2 handshake: token, ECDSA, ECDH, HKDF (Types 1, 2, 3)
│   ├── CipherSuites.java         WA2: the three TLS 1.3 ciphersuites
│   ├── SecureChannel.java        header + payload messages, SEQ, AAD, alerts, one key per direction
│   ├── CryptoSuite.java          AEAD encryption, new nonce for each message
│   ├── SecureOutputStream.java   server side: blocks become Type 4, close() sends Type 5 (END)
│   ├── SecureInputStream.java    proxy side: decrypts and checks Type 4, ends only on a valid Type 5
│   └── CryptoConfig.java, Protocol.java, Message.java, Utils.java, ChannelTest.java, *Exception.java
├── streamserver/               Secure Stream Server
│   ├── OriginSocketServer.java   provided code, our lines marked // WA1 or // WA2
│   ├── StreamKeys.java           WA2: creates the Stream Server key pair (ss.key / ss.pub)
│   ├── ciphersuites.txt          WA2: ciphersuites the server accepts, by preference
│   ├── suites-256only.txt        WA2: test policy (AES-256 only)
│   └── media/                    movies (dante.mp4, ...)
├── streamproxy/                Secure Proxy
│   ├── ProxySocketServer.java    provided code, our lines marked // WA1 or // WA2
│   ├── ProxyMetrics.java         metrics from section 4 of the assignment, plus the ciphersuite
│   ├── ciphersuites.txt          WA2: ciphersuites the proxy proposes, by preference
│   ├── suites-*.txt              WA2: test proposals (AES-128 only, ChaCha20 only, AES-128 + ChaCha20)
│   └── <user>.key/.salt/.pub/.cnt  user files created by Enroll / Login (not in Git)
├── examples/                   WA1 crypto configurations (only used by the WA1 test tools)
├── tools/                      test and attack tools (see section 9)
├── results/                    test outputs used in the reports (wa2-*.txt for WA2)
└── lib/bcprov-jdk18on-1.86.jar Bouncy Castle
```

Keys are never committed. `.gitignore` excludes `users.txt` and all `.key`, `.pub`, `.salt` and `.cnt` files, so each installation has to create its own keys (section 4).

## 3. Compile

Run these from `WA1-Materials`. They are the same on Windows and Linux (on Windows you can also write `lib\bcprov-jdk18on-1.86.jar`).

```
javac -cp lib/bcprov-jdk18on-1.86.jar -d authserver/out   authserver/*.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d streamserver/out common/*.java streamserver/*.java authserver/Jws.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d streamproxy/out  common/*.java streamproxy/*.java authserver/Common.java authserver/Jws.java authserver/Login.java
javac -cp lib/bcprov-jdk18on-1.86.jar -d tools/out        common/*.java authserver/Jws.java tools/*.java
```

## 4. First-time setup (keys and users)

The classpaths below use the Windows separator `;` and need the quotes. On Linux/macOS use `:`, for example `-cp authserver/out:lib/bcprov-jdk18on-1.86.jar`.

**Authentication Server keys.** This creates `authserver/as.key` (private) and copies `as.pub` to `authserver/`, `streamproxy/` and `streamserver/`:
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" ASKeys
```

**Stream Server keys.** This creates `streamserver/ss.key` (private) and copies `ss.pub` to `streamserver/` and `streamproxy/`:
```powershell
java -cp "streamserver/out;lib/bcprov-jdk18on-1.86.jar" StreamKeys
```
Neither tool overwrites an existing key. To make a new pair, delete the old private key first.

**Start the Authentication Server** and leave it running:
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" AuthServer
```
You should see `Authentication Server listening on port 5555`.

**Enroll a user** in another terminal:
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" Enroll alice@fct.unl.pt alice alice2026 role=student
```
You should see `Server response: OK` and `streamproxy/alice.key, .salt and .pub created`.
The arguments are `<email> <username> <password> <k1=v1,k2=v2> [maxFailed=3] [host]`, with at least one attribute.

## 5. Running the whole system on one machine

Use one terminal per component, all in `WA1-Materials`.

**Terminal 1, Authentication Server** (if it isn't running yet):
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" AuthServer
```

**Terminal 2, Secure Stream Server** (`[port] [mediaDir] [ciphersuites file]`):
```powershell
java -cp "streamserver/out;lib/bcprov-jdk18on-1.86.jar" OriginSocketServer 8081 streamserver/media streamserver/ciphersuites.txt
```
Expected output:
```
Origin server on http://localhost:8081/media/<file.mp4>  (dir: ...\streamserver\media)
Secure Stream Server accepts: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256
```

**Terminal 3, Secure Proxy** (`<port> <originHost> <originPort> <ciphersuites> <email> <username> <k1=v1,...> [asHost]`):
```powershell
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
```
The proxy asks for the password (it isn't echoed), authenticates on the AS and only then starts:
```
Password:
Server response: OK
Proxy on http://localhost:8080/  ->  http://localhost:8081
Secure Proxy proposes: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256
Authenticated as alice@fct.unl.pt (proxy-8080), token valid for 150 s
Pause between blocks: 0 ms
```
If the password, attributes or account state are wrong, it prints `Proxy not started: authentication refused by the Authentication Server` and exits. Only the AS logs the reason. When the token has less than 10 s left, the proxy renews it without asking for the password again.

**Browser.** Open <http://localhost:8080/>, type `dante.mp4` in the *File* box and press **Load**. The video should play and seeking works. For each request the Stream Server prints `alice@fct.unl.pt requested dante.mp4 with TLS_AES_256_GCM_SHA384`, and the proxy prints its metrics. For a full download they look like this:
```
[metrics] dante.mp4  HTTP 200  COMPLETE (END verified)
   ciphersuite               : TLS_AES_256_GCM_SHA384
   encrypted blocks received : 25335
   decrypted blocks forwarded: 25334
   media bytes forwarded     : 25941346  (asked 25941346, original file 25941346)
   bytes received (network)  : 27081898
   throughput                : ... kB/s  (25941346 bytes in ... s)
```
There is one more block received than forwarded because the first Type 4 block carries the HTTP response headers. The END message (Type 5) isn't counted.

You will also see `INCOMPLETE (... connection ... aborted)` lines. These are normal: the browser cancels its own Range requests when it seeks or already has enough data. Only `ERROR ...` lines mean something failed in the protocol or the security checks.

**Checking that the movie arrives unchanged** (the proxy relays movies under `/video/`):
```powershell
curl.exe -s -o $env:TEMP\r.mp4 http://localhost:8080/video/dante.mp4
(Get-FileHash $env:TEMP\r.mp4).Hash -eq (Get-FileHash streamserver\media\dante.mp4).Hash   # True
```

## 6. User management and authentication

All clients sign their request with ECDSA (P-256) and encrypt it with ECIES for the AS. The AS signs its answer with `as.key`.

| Operation | Command | Signed with |
|---|---|---|
| Register | `Enroll <email> <username> <password> <k1=v1,...> [maxFailed] [host]` | the new user key (proof of possession) |
| Modify | `Modify <email> <username> <newUsername\|-> <k1=v1,...\|-> <newPassword\|-> [host]` (`-` keeps the current value) | the registered key |
| Delete | `Delete <email> <username> [host]` (also deletes the local user files) | the registered key |
| Authenticate only | `Login <email> <username> <k1=v1,...> <proxyName> [30..150 s] [host]` (prints the token) | the registered key (Claiming Credential) |
| Unblock | `Unblock <email>`, run on the AS host | administrator |

Example, with `authserver/out` and the jar on the classpath as in section 4:
```powershell
java -cp "authserver/out;lib/bcprov-jdk18on-1.86.jar" Login alice@fct.unl.pt alice role=student test-proxy 120
```

**User repository.** `authserver/users.txt` has one line per user:
`email;username;attributes;status;failed;maxFailed;kdf;hash;salt;publicKey;counter`

The password verifier is Argon2id v1.3 with t=3, m=64 MiB, p=2, a 32-byte hash and a 16-byte salt.

**Authentication protocol (2 messages)**

1. The proxy sends the AS the Claiming Credential and the user public key, encrypted with ECIES. The Claiming Credential is a JWS (`typ` 3S-CC) signed by the user, with `sub`, `uid`, `attr`, `nonce`, `pwd` (Argon2id hash), `nbf`, `exp`, `iat`, `cnt` (signature counter), `proxy` and `aud`.
2. The AS answers with a status, its signature and the Authentication-Proof Credential. This is a JWS (`typ` 3S-APC) signed by the AS, with `iss`, `sub`, `uid`, `proxy`, `pkid`, `upk`, `aud` = `3S-StreamServer`, `nbf`, `exp`, `iat`, `nonce`, `cch` (SHA-256 of the Claiming Credential) and `jti`.

**Account policy.** The AS only counts a failure after checking that the signature and freshness of the request are valid, so nobody can block someone else's account. After `maxFailed` failures in a row (3 by default) the account becomes `BLOCKED`, and even the right password is refused until the administrator runs `Unblock`. A successful login resets the count.

**Where we differ from FIDO2.** Our protocol only has two messages, so the proxy generates the challenge (nonce) instead of the server. Freshness comes from the timestamp (60 s), the server's cache of seen nonces and the signature counter, which must always increase.

## 7. Handshake and ciphersuites

For every movie, proxy and Stream Server exchange three messages:

| Message | Content | Protection |
|---|---|---|
| Type 1 (proxy to server) | token, proposed ciphersuites, ephemeral ECDH key, Np, time, SEQX | signed with the user key (verified with the `upk` in the token) |
| Type 2 (server to proxy) | chosen ciphersuite (0 = rejected), ephemeral ECDH key, Ns, Np, SEQX+1 | signed with `ss.key`, over the message and the SHA-256 of Type 1 |
| Type 3 (proxy to server) | E( SEQX+2, Ns, movie and Range ) | encrypted with the new proxy-to-server key |

The session keys are `HKDF(ECDH secret, salt = Hash(Type 1 and Type 2), "3S server-to-proxy key" / "3S proxy-to-server key")`. The movie is then sent as Type 4 blocks followed by a Type 5 END, as in WA1, using the server-to-proxy key.

**Supported ciphersuites** (the files only contain names, no keys):

| Ciphersuite | Code | Key | Status |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` (the assignment calls it `TLS_AES_GCM_SHA256`, we accept both names) | 0x1301 | 128 bits | mandatory |
| `TLS_AES_256_GCM_SHA384` | 0x1302 | 256 bits | recommended |
| `TLS_CHACHA20_POLY1305_SHA256` | 0x1303 | 256 bits | recommended |

The proxy proposes the list in its file, and the server picks the first ciphersuite in its own policy that the proxy also proposed. To change them, pass a different file as argument (no need to recompile):

| Proxy file | Server file | Result |
|---|---|---|
| `streamproxy/ciphersuites.txt` | `streamserver/ciphersuites.txt` | `TLS_AES_256_GCM_SHA384` |
| `streamproxy/suites-128.txt` | `streamserver/ciphersuites.txt` | `TLS_AES_128_GCM_SHA256` |
| `streamproxy/suites-chacha.txt` | `streamserver/ciphersuites.txt` | `TLS_CHACHA20_POLY1305_SHA256` |
| `streamproxy/suites-128-chacha.txt` | `streamserver/ciphersuites.txt` | `TLS_CHACHA20_POLY1305_SHA256` (the server policy decides) |
| `streamproxy/suites-128.txt` | `streamserver/suites-256only.txt` | rejected: `CONFIG_REJECTED`, HTTP 502 in the browser |

## 8. Running on different machines

The three components talk over TCP, so they can run on separate hosts.

| Host | Needs | Opens port |
|---|---|---|
| Authentication Server | `authserver/` (with `as.key`, `users.txt`) | 5555 |
| Stream Server | `streamserver/` with `ss.key`, `as.pub` and the movies | 8081 |
| Proxy | `streamproxy/` with `as.pub`, `ss.pub` and the user files (`.key`, `.salt`, `.pub`) | 8080 (local) |

1. Copy the project to each machine and compile it there (section 3).
2. Run `ASKeys` on the AS host and `StreamKeys` on the server host. Copy `as.pub` to the proxy and server hosts, and `ss.pub` to the proxy host.
3. Enroll the user on the proxy host, with the AS address as the last argument:
   `Enroll alice@fct.unl.pt alice <password> role=student 3 192.168.1.10`.
4. Start the proxy with the server address and the AS address:
   ```powershell
   java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 192.168.1.20 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student 192.168.1.10
   ```
5. Allow incoming TCP on 5555 (AS) and 8081 (server) in their firewalls. The clocks must be synchronised because of the 60 s freshness window.

## 9. Tools and tests

Run all tools from `WA1-Materials` with the classpath `"tools/out;lib/bcprov-jdk18on-1.86.jar"` (Linux: `tools/out:lib/bcprov-jdk18on-1.86.jar`). The outputs in the WA2 report are in `results/wa2-*.txt`.

| Tool | Command | Expected result |
|---|---|---|
| Handshake attacks (WA2) | `HandshakeTest alice@fct.unl.pt alice` (after section 4, no server needed) | 11 tests, `ALL TESTS PASSED` |
| Ciphersuites (WA2) | `CryptoSuiteTest` | for each of the 3 suites: round-trip, fresh nonce, tampering rejected, +28 bytes per block, `ALL TESTS PASSED` |
| Stream attacks | `StreamMallory <port> <serverHost> <serverPort> <attack> [N=50]` (section 9.2) | every attack detected |
| Concurrent sessions | `ConcurrencyTest <mediaDir> <port:movie> ...` (section 9.3) | `hash OK` for every client |
| Protocol messages (WA1 layer) | `ChannelTest examples/aes-ctr-hmac.config` | replay, reorder, drop, type change, bit flip... detected |
| Configurations (WA1 layer) | `ConfigTest examples/aes-ccm.config` | `VALID`, or `REFUSED: <reason>` for `INVALIDO-*` |
| Key generation (WA1 layer) | `GenerateKey AES 256` | a random key in hex and Base64 |

### 9.1 Handshake attacks (`HandshakeTest`)

This runs a real Stream Server and proxy over sockets, with a Mallory relay in between. The test also acts as the AS (using `authserver/as.key`) so it can build expired and forged tokens.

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

Mallory sits between proxy and server and attacks the 50th Type 4 message.
```powershell
# 1. AS and Stream Server (port 8081) as in section 5
# 2. Mallory, port 8082 -> server 8081, with one attack:
java -cp "tools/out;lib/bcprov-jdk18on-1.86.jar" StreamMallory 8082 localhost 8081 flip
# 3. proxy connected to Mallory (originPort 8082):
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8082 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
# 4. request
curl.exe -s -o NUL http://localhost:8080/video/dante.mp4
```

| Attack | Threat | Proxy metrics |
|---|---|---|
| `none` | none | `COMPLETE (END verified)` |
| `eavesdrop` | eavesdropping | `COMPLETE`. Mallory finds nothing in clear (movie name, HTTP headers, MP4 signature) |
| `flip` | modification | `ERROR INTEGRITY_FAILURE` |
| `drop` | deletion | `ERROR BAD_SEQUENCE ... (reordered or missing message)` |
| `dup` | replay | `ERROR BAD_SEQUENCE ... (replayed or duplicated message)` |
| `swap` | reordering | `ERROR BAD_SEQUENCE ... (reordered or missing message)` |
| `type` | change of the clear header (Type 4 to 5) | `ERROR INTEGRITY_FAILURE` |
| `inject` | forged block | `ERROR INTEGRITY_FAILURE` |
| `cut` | truncation (END removed) | `INCOMPLETE`, the stream is not accepted as complete |

### 9.3 Concurrent sessions (`ConcurrencyTest`)

Start the AS, one server and two proxies. Start the second proxy a few seconds after the first: two proxies of the same user started at the same instant send the same signature counter, and the AS refuses the second one (FIDO2 does the same for a cloned authenticator).
```powershell
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8080 localhost 8081 streamproxy/ciphersuites.txt alice@fct.unl.pt alice role=student
java -cp "streamproxy/out;lib/bcprov-jdk18on-1.86.jar" ProxySocketServer 8090 localhost 8081 streamproxy/suites-chacha.txt alice@fct.unl.pt alice role=student
java -cp "tools/out;lib/bcprov-jdk18on-1.86.jar" ConcurrencyTest streamserver/media 8080:dante.mp4 8090:dante.mp4 8080:dante.mp4
```
The downloads run first one after another and then all at once, and each movie is compared with the original (SHA-256). You should get `hash OK` for every client and `ALL 3 CONCURRENT STREAMS OK`.

### 9.4 Throughput per ciphersuite

Start the proxy with one of the ciphersuite files from section 7, do one warm-up download and then five measured ones:
```powershell
curl.exe -s -o NUL http://localhost:8080/video/dante.mp4
1..5 | ForEach-Object { curl.exe -s -o NUL -w '%{time_total} s  %{speed_download} B/s\n' http://localhost:8080/video/dante.mp4 }
```

### 9.5 Playout pacing (proxy options, from WA1)

| Option | Meaning |
|---|---|
| `-Ddelay=<ms>` | fixed pause before each 1024-byte block (the original `Thread.sleep`) |
| `-Drate=<kB/s>` | send at this average rate (1 kB = 1000 bytes) |
| `-Dburst=<kB>` | with `-Drate`: send the first kB of each request at full speed (fast start) |

In Windows PowerShell, put the options in quotes and before `-cp`: `java "-Drate=250" "-Dburst=2000" -cp ...`.

## 10. Results

| File(s) | Content |
|---|---|
| `results/wa2-handshake-test.txt` | the 11 handshake attacks |
| `results/wa2-ciphersuite-test.txt` | the 3 ciphersuites (crypto layer) |
| `results/wa2-ciphersuite-negotiation.txt` | the 5 negotiation tests from section 7 (with metrics and the HTTP 502) |
| `results/wa2-mallory-attacks.txt`, `results/wa2-mallory-proxy.txt` | the 9 stream attacks, as seen by Mallory and by the proxy |
| `results/wa2-auth-failures.txt` | wrong password, blocked account, `Unblock`, wrong attribute |
| `results/wa2-concurrency-test.txt` | concurrent sessions with two proxies and two ciphersuites |
| `results/wa2-throughput-*.txt` | throughput per ciphersuite |
| other files in `results/` | WA1 tests (crypto configurations, handshake, stream, Mallory, concurrency, pacing) |

## 11. Movies

| File | Size | Duration | Included |
|---|---|---|---|
| `dante.mp4` | 25.9 MB | 1 min 55 s | yes (came with the assignment) |
| `sintel.mp4` | 7.6 MB | 52 s | no. Sintel trailer 480p, Blender Foundation (CC BY), <https://durian.blender.org/download/> |
| `caminandes.mp4` | 126 MB | 2 min 26 s | no. *Caminandes: Gran Dillama*, Blender Foundation (CC BY), `caminandes_gran_dillama.mp4.zip` from <https://cdimage.debian.org/mirror/blender.org/demo/movies> |

You can add any MP4 your browser can play to `streamserver/media/` (file name without spaces).

## 12. Security notes and known limitations

* There are no static keys between proxy and Stream Server. Each session derives new keys from ephemeral ECDH, which gives forward secrecy. We removed the WA1 files `proxycrypto.config` and `sservercrypto.config`.
* Public keys (`as.pub`, `ss.pub`) are copied by hand. There are no X.509 certificates and no revocation.
* The token travels in clear in handshake Type 1. An eavesdropper can see the user's email and public key, but can't use the token without the user's private key.
* Private keys and `users.txt` are not protected on disk (PKCS#8 files without a password). `users.txt` stores Argon2id hashes, not passwords.
* `Enroll` and `Modify` take the password as a command line argument, so it can stay in the shell history. The proxy and `Login` read it from the console without echo.
* Seen nonces are kept in memory and are lost if a server restarts. A Type 1 replayed within 60 s would then reach the server, but the attacker can't produce a valid Type 3 without the proxy's ECDH private key.
* Clocks must be synchronised, since freshness uses a 60 s window.
* If the END message is removed after the HTTP headers were sent, the proxy detects it and reports `INCOMPLETE`, but the browser already has the `200 OK` and isn't told.
* Alert messages (Type 255) are not authenticated. An attacker on the path can already cut the connection, so this only affects the reason that gets reported.
* We don't provide Docker containers. The programs run directly with `java`.
