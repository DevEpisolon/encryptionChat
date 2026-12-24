# 🔒 Encrypted Chat

A small terminal chat app in Python where messages are encrypted on the sender's machine with AES-256-GCM, so the server that relays them can't read them.

![Server log, Alice and Bob](images/chat-demo.png)

![Red warning after a wrong password](images/wrong-password.png)

## Features

- Real-time group chat between multiple clients over TCP sockets
- Every message encrypted with AES-256-GCM, using a key derived from a shared room password
- A relay server that has no key: it logs a hex preview of the ciphertext to show what it sees
- Wrong passwords and tampered messages show a red warning instead of crashing
- `--insecure` mode that sends plaintext, for comparing the two in Wireshark
- Colored usernames, timestamps, join/leave notices, `/help` and `/quit`

## How it works

```mermaid
flowchart LR
    A["Alice (client)<br/>has the key"] -- ciphertext --> S["Server<br/>no key, only relays"]
    S -- ciphertext --> B["Bob (client)<br/>has the key"]
    S -- ciphertext --> C["Other clients"]
```

| File | Job |
|---|---|
| `server.py` | Accepts clients, relays each message to everyone else |
| `client.py` | Keyboard input, display, encrypting and decrypting |
| `crypto_utils.py` | `derive_key`, `encrypt`, `decrypt` |
| `tests/test_crypto.py` | Tests for the encryption helpers |

What happens when Alice sends "hello":

1. At startup, Alice and Bob each typed the room password. Each client turned it into the same 256-bit key. The password and key never leave their machines.
2. Alice's client encrypts "hello" with that key and a fresh random nonce.
3. It sends one line of JSON: `{"type": "msg", "encrypted": true, "body": "<hex of nonce + ciphertext + tag>"}`.
4. The server adds Alice's name and the time, logs a hex preview, and forwards the body unchanged.
5. Bob's client decrypts the body. If the check passes, it shows "hello"; if not, it shows a red warning.

TCP delivers a stream of bytes with no message boundaries, so each JSON packet ends with a newline to mark where it stops. The server runs one thread per client. Each client runs two threads: one reads the keyboard, the other waits for incoming messages.

## How the encryption works

**Password to key (PBKDF2).** AES needs a 256-bit key, not a password. PBKDF2-HMAC-SHA256 turns one into the other by repeating a hash 600,000 times. That is a short delay for a user logging in once, but it makes every guess slow for an attacker trying millions of passwords.

**Encrypting (AES-256-GCM).** AES-GCM scrambles the message with the key, and also produces a 16-byte *authentication tag*, which works like a tamper-evident seal.

**Nonces.** A nonce is a "number used once". Each message gets 12 new random bytes, so sending "hello" twice produces completely different ciphertext. The nonce isn't secret and travels with the message, but it must never repeat with the same key: reuse can reveal information about messages and let an attacker forge them.

**Why tampering is detected.** The tag is computed from the key, the nonce and the ciphertext. If even one bit changes, the tag no longer matches, and without the key an attacker can't compute a new one. A wrong password gives a wrong key, which fails the same check, so the client can't tell the two cases apart.

The algorithms come from the [`cryptography`](https://cryptography.io) library. None of them are implemented here.

## Security notes

This is a learning project, not a replacement for Signal.

| The server and network can see | They can't see |
|---|---|
| Usernames and IP addresses | Message content |
| When each message was sent | The room password |
| Message size (ciphertext is as long as the text) | The encryption key |

Limitations:

- **Shared password.** Anyone who has it can read everything, and one person can't be removed without changing it for everyone. The server sees ciphertext it can test password guesses against, so a weak password can still be cracked offline.
- **Fixed salt.** The salt is the same for every room, so two rooms with the same password share a key, and an attacker could precompute keys for common passwords. A random salt per room would fix this.
- **No forward secrecy.** One key protects everything. If the password leaks, all previously recorded messages can be decrypted.
- **No user authentication.** Names are just claims. The sender name and time aren't covered by the encryption either, so a malicious server could change them, or drop or replay messages.
- **Unencrypted control messages.** Join and leave notices, names and timestamps are sent as plaintext JSON.

## Wireshark comparison

1. Start Wireshark and capture on the loopback interface: `lo` on Linux, `lo0` on macOS, "Adapter for loopback traffic capture" on Windows (needs Npcap).
2. Set the display filter to `tcp.port == 5555`.
3. Start the server and two clients with `--insecure`, then send a message.
4. Right-click one of the packets and choose **Follow > TCP Stream**. The message is readable.
5. Restart both clients without `--insecure`, send the same message, and follow the new stream. The `body` is now hex, and its first characters match the preview in the server log.

Both screenshots show the same message from Alice, "hey, you still free to look at the lab report tonight?". The text column on the right is what someone on the network could read.

**With `--insecure`:** the message is readable.

![Plaintext message in Wireshark](images/wireshark-insecure.png)

**Encrypted:** the `body` is only hex.

![Encrypted message in Wireshark](images/wireshark-encrypted.png)

## How to run

Requires Python 3.10 or newer. Set up once:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Then open three terminals in the project folder and activate the environment in each:

```bash
# Terminal 1
python server.py

# Terminal 2
python client.py --name alice

# Terminal 3
python client.py --name bob
```

Enter the same room password in both clients. To send plaintext instead, add `--insecure` to both.

Run the tests:

```bash
pip install pytest
python -m pytest
```

## What I learned

- TCP is a byte stream, so an application has to define its own message boundaries.
- Data shared between threads, such as the server's client list, needs a lock.
- Encryption alone isn't enough. Authenticated encryption also proves the message wasn't changed.
- Encrypting content still leaves metadata visible: who is talking, when, and how much.

## Future improvements

- Per-user key exchange with X25519 instead of a shared password
- Forward secrecy, by changing keys regularly and deleting old ones
- User identities with signatures, so names can be verified
- A random salt per room
- A graphical interface
