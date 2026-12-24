"""Chat client: the main thread reads the keyboard, a second thread receives."""

import argparse
import json
import socket
import threading
from getpass import getpass

from crypto_utils import DecryptionError, decrypt, derive_key, encrypt


def send_packet(sock, packet):
    sock.sendall((json.dumps(packet) + "\n").encode())


def encode_body(key, text):
    """Text -> what goes on the wire. key is None in --insecure mode."""
    return text if key is None else encrypt(key, text).hex()


def decode_body(key, body):
    """What came off the wire -> text. Raises DecryptionError if it is not valid.

    With a key we always decrypt, whatever the packet claims about itself. That
    way nobody can trick a secure client into accepting plaintext.
    """
    if key is None:
        return body
    try:
        data = bytes.fromhex(body)
    except ValueError:
        raise DecryptionError("message was not encrypted") from None
    return decrypt(key, data)


def receive_loop(reader, key):
    """Runs in a background thread and prints whatever the server sends."""
    try:
        for line in reader:
            packet = json.loads(line)
            if packet["type"] == "msg":
                try:
                    text = decode_body(key, packet["body"])
                    print(f"{packet['time']} {packet['sender']}: {text}")
                except DecryptionError as error:
                    print(f"WARNING: can't read message from {packet['sender']}: {error}")
            elif packet["type"] == "join":
                print(f"{packet['name']} joined")
            elif packet["type"] == "leave":
                print(f"{packet['name']} left")
    except (OSError, ValueError):
        pass
    print("Disconnected. Press Enter to exit.")


def main():
    parser = argparse.ArgumentParser(description="Chat client")
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--insecure", action="store_true",
                        help="send plaintext (for the Wireshark comparison only)")
    args = parser.parse_args()

    key = None
    if not args.insecure:
        password = getpass("Room password: ")
        if not password:
            raise SystemExit("The room password can't be empty.")
        key = derive_key(password)

    sock = socket.create_connection((args.host, args.port))
    reader = sock.makefile("rb")
    send_packet(sock, {"type": "join", "name": args.name})
    reply = json.loads(reader.readline())
    if reply["type"] == "error":
        raise SystemExit(reply["text"])

    threading.Thread(target=receive_loop, args=(reader, key), daemon=True).start()
    try:
        while (text := input()) != "/quit":
            if text:
                send_packet(sock, {"type": "msg", "encrypted": key is not None,
                                   "body": encode_body(key, text)})
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    sock.close()


if __name__ == "__main__":
    main()
