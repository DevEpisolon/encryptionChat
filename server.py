"""Chat server: accepts clients and relays each message to everyone else.

The server has no key and never imports crypto_utils, so for encrypted messages
all it can do is forward the bytes and show a hex preview of them.

Wire format: one JSON object per line (newline-delimited JSON over TCP).
"""

import argparse
import json
import socket
import threading
from datetime import datetime

from rich.console import Console
from rich.text import Text

MAX_LINE = 64 * 1024  # longest line we accept, so a client can't fill our memory

console = Console(highlight=False)

clients = {}  # socket -> username
clients_lock = threading.Lock()  # many threads use `clients`, so guard it


def send_packet(sock, packet):
    sock.sendall((json.dumps(packet) + "\n").encode())


def read_packet(reader):
    """Read one line and parse it. Returns None if the client disconnected."""
    line = reader.readline(MAX_LINE)
    if not line.endswith(b"\n"):  # empty = disconnected, partial = too long
        return None
    packet = json.loads(line)
    if not isinstance(packet, dict):
        raise ValueError("packet must be a JSON object")
    return packet


def broadcast(packet, sender):
    """Send a packet to every client except the sender."""
    with clients_lock:
        for sock in clients:
            if sock is not sender:
                try:
                    send_packet(sock, packet)
                except OSError:
                    pass  # that client is gone; its own thread will clean up


def register(sock, name):
    """Add a client. Returns an error message, or None on success."""
    if not isinstance(name, str) or not name.isalnum() or len(name) > 16:
        return "Name must be 1-16 letters or digits."
    with clients_lock:
        if name.lower() in (n.lower() for n in clients.values()):
            return f"The name '{name}' is already taken."
        send_packet(sock, {"type": "welcome", "users": list(clients.values())})
        clients[sock] = name
    return None


def log_message(name, time, packet):
    """Show who sent what and when. repr() (!r) makes control characters harmless."""
    body = packet["body"]
    line = Text.assemble((f"[{time}] ", "dim"), (name, "bold cyan"), " → ")
    if packet.get("encrypted"):
        line.append(f"ciphertext {body[:32]!r}… ({len(body) // 2} bytes)", style="green")
    else:
        line.append(f"PLAINTEXT {body[:60]!r}", style="bold red")
    console.print(line)


def handle_client(sock):
    """Runs in its own thread, one per client."""
    name = None
    try:
        reader = sock.makefile("rb")

        # The first packet must be a join request.
        packet = read_packet(reader)
        if packet is None or packet.get("type") != "join":
            return
        error = register(sock, packet.get("name"))
        if error:
            send_packet(sock, {"type": "error", "text": error})
            return
        name = packet["name"]
        console.print(f"→ {name} joined", style="dim")
        broadcast({"type": "join", "name": name}, sock)

        # After that, relay messages until the client disconnects.
        while (packet := read_packet(reader)) is not None:
            if packet.get("type") != "msg" or not isinstance(packet.get("body"), str):
                continue
            time = datetime.now().strftime("%H:%M:%S")
            log_message(name, time, packet)
            broadcast({"type": "msg", "sender": name, "time": time,
                       "body": packet["body"]}, sock)
    except (OSError, ValueError):
        pass  # connection dropped or sent invalid data: treat as a disconnect
    finally:
        with clients_lock:
            clients.pop(sock, None)
        sock.close()
        if name:
            console.print(f"← {name} left", style="dim")
            broadcast({"type": "leave", "name": name}, sock)


def main():
    parser = argparse.ArgumentParser(description="Encrypted chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5555)
    args = parser.parse_args()

    with socket.create_server((args.host, args.port)) as listener:
        console.print(f"Listening on {args.host}:{args.port} (Ctrl+C to stop)", style="bold")
        try:
            while True:
                sock, _ = listener.accept()
                threading.Thread(target=handle_client, args=(sock,), daemon=True).start()
        except KeyboardInterrupt:
            console.print("\nServer stopped.")


if __name__ == "__main__":
    main()
