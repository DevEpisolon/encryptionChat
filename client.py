"""Chat client: the main thread reads the keyboard, a second thread receives."""

import argparse
import json
import socket
import threading


def send_packet(sock, packet):
    sock.sendall((json.dumps(packet) + "\n").encode())


def receive_loop(reader):
    """Runs in a background thread and prints whatever the server sends."""
    try:
        for line in reader:
            packet = json.loads(line)
            if packet["type"] == "msg":
                print(f"{packet['time']} {packet['sender']}: {packet['body']}")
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
    args = parser.parse_args()

    sock = socket.create_connection((args.host, args.port))
    reader = sock.makefile("rb")
    send_packet(sock, {"type": "join", "name": args.name})
    reply = json.loads(reader.readline())
    if reply["type"] == "error":
        raise SystemExit(reply["text"])

    threading.Thread(target=receive_loop, args=(reader,), daemon=True).start()
    try:
        while (text := input()) != "/quit":
            if text:
                send_packet(sock, {"type": "msg", "body": text})
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    sock.close()


if __name__ == "__main__":
    main()
