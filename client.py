"""Chat client: the main thread reads the keyboard, a second thread receives."""

import argparse
import json
import socket
import sys
import threading
from getpass import getpass

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from crypto_utils import DecryptionError, decrypt, derive_key, encrypt

try:
    import readline  # better line editing, and lets us redraw half-typed input
except ImportError:  # not available on Windows
    readline = None

MAX_MESSAGE = 2000  # characters
NAME_COLORS = ["cyan", "green", "magenta", "yellow", "blue", "bright_cyan"]
HELP = "/help  show this help\n/quit  leave the chat\nAnything else is sent as a message."

console = Console(highlight=False)
disconnected = threading.Event()  # set by the receiver thread, read by the main thread


# --- Network and encryption ---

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


# --- Display ---

def clean(text):
    """Drop control characters, so a message can't send commands to our terminal."""
    return "".join(ch for ch in text if ch.isprintable())


def styled_name(name):
    """Give each user a color that is the same on every screen."""
    color = NAME_COLORS[sum(name.encode()) % len(NAME_COLORS)]
    return Text(clean(name), style=f"bold {color}")


def show_banner(name, key):
    title = Text("Encrypted Chat\n", style="bold")
    if key is None:
        title.append("⚠ INSECURE MODE: messages are sent as plaintext", style="bold red")
    else:
        title.append("🔒 AES-256-GCM encrypted", style="green")
    title.append("\nConnected as ").append_text(styled_name(name))
    title.append(". Type /help for commands.")
    console.print(Panel(title, border_style="red" if key is None else "green", expand=False))


def show_packet(packet, key):
    kind = packet["type"]
    if kind == "msg":
        line = Text(f"[{clean(packet['time'])}] ", style="dim")
        line = Text.assemble(line, styled_name(packet["sender"]), ": ")
        try:
            line.append(clean(decode_body(key, packet["body"])))
        except DecryptionError as error:
            line.append(f"⚠ could not decrypt: {error}", style="bold red")
    elif kind == "join":
        line = Text.assemble(("→ ", "dim"), styled_name(packet["name"]), (" joined", "dim"))
    elif kind == "leave":
        line = Text.assemble(("← ", "dim"), styled_name(packet["name"]), (" left", "dim"))
    else:
        return
    console.print(line)


def receive_loop(reader, key, prompt):
    """Runs in a background thread and shows whatever the server sends."""
    interactive = sys.stdout.isatty()
    try:
        for line in reader:
            if interactive:  # erase the prompt before printing over it
                print("\r\033[K", end="")
            show_packet(json.loads(line), key)
            if interactive:  # put the prompt and any half-typed text back
                typed = readline.get_line_buffer() if readline else ""
                print(prompt + typed, end="", flush=True)
    except (OSError, ValueError, KeyError):
        pass  # connection dropped or the server sent invalid data
    disconnected.set()
    console.print("\nDisconnected from server. Press Enter to exit.", style="bold red")


# --- Startup and keyboard input ---

def connect(host, port, name):
    """Connect and join. Returns the socket, a line reader and who is online."""
    try:
        sock = socket.create_connection((host, port))
        reader = sock.makefile("rb")
        send_packet(sock, {"type": "join", "name": name})
        reply = json.loads(reader.readline())
    except (OSError, ValueError) as error:
        raise SystemExit(f"Could not connect to {host}:{port}: {error}")
    if reply["type"] == "error":
        raise SystemExit(clean(reply["text"]))
    return sock, reader, reply["users"]


def input_loop(sock, key, prompt):
    """Runs in the main thread until the user quits."""
    while True:
        text = input(prompt).strip()
        if text == "/quit" or disconnected.is_set():
            return
        elif text == "/help":
            console.print(HELP, style="dim")
        elif text.startswith("/"):
            console.print("Unknown command. Try /help.", style="yellow")
        elif len(text) > MAX_MESSAGE:
            console.print(f"Message too long (max {MAX_MESSAGE} characters).", style="yellow")
        elif text:
            send_packet(sock, {"type": "msg", "encrypted": key is not None,
                               "body": encode_body(key, text)})


def main():
    parser = argparse.ArgumentParser(description="Encrypted chat client")
    parser.add_argument("--name", required=True, help="your username")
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

    sock, reader, users = connect(args.host, args.port, args.name)
    show_banner(args.name, key)
    if users:
        console.print(Text("Online: ", style="dim").append(clean(", ".join(users))))

    prompt = f"{args.name}> "
    threading.Thread(target=receive_loop, args=(reader, key, prompt), daemon=True).start()
    try:
        input_loop(sock, key, prompt)
    except (EOFError, KeyboardInterrupt, OSError):
        pass  # Ctrl+D, Ctrl+C or a lost connection: just exit


if __name__ == "__main__":
    main()
