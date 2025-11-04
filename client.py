import socket
import threading
from crypto_utils import (
    generate_private_key, generate_public_key,
    compute_shared_key, encrypt_message, decrypt_message
)
import struct

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 5000

def send_msg(sock, data):
    length = struct.pack('>I', len(data))
    sock.sendall(length + data)

def recv_msg(sock):
    raw_len = sock.recv(4)
    if not raw_len:
        return None
    msg_len = struct.unpack('>I', raw_len)[0]
    data = b''
    while len(data) < msg_len:
        packet = sock.recv(msg_len - len(data))
        if not packet:
            return None
        data += packet
    return data

def handle_receive(sock, aes_key):
    while True:
        data = recv_msg(sock)
        if not data:
            break
        try:
            decrypted = decrypt_message(data.decode(), aes_key)
            print(f"\nServer: {decrypted}\nYou: ", end="")
        except:
            print("\n[CLIENT] Error decrypting message")

def handle_send(sock, aes_key):
    while True:
        msg = input("You: ")
        if not msg.strip():
            continue
        encrypted = encrypt_message(msg, aes_key)
        send_msg(sock, encrypted.encode())

def main():
    print("=" * 40)
    print("        SECURE CHAT CLIENT        ")
    print("=" * 40)
    print(f"[CLIENT] Connecting to {SERVER_HOST}:{SERVER_PORT}...\n")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        print("[CLIENT] Connected successfully!")
        print("[CLIENT] Performing key exchange...")

        # Diffie–Hellman Key Exchange
        server_pub = int(recv_msg(s).decode())
        priv = generate_private_key()
        pub = generate_public_key(priv)
        send_msg(s, str(pub).encode())
        aes_key = compute_shared_key(server_pub, priv)

        print("[CLIENT] Shared key established successfully!")
        print("-" * 40)
        print("       🔐 Secure Chat Started       ")
        print("-" * 40)

        # Start threads
        threading.Thread(target=handle_receive, args=(s, aes_key), daemon=True).start()
        handle_send(s, aes_key)

if __name__ == "__main__":
    main()
