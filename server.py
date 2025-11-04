import socket
import threading
from crypto_utils import (
    generate_private_key, generate_public_key,
    compute_shared_key, encrypt_message, decrypt_message
)
import struct

HOST = '127.0.0.1'
PORT = 5000

def send_msg(conn, data):
    length = struct.pack('>I', len(data))
    conn.sendall(length + data)

def recv_msg(conn):
    raw_len = conn.recv(4)
    if not raw_len:
        return None
    msg_len = struct.unpack('>I', raw_len)[0]
    data = b''
    while len(data) < msg_len:
        packet = conn.recv(msg_len - len(data))
        if not packet:
            return None
        data += packet
    return data

def handle_receive(conn, aes_key):
    while True:
        data = recv_msg(conn)
        if not data:
            break
        try:
            decrypted = decrypt_message(data.decode(), aes_key)
            print(f"\nClient: {decrypted}\nYou: ", end="")
        except:
            print("\n[SERVER] Error decrypting message")

def handle_send(conn, aes_key):
    while True:
        msg = input("You: ")
        if not msg.strip():
            continue
        encrypted = encrypt_message(msg, aes_key)
        send_msg(conn, encrypted.encode())

def main():
    print("=" * 40)
    print("        SECURE CHAT SERVER        ")
    print("=" * 40)
    print(f"[SERVER] Waiting for connection on {HOST}:{PORT}...\n")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen(1)
        conn, addr = s.accept()
        print(f"[SERVER] Connected with {addr}")
        print("[SERVER] Performing key exchange...")

        # Diffie–Hellman Key Exchange
        priv = generate_private_key()
        pub = generate_public_key(priv)
        send_msg(conn, str(pub).encode())
        client_pub = int(recv_msg(conn).decode())
        aes_key = compute_shared_key(client_pub, priv)

        print("[SERVER] Shared key established successfully!")
        print("-" * 40)
        print("       🔐 Secure Chat Started       ")
        print("-" * 40)

        # Start threads
        threading.Thread(target=handle_receive, args=(conn, aes_key), daemon=True).start()
        handle_send(conn, aes_key)

if __name__ == "__main__":
    main()
