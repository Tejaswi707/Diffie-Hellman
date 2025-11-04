Secure Chat (Diffie-Hellman + AES demo)

Requirements:
- Python 3.8+
- pip install -r requirements.txt

How to run:
1. Open a terminal, go to project folder.
2. Start server:
   python server.py
3. Open another terminal and start client:
   python client.py

Type messages in either terminal. Messages are encrypted over the socket.
Note: For production use, use well-known safe primes (RFC 3526), authentication, and other hardening.
