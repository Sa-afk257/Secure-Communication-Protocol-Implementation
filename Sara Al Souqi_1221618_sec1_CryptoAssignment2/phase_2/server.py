import socket
from protocol import *

def handle_client(conn: socket.socket, addr):
    print(f"[Server] Client connected: {addr}")

    # Generate Server RSA
    server_pub, server_priv = RSA_128()
    print("[Server] RSA generated")

    # Receive Client RSA public key
    msg = recv_json(conn)
    if msg.get("type") != "RSA_PUB":
        raise ValueError("Expected RSA_PUB from client")
    client_pub = {
        "N": int(msg["N"]),
        "e": int(msg["e"])
    }
    print("[Server] Received client RSA public key")

    # Send Server RSA public key to client
    send_json(conn, {
        "type": "RSA_PUB",
        "N": str(server_pub["N"]),
        "e": int(server_pub["e"])
    })
    print("[Server] Sent server RSA public key")

    # Generate DH parameters: safe prime p (1024-bit) + generator g
    p, q = generate_safe_prime(256)
    g = find_generator(p, q)
    print("[Server] DH params generated (safe prime)")
    print("         p bits =", p.bit_length())

    # Send DH params to client
    send_json(conn, {
        "type": "DH_PARAMS",
        "p": str(p),
        "q": str(q),
        "g": str(g)
    })
    print("[Server] Sent DH params (p,q,g)")

    # Receive client's DH public A + signature
    msg = recv_json(conn)
    if msg.get("type") != "DH_A":
        raise ValueError("Expected DH_A from client")
    A = int(msg["A"])
    sigA = msg["sig"]
    print("[Server] Received DH public A + signature")
    print("         A (hex, first 32 chars):", hex(A)[2:34], "...")

    # Verify client's signature on (p|g|A)
    bundleA = dh_bundle_bytes(p, g, A)
    if not RSA_verify(bundleA, sigA, client_pub):
        raise ValueError("Client signature invalid (possible MITM)")
    print("[Server] Client signature verified")

    # Generate server DH ephemeral B,b
    B, b = DH_Ephemeral_Key(p, g)

    # Sign (p|g|B) with server private key
    bundleB = dh_bundle_bytes(p, g, B)
    sigB = RSA_Sig(bundleB, server_priv)

    # Send B + signature to client
    send_json(conn, {
        "type": "DH_B",
        "B": str(B),
        "sig": sigB
    })
    print("[Server] Sent DH public B + signature")
    print("         B (hex, first 32 chars):", hex(B)[2:34], "...")

    # Derive shared secret + session key
    shared = DH_shared_secret(p, A, b)      # bytes
    session_key = derive_AES_key(shared)    # 16 bytes
    print("[Server] Session key derived")
    print("         AES key (first 8 bytes hex):", session_key[:8].hex())

    # Receive secure message from client (AES-CBC + HMAC)
    client_text = Decryption(conn, session_key)
    print("[Server] Decrypted client message:", client_text)

    # Reply securely
    reply = "Hello from Server (Phase 2 secure channel established)"
    Encryption(conn, reply, session_key)
    print("[Server] Sent encrypted reply")

    conn.close()
    print("[Server] Connection closed")


def main():
    HOST = "0.0.0.0"
    PORT = 5050

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(1)
    print(f"[Server] Listening on {HOST}:{PORT} ...")

    conn, addr = s.accept()
    try:
        handle_client(conn, addr)
    except Exception as e:
        print("[Server] ERROR:", e)
        try:
            conn.close()
        except:
            pass
    finally:
        s.close()


if __name__ == "__main__":
    main()







