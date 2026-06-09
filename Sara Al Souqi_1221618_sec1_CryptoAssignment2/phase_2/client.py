import socket
from protocol import *


def main():
    HOST = "127.0.0.1"
    PORT = 5050

    # connect
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print("[Client] Connected")

    # generate RSA
    client_pub, client_priv = RSA_128()
    print("[Client] RSA Keys generated")
    print("[CLIENT] RSA public key:")
    print("         N (hex, first 32 chars):", hex(client_pub["N"])[2:34], "...")
    print("         e =", client_pub["e"])


    # send RSA public key to server
    send_json(sock, {
        "type": "RSA_PUB",
        "N": str(client_pub["N"]),
        "e": int(client_pub["e"])
    })
    print("[Client] Sent RSA public key")

    # receive server RSA public key
    msg = recv_json(sock)
    if msg.get("type") != "RSA_PUB":
        raise ValueError("Expected RSA_PUB from server")
    server_pub = {
        "N": int(msg["N"]),
        "e": int(msg["e"])
    }
    print("[Client] Received server RSA public key")

    # receive DH params (p,q,g) from server
    msg = recv_json(sock)
    if msg.get("type") != "DH_PARAMS":
        raise ValueError("Expected DH_PARAMS from server")
    p = int(msg["p"])
    q = int(msg["q"])
    g = int(msg["g"])
    print("[Client] Received DH params (p,q,g)")
    print("         p bits =", p.bit_length())

    # generate DH ephemeral A,a
    A, a = DH_Ephemeral_Key(p, g)
    print("[CLIENT] DH public value A:")
    print("         A (hex, first 32 chars):", hex(A)[2:34], "...")
    print("         A bits:", A.bit_length())


    # sign bundle (p|g|A) with client RSA private key
    bundleA = dh_bundle_bytes(p, g, A)
    sigA = RSA_Sig(bundleA, client_priv)

    # send A + signature
    send_json(sock, {
        "type": "DH_A",
        "A": str(A),
        "sig": sigA
    })
    print("[Client] Sent DH public A + signature")

    # receive B + signature from server
    msg = recv_json(sock)
    if msg.get("type") != "DH_B":
        raise ValueError("Expected DH_B from server")
    B = int(msg["B"])
    sigB = msg["sig"]
    print("[Client] Received DH public B + signature")

    # verify server signature on (p|g|B)
    bundleB = dh_bundle_bytes(p, g, B)
    if not RSA_verify(bundleB, sigB, server_pub):
        raise ValueError("Server signature invalid (possible MITM)")
    print("[Client] Server signature verified")

    # derive shared secret + session key
    shared = DH_shared_secret(p, B, a)       # bytes
    session_key = derive_AES_key(shared)     # 16 bytes
    print("[Client] Session key derived")
    print("         AES key (first 8 bytes hex):", session_key[:8].hex())

    # secure messaging 
    plaintext = "Hello from Client (Phase 2 secure channel)!"
    Encryption(sock, plaintext, session_key)
    print("[Client] Sent encrypted message")

    # receive encrypted reply 
    try:
        reply = Decryption(sock, session_key)
        print("[Client] Decrypted reply:", reply)
    except Exception as e:
        print("[Client] Secure channel aborted:", e)


    sock.close()
    print("[Client] Done")


if __name__ == "__main__":
    main()







