import socket
from Phase_I_EstablishingEncryptedCommunication import (
    derive_aes_key,
    send_frame,
    Encrypt_message_CBC,
    STUDENT_ID
)

HOST = "127.0.0.1"
PORT = 5000


def main():
    # Derive AES-128 key from student ID
    AES_KEY = derive_aes_key(STUDENT_ID)

    # Plaintext message (convert to bytes)
    msg = "fatimah"
    plaintext = msg.encode("utf-8")

    # Encrypt using AES-128 CBC (returns IV || CIPHERTEXT)
    print("="*60)
    print("[CLIENT] AES key (hex):", AES_KEY.hex())
    print("[CLIENT] Plaintext:", msg)
    print("[CLIENT] Plaintext bytes:", plaintext)
    print("[CLIENT] Plaintext length:", len(plaintext))

    print("-"*60)
    print("[CLIENT] Generating random IV and encrypting using AES-CBC...")
    print("-"*60)

    packet = Encrypt_message_CBC(plaintext, AES_KEY)

    iv = packet[:16]
    ciphertext = packet[16:]

    print("[CLIENT] IV (hex):", iv.hex())
    print("[CLIENT] Ciphertext (hex):", ciphertext.hex())
    print("[CLIENT] Ciphertext length:", len(ciphertext))
    print("[CLIENT] Total packet length (IV + CT):", len(packet))
    print("="*60)

    # Send encrypted frame to server
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((HOST, PORT))
        send_frame(sock, packet)
        print("[CLIENT] Encrypted data sent successfully")


if __name__ == "__main__":
    main()
