import socket
from Phase_I_EstablishingEncryptedCommunication import (
    derive_aes_key, recv_frame, Decrypt_message_CBC, STUDENT_ID
)

HOST = "127.0.0.1"
PORT = 5000

def main():
    AES_KEY = derive_aes_key(STUDENT_ID)
    print("[SERVER] AES key (hex):", AES_KEY.hex())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind((HOST, PORT))
        server.listen(1)
        print(f"[SERVER] Listening on {HOST}:{PORT} ...")

        # Accept ONE connection only
        conn, addr = server.accept()
        with conn:
            print("\n" + "="*60)
            print("[SERVER] Connected:", addr)

            # Receive IV||CT
            packet = recv_frame(conn)
            if len(packet) < 16 or (len(packet) - 16) % 16 != 0:
                raise ValueError("Invalid packet format (IV||CT)")

            iv = packet[:16]
            ciphertext = packet[16:]

            print("[SERVER] Packet length:", len(packet))
            print("[SERVER] IV (hex):", iv.hex())
            print("[SERVER] Ciphertext (hex):", ciphertext.hex())

            # Decrypt
            plaintext_bytes = Decrypt_message_CBC(packet, AES_KEY)
            plaintext_text = plaintext_bytes.decode("utf-8", errors="ignore")

            print("[SERVER] Decrypted plaintext bytes:", plaintext_bytes)
            print("[SERVER] Decrypted plaintext:", plaintext_text)
            print("="*60)

    print("[SERVER] Done. Connection closed and server stopped.")

if __name__ == "__main__":
    main()
