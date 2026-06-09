import json, socket, struct, os, hashlib, base64, math, secrets, sys, hmac

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from phase_1.Phase_I_EstablishingEncryptedCommunication import *

TAG_LEN = 32
#--------------------- NETWORKING PART ----------------------------
def send_json(sock: socket.socket, obj: dict):
    
    json_text = json.dumps(obj)                 # Convert the Python dictionary into a JSON-formatted string
    data = json_text.encode("utf-8")            # Encode the JSON string into bytes, since sockets send raw bytes only
    sock.sendall(struct.pack("!I", len(data)))  # This allows the receiver to know exactly how many bytes to read
                                                # Send the message length first as a fixed 4-byte unsigned integer
                                                # "!I" means:
                                                #   ! → network byte order (big-endian)
                                                #   I → unsigned int (4 bytes)
    
    sock.sendall(data)                          # Send the actual JSON message bytes      

def recv_json(sock: socket.socket) -> dict:
    header = recv_exact(sock, 4)                   # Receive the first 4 bytes which represent the length of the JSON message
    if not header:                              # If no data is received, the connection was closed
        raise ConnectionError("Connection close")
    (n,) = struct.unpack("!I", header)          # Convert the 4-byte header from bytes to an integer (message length)
                                                # struct.unpack returns a tuple -> (n,) extracts the single integer value
    data = recv_exact(sock, n)                     # Receive exactly n bytes (the full JSON message)
    return json.loads(data.decode("utf-8"))     # Decode bytes into a UTF-8 string and convert JSON to a Python dictionary  

def bytes_to_string(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")   # Convert binary data (bytes) into a Base64-encoded string for JSON transmission

def string_to_bytes(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))   # Convert a Base64-encoded string back into the original binary data (bytes)

def sig_int_to_b64(sig_int: int, n: int) -> str:
    sig_len = (n.bit_length() + 7) // 8
    return bytes_to_string(sig_int.to_bytes(sig_len, "big"))

def b64_to_sig_int(sig_b64: str) -> int:
    return int.from_bytes(string_to_bytes(sig_b64), "big")
#-------------------------------------------------------------------------------

#--------------------------------- RSA PART ------------------------------------------
# Evaluate the multiplicative inverse
def EEA(a , b):              
    
    r0 , r1 = a , b 
    t0, t1 = 0, 1
    s0, s1 = 1, 0

    while r1 != 0:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        s0, s1 = s1, s0 - q * s1
        t0, t1 = t1, t0 - q * t1

    return s0 % b


def RSA_128():
    e = 65537
    while True:
        p = generator_prime(64)
        q = generator_prime(64)
        if p == q:
            continue

        N = p * q
        phi_N = (p - 1)*(q - 1)
        
        if math.gcd(e , phi_N) != 1:
            continue
        d = EEA(e , phi_N)
        pub = {"N": N, "e": e}
        priv = {"N": N, "d": d}
        return pub, priv

    
def generator_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1      # random odd number with top bit set
        if Miller_Rabin_Primality_Test(p):
            return p


def Miller_Rabin_Primality_Test(p_prime: int, s: int = 11) -> bool:
    
    if p_prime < 2:
        return False
    if p_prime in (2, 3):
        return True
    if p_prime % 2 == 0:
        return False
    
    # write p̃ − 1 = 2^u · r , where r is odd
    r = p_prime - 1
    u = 0
    while r % 2 == 0:
        r //= 2
        u += 1

    for i in range(1, s + 1):
        a = secrets.randbelow(p_prime - 3) + 2  # choose random a ∈ {2, 3, …, p̃ − 2}
        z = pow(a, r , p_prime)                 # z = a^r mod p̃

        if z != 1 and z != (p_prime - 1):
            for j in range(1 , u):              # z = z^2 mod p̃
                z = pow(z, 2, p_prime)
                if z == 1:                      # IF z = 1 THEN RETURN (p̃ is composite)
                    return False
            if z != (p_prime - 1):              # IF z ≠ p̃ − 1 THEN RETURN (p̃ is composite)
                return False
    return True                                 # RETURN (p̃ is likely a prime)
                

def sha256_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big")

def RSA_Sig(message: bytes, priv: dict) -> str:
    hash_message = sha256_int(message)
    sig_int = pow(hash_message % priv["N"], priv["d"], priv["N"])
    return sig_int_to_b64(sig_int, priv["N"])   # send as base64  

def RSA_verify(message: bytes, sig_b64: str, pub: dict) -> bool:
    hash_message = sha256_int(message)
    sig_int = b64_to_sig_int(sig_b64)
    recovered = pow(sig_int, pub["e"], pub["N"])
    return recovered == (hash_message % pub["N"])

# -----------------------------------------------------------------------------------

#------------------------------ DH PART ------------------------------------------

def DH_Ephemeral_Key(p: int, g: int):
    a = secrets.randbelow(p - 3) + 2
    A = pow(g, a , p)
    return A , a

def DH_shared_secret(p: int, pub_key: int, priv_key: int) -> bytes:
    s = pow(pub_key, priv_key, p)                                   # s = g^ab mod p
    return s.to_bytes((p.bit_length() + 7) // 8, "big")             # convert from int to bytes

def generate_safe_prime(bits: int) -> tuple[int, int]:
    """
    Generate (p, q) such that p = 2q + 1 and both p and q are prime.
    Suitable for 1024-bit DH: p is 1024-bit, q is 1023-bit.
    """
    if bits < 64:
        raise ValueError("bits too small")
    while True:
        q = generator_prime(bits - 1)     
        p = 2 * q + 1
        if Miller_Rabin_Primality_Test(p):
            return p, q
        
def is_generator(g: int, p: int, q: int) -> bool:
    if p <= 2:
        return False

    g %= p
    if g in (0, 1):
        return False

    phi = p - 1
    return (pow(g, phi // 2, p) != 1) and (pow(g, phi // q, p) != 1)

def find_generator(p: int, q: int) -> int:
    for g in range(2, 5000):
        if is_generator(g, p, q):
            return g
    raise ValueError("No generator found.")

def dh_bundle_bytes(p: int, g: int, A: int) -> bytes:
    return f"{p}|{g}|{A}".encode("utf-8")


# -----------------------------------------------------------------------------------

#--------------------------------- AES PART -------------------------------------------
  
def derive_AES_key(shared_secret: bytes) -> bytes:                  # for AES key
    return hashlib.sha256(shared_secret).digest()[:16]

def MAC_key(session_key: bytes) -> bytes:
    return hashlib.sha256(session_key + b"mac").digest()

def Encryption(sock, plaintext: str, session_key: bytes, tamper: bool = True) -> None:
    """
    Secure send:
      packet = IV||CIPHERTEXT  (AES-CBC, PKCS#7)  using Phase I code
      tag    = HMAC-SHA256(mac_key, packet)
      send_frame: (packet || tag)
      Send secure frame: (IV||CT)||HMAC
    """
    if isinstance(plaintext, str):
        plaintext_bytes = plaintext.encode("utf-8")
    else:
        plaintext_bytes = plaintext 

    # 1) Encrypt using your Phase I CBC (returns IV||CT)
    packet = Encrypt_message_CBC(plaintext_bytes, session_key)

    iv = packet[:16]
    ct = packet[16:]

    print("[SECURE-SEND] IV:", iv.hex())
    print("[SECURE-SEND] CT block1:", ct[:16].hex() if len(ct) >= 16 else "N/A")
    print("[SECURE-SEND] CT length:", len(ct))

    # 2) Compute HMAC over (IV||CT)
    key_mac = MAC_key(session_key)
    tag = hmac.new(key_mac, packet, hashlib.sha256).digest()
    
    if tamper:
        pkt = bytearray(packet)
        if len(pkt) > 20:
            pkt[20] ^= 0x01  # flip 1 bit inside ciphertext
        packet = bytes(pkt)

    # 3) Send (IV||CT||TAG)
    send_frame(sock, packet + tag)


def Decryption(sock, session_key: bytes) -> str:
    """
    Secure receive:
      receive: (IV||CT||TAG)
      verify HMAC first
      decrypt using Phase I CBC
      return plaintext as string
    """
    data = recv_frame(sock)

    # Must contain at least IV(16) + TAG(32)
    if len(data) < 16 + TAG_LEN:
        raise ValueError("Invalid secure frame length")

    packet = data[:-TAG_LEN]   # IV||CT
    tag = data[-TAG_LEN:]      # HMAC tag

    # Validate packet format: IV present + ciphertext multiple of 16
    if len(packet) < 16:
        raise ValueError("Missing IV")
    if (len(packet) - 16) % 16 != 0:
        raise ValueError("Invalid ciphertext length (not multiple of 16)")
    iv = packet[:16]
    ct = packet[16:]

    print("[SECURE-RECV] IV:", iv.hex())
    print("[SECURE-RECV] CT block1:", ct[:16].hex() if len(ct) >= 16 else "N/A")
    print("[SECURE-RECV] CT length:", len(ct))
    print("[SECURE-RECV] Verifying HMAC before decrypt...")


    # 1) Verify tag BEFORE decrypt (Integrity)
    k_mac = MAC_key(session_key)
    expected = hmac.new(k_mac, packet, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        print("[SECURE-RECV] HMAC FAILED ✘ (Tampering detected)")
        raise ValueError("Tampering detected (HMAC mismatch)")
    print("[SECURE-RECV] HMAC OK")

    # 2) Decrypt using Phase I CBC (returns bytes)
    plaintext_bytes = Decrypt_message_CBC(packet, session_key)

    # 3) Convert to string (for your protocol messages)
    return plaintext_bytes.decode("utf-8", errors="strict")

