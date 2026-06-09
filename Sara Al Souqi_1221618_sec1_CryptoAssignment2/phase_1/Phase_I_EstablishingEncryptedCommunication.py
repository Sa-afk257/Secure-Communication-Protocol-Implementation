import hashlib
import os
import struct

# ============================================================================================
# Phase I – Establishing Encrypted Communication (AES-128 CBC) – Implementation Summary
#
# Goal:
#   Build a secure message exchange over sockets by encrypting all transmitted data using
#   AES-128 in CBC mode with PKCS#7 padding, without using any external cryptography library.
#
# What this code implements:
#   1) Key Derivation (Personalized Key):
#      - AES-128 key is derived from STUDENT_ID using MD5:
#          AES_Key = MD5(STUDENT_ID)  -> 16 bytes (128 bits)
#
#   2) Socket Framing (Reliable transmission):
#      - send_frame(sock, data): sends 4-byte length header + payload
#      - recv_frame(sock): reads exactly 4 bytes length then reads payload fully
#      - recv_exact(): helper to guarantee receiving exactly N bytes (handles TCP fragmentation)
#
#   3) PKCS#7 Padding:
#      - PKCS7_pad(): pads plaintext so its length becomes a multiple of 16 bytes (AES block size)
#      - PKCS7_unpad(): validates and removes padding after decryption
#
#   4) AES-128 Core (From Scratch):
#      - State operations:
#          AddRoundKey, ShiftRows, MixColumns (+ inverse versions)
#      - SubBytes / InvSubBytes:
#          Implemented without S-Box table:
#            * Multiplicative inverse in GF(2^8) using Polynomial Extended Euclidean Algorithm
#            * AES standard affine transform (and its inverse)
#      - Key Schedule (AES-128):
#          Expands 16-byte key into 44 words (11 round keys) using RotWord, SubWord, Rcon
#      - AES_Encryption(): 10 rounds (last round without MixColumns)
#      - AES_Decryption(): inverse steps with InvShiftRows, InvSubBytes, InvMixColumns
#
#   5) CBC Mode (Message Encryption/Decryption):
#      - Encrypt_message_CBC(plaintext, key):
#          * Generates a fresh random IV (16 bytes) for every message using os.urandom(16)
#          * Pads plaintext using PKCS#7
#          * CBC rule:
#              C_i = AES( P_i XOR C_{i-1} )   where C_0 = IV
#          * Output format: IV || CIPHERTEXT (IV is prepended for receiver)
#
#      - Decrypt_message_CBC(iv||ciphertext, key):
#          * Splits IV from the first 16 bytes
#          * CBC rule:
#              P_i = AES_DEC( C_i ) XOR C_{i-1}
#          * Removes PKCS#7 padding to recover the original plaintext
#
# Security Notes:
#   - IV must be random and unique per message to avoid leaking patterns in CBC mode.
#   - The derived AES key stays constant per student (based on STUDENT_ID) as required.
#
# ============================================================================================


STUDENT_ID = "1221618"
def derive_aes_key(student_id: str) -> bytes:
    # MD5 output is exactly 16 bytes -> AES-128 key
    return hashlib.md5(student_id.encode("utf-8")).digest()

def reference_iv(student_id: str) -> bytes:
    return hashlib.sha256(student_id.encode("utf-8")).digest()[:16]

def send_frame(sock , data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_exact(sock , n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunck = sock.recv(n - len(buf))
        if not chunck:
            raise ConnectionError("Socket closed while receiving data")
        buf += chunck
    return buf

def recv_frame(sock) -> bytes:
    header = recv_exact(sock , 4)
    (length,) = struct.unpack("!I", header)
    return recv_exact(sock , length)

# ================================ AES Padding ===============================================

def PKCS7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Apply PKCS#7 padding to the input data.

    AES works on fixed-size blocks (16 bytes).
    If the data length is not a multiple of the block size,
    we append padding bytes.

    Each padding byte has a value equal to the number of
    padding bytes added.
    """

    # Calculate how many padding bytes are needed
    pad_len = block_size - (len(data) % block_size)

    # Create padding: pad_len bytes, each with value pad_len
    padding = bytes([pad_len]) * pad_len

    # Append padding to the original data
    return data + padding


def PKCS7_unpad(padded_data: bytes, block_size: int = 16) -> bytes:
    """
    Remove PKCS#7 padding from the input data.

    The value of the last byte indicates how many padding
    bytes were added.
    """

    # Read the value of the last byte (padding length)
    pad_len = padded_data[-1]

    # Basic validation of padding length
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding")

    # Verify that all padding bytes have the same value
    if padded_data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding")

    # Remove the padding bytes and return the original data
    return padded_data[:-pad_len]

# ================================ AES Add Round key (Enc/Dec) ===============================================

def add_round_key(state, round_key):
    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_key[r][c]
    return state

# ================================ AES SubByte (Enc/Dec) ===============================================
#   SubByte(b) = Affine( inverse_GF(2^8)(b) )
# Using:
#   - Polynomial EEA for inverse
#   - Affine mapping (AES standard)
# No S-Box lookup table.
# ================================

AES_MOD = 0x11B   # AES irreducible polynomial: x^8 + x^4 + x^3 + x + 1

# polynomial degree
def poly_deg(p: int) -> int:
    """
    Return degree of polynomial p over GF(2).
    p is represented as an integer bitmask.
    Example:
      p = 0b1011000  -> degree = 6 (highest set bit index)
      p = 0          -> degree = -1 (no terms)
    """
    if p == 0:
        return -1
    return p.bit_length() - 1

# polynomial long division over GF(2): a = q*b XOR r
def poly_divmod(a: int, b: int) -> tuple[int, int]:
    """
    Polynomial division over GF(2):
      returns (q, r) such that:
        a = q*b XOR r   and deg(r) < deg(b)
    We use XOR because in GF(2): subtraction == addition == XOR.
    """
    if b == 0:
        raise ZeroDivisionError("polynomial division by zero")

    q = 0            # quotient starts at 0
    r = a            # remainder starts at a
    db = poly_deg(b) # degree of divisor b

    # While deg(r) >= deg(b), we can cancel the top term of r using b
    while r != 0 and poly_deg(r) >= db:

        # shift tells us how much we need to align b's highest term with r's highest term
        shift = poly_deg(r) - db

        # Add x^shift to quotient (XOR because we are in GF(2))
        q ^= (1 << shift)

        # r = r - (b*x^shift)  -> in GF(2) it's XOR
        r ^= (b << shift)

    return q, r

# Polynomial multiplication (without reduction)
def poly_mul(a: int, b: int) -> int:
    """
    Multiply two polynomials over GF(2) (NO reduction).
    Example:
      a=0b101 (x^2+1), b=0b11 (x+1)
      result = (x^2+1)(x+1)=x^3+x^2+x+1 -> 0b1111
    """
    res = 0
    i = 0
    while b:
        if b & 1:
            res ^= (a << i)  # add shifted a if current bit in b is 1
        b >>= 1
        i += 1
    return res


def poly_mod(a: int, mod: int = AES_MOD) -> int:
    """
    Reduce polynomial 'a' modulo 'mod' using division:
      a mod mod = remainder of (a ÷ mod)
    """
    _, r = poly_divmod(a, mod)
    return r

# Inverse in GF(2^8) using Polynomial EEA
def GF_INV_EEA(a: int, Irr_poly: int = AES_MOD) -> int:
    """
    Compute multiplicative inverse of byte 'a' in GF(2^8) modulo 'Irr_poly'
    using Polynomial Extended Euclidean Algorithm (EEA).

    If a == 0 -> inverse does not exist, we return 0 (AES convention for S-Box building).
    """
    a &= 0xFF
    if a == 0:
        return 0

    # r0 = Irr_poly m(x)
    # r1 = a(x)
    r0, r1 = Irr_poly, a

    # the corresponding 't' is the inverse of a modulo Irr_poly.
    t0, t1 = 0, 1

    # Loop until r1 == 1 (gcd == 1)
    while r1 != 1:
        # Divide r0 by r1 to get quotient q and remainder r2
        q, r2 = poly_divmod(r0, r1)

        # Update remainders (like standard EEA):
        # r0 <- r1
        # r1 <- r2
        r0, r1 = r1, r2

        # If remainder becomes 0 => no inverse
        if r1 == 0:
            raise ValueError("No inverse exists (a and mod are not coprime)")

        # Update t:
        # t2 = t0 - q*t1
        # In GF(2): '-' is XOR, so:
        # t2 = t0 XOR (q*t1)
        #
        # Important: q is a polynomial (could be > 8 bits),
        # so we do polynomial multiply (no reduction), then reduce Irr_poly.
        qt1 = poly_mul(q, t1)          # polynomial multiply
        t2 = t0 ^ qt1              # XOR update
        t0, t1 = t1, t2                # shift forward

    # When r1 == 1, t1 is the inverse of a modulo Irr_poly.
    return poly_mod(t1, Irr_poly) & 0xFF


# Affine mapping for AES S-Box
def ROT_L8(x: int, n: int) -> int:
    """
    Rotate-left an 8-bit value by n bits.
    Example:
      x=0b10000001 (0x81), rotl by 1 -> 0b00000011 (0x03)
    """
    return ((x << n) | (x >> (8 - n))) & 0xFF


def affine_map(x: int) -> int:
    """
    AES affine transform:
      y = x XOR (x<<<1) XOR (x<<<2) XOR (x<<<3) XOR (x<<<4) XOR 0x63
    """
    x &= 0xFF
    return (x ^
            ROT_L8(x, 1) ^
            ROT_L8(x, 2) ^
            ROT_L8(x, 3) ^
            ROT_L8(x, 4) ^
            0x63) & 0xFF

# SubByte: inverse then affine
def Byte_substitution(b: int) -> int:
    """
    AES SubByte:
      inv = inverse_GF(2^8)(b)
      out = affine(inv)
    """
    inv = GF_INV_EEA(b, AES_MOD)
    return affine_map(inv)


def inv_affine_map(y: int) -> int:
    y &= 0xFF
    return (ROT_L8(y, 1) ^
            ROT_L8(y, 3) ^
            ROT_L8(y, 6) ^
            0x05) & 0xFF

def inv_byte_substitution(b: int) -> int:
    """
    AES InvSubByte from scratch:
      x = inverse_affine(b)
      out = inverse_GF(x)
    """
    x = inv_affine_map(b)
    return GF_INV_EEA(x, AES_MOD)  # multiplicative inverse in GF(2^8)

# ================================ AES Shift Row (Enc/Dec) ===============================================

def shift_rows(state):
    """
    AES ShiftRows (encryption)
    state is 4x4: state[row][col]
    """
    for r in range(1, 4):        # row 1,2,3
        for _ in range(r):       # shift left r times
            temp = state[r][0]
            state[r][0] = state[r][1]
            state[r][1] = state[r][2]
            state[r][2] = state[r][3]
            state[r][3] = temp
    return state


def Inv_shift_rows(state):
    """
    AES InvShiftRows (decryption)
    state is 4x4: state[row][col]
    """
    for r in range(1, 4):        # row 1,2,3
        for _ in range(r):       # shift right r times
            temp = state[r][3]
            state[r][3] = state[r][2]
            state[r][2] = state[r][1]
            state[r][1] = state[r][0]
            state[r][0] = temp
    return state


# ================================ AES Mix Column (Enc/Dec) ===============================================

def xtime(x):
    # multiply by 02 in GF(2^8) using AES_MOD 
    x %= 256
    carry = x & 0x80
    x = (x << 1) % 256          # keep it 8-bit without &0xFF
    if carry:
        x ^= 0x1B    # low 8 bits of 0x11B 
    return x

def mul(a, x):
    # multiply x by {01,02,03} in GF(2^8) (MixColumns needs only these)
    if a == 1:
        return x
    if a == 2:
        return xtime(x)
    if a == 3:
        return xtime(x) ^ x
    raise ValueError("MixColumns uses only multipliers 1,2,3")

MIX_MATRIX = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]

def mix_columns(state):
    """
    AES MixColumns for encryption.
    state is 4x4 in row-major form: state[row][col]
    Returns a NEW 4x4 state(out) 
    """
    out = []
    for i in range(4):
        out.append([0, 0, 0, 0])


    for c in range(4):  # for each column
        col = [state[r][c] for r in range(4)]

        for r in range(4):  # compute out[r][c]
            out[r][c] = (
                mul(MIX_MATRIX[r][0], col[0]) ^
                mul(MIX_MATRIX[r][1], col[1]) ^
                mul(MIX_MATRIX[r][2], col[2]) ^
                mul(MIX_MATRIX[r][3], col[3])
            )

    return out

# -------------------------- Inverse mix column ------------------------
def GF_mul(a, b):
    """
    Multiply two bytes a,b in GF(2^8) modulo AES_MOD (0x11B)
    using xtime 
    """
    a %= 256
    b %= 256
    res = 0
    while a:
        if a & 1:
            res ^= b
        b = xtime(b)   # multiply b by x (02)
        a >>= 1
    return res % 256

INV_MIX_MATRIX = [
    [14, 11, 13,  9],
    [ 9, 14, 11, 13],
    [13,  9, 14, 11],
    [11, 13,  9, 14],
]

def Inv_mix_columns(state):
    """
    AES InvMixColumns for decryption.
    state is 4x4 row-major: state[row][col]
    Returns a NEW 4x4 state(out)
    """
    out = [[0, 0, 0, 0] for _ in range(4)]

    for c in range(4):
        col = [state[r][c] for r in range(4)]

        for r in range(4):
            out[r][c] = (
                GF_mul(INV_MIX_MATRIX[r][0], col[0]) ^
                GF_mul(INV_MIX_MATRIX[r][1], col[1]) ^
                GF_mul(INV_MIX_MATRIX[r][2], col[2]) ^
                GF_mul(INV_MIX_MATRIX[r][3], col[3])
            ) % 256

    return out

# ================================ Key Schedule (AES-128) ===============================================

def rot_word(word_bytes):
    # word_bytes = [b0,b1,b2,b3] -> [b1,b2,b3,b0]
    return [word_bytes[1], word_bytes[2], word_bytes[3], word_bytes[0]]

def sub_word(word_bytes):
    # apply your SubByte to each byte
    return [Byte_substitution(b) for b in word_bytes]

def xor_words(w1, w2):
    # w1,w2 are 4-byte lists
    return [w1[0]^w2[0], w1[1]^w2[1], w1[2]^w2[2], w1[3]^w2[3]]

def RC_next(rc):
    # rc is one byte: 0x01 -> 0x02 -> 0x04 -> ...
    return xtime(rc)

def key_expansion_aes128(key16):
    """
    key16: list of 16 integers (0..255) OR bytes object of length 16
    returns: list W of 44 words, each word is [b0,b1,b2,b3]
    """
    if isinstance(key16, (bytes, bytearray)):
        key16 = list(key16)
    if len(key16) != 16:
        raise ValueError("AES-128 key must be 16 bytes")

    W = []
    for i in range(4):
        W.append([
            key16[4*i],
            key16[4*i + 1],
            key16[4*i + 2],
            key16[4*i + 3]
        ])

    rc = 0x01  # first RC byte

    for i in range(4, 44):
        temp = W[i - 1]

        if i % 4 == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            temp[0] ^= rc          # XOR rcon on first byte
            rc = RC_next(rc)     # update rcon for next round

        W.append(xor_words(W[i - 4], temp))

    return W

def bytes_to_state(block16):
    # block16: bytes or list length 16
    if isinstance(block16, (bytes, bytearray)):
        block16 = list(block16)
    if len(block16) != 16:
        raise ValueError("Block must be 16 bytes")

    # state[row][col] = block[col*4 + row]
    state = [[0]*4 for _ in range(4)]
    idx = 0
    for col in range(4):
        for row in range(4):
            state[row][col] = block16[idx]
            idx += 1
    return state

def state_to_bytes(state):
    out = []
    for col in range(4):
        for row in range(4):
            out.append(state[row][col] % 256)
    return bytes(out)

def round_key_matrix_from_W(W, round_index):
    """
    Convert expanded key words to a 4x4 round key matrix.
    Output format: rk[row][col]
    """
    rk = [[0]*4 for _ in range(4)]
    base = 4 * round_index   
    for col in range(4):          
        word = W[base + col]      # word = [b0, b1, b2, b3]
        for row in range(4):
            rk[row][col] = word[row]

    return rk

BLOCK_SIZE = 16

# ===================== SubBytes over one full State =====================

def sub_bytes_state(state):
    # state: 4x4
    for r in range(4):
        for c in range(4):
            state[r][c] = Byte_substitution(state[r][c])
    return state

def inv_sub_bytes_state(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = inv_byte_substitution(state[r][c])
    return state

# ===================== XOR blocks (16 bytes) =====================

def xor_block(a: bytes, b: bytes) -> bytes:
    return bytes([x ^ y for x, y in zip(a, b)])

# ===================== AES_Encryption / AES_Decryption =====================

def AES_Encryption(plaintext16: bytes, key16: bytes) -> bytes:
    W = key_expansion_aes128(key16)
    state = bytes_to_state(plaintext16)

    rk0 = round_key_matrix_from_W(W, 0)
    add_round_key(state, rk0)

    for rnd in range(1, 10):
        sub_bytes_state(state)
        shift_rows(state)
        state = mix_columns(state)
        rk = round_key_matrix_from_W(W, rnd)
        add_round_key(state, rk)

    sub_bytes_state(state)
    shift_rows(state)
    rk10 = round_key_matrix_from_W(W, 10)
    add_round_key(state, rk10)

    return state_to_bytes(state)


def AES_Decryption(ciphertext16: bytes, key16: bytes) -> bytes:
    W = key_expansion_aes128(key16)
    state = bytes_to_state(ciphertext16)

    rk10 = round_key_matrix_from_W(W, 10)
    add_round_key(state, rk10)

    for rnd in range(9, 0, -1):
        Inv_shift_rows(state)
        inv_sub_bytes_state(state)
        rk = round_key_matrix_from_W(W, rnd)
        add_round_key(state, rk)
        state = Inv_mix_columns(state)

    Inv_shift_rows(state)
    inv_sub_bytes_state(state)
    rk0 = round_key_matrix_from_W(W, 0)
    add_round_key(state, rk0)

    return state_to_bytes(state)

# ===================== AES-CBC Encryption/Decryption =====================

def Encrypt_message_CBC(plaintext: bytes, key16: bytes, iv16: bytes = None) -> bytes:
    """
    AES-128 CBC Encryption
    Output format: IV || CIPHERTEXT
    if iv16 is None -> random IV
    if iv16 provided -> deterministic test
    """

    if iv16 is not None and len(iv16) != 16:
        raise ValueError("IV must be exactly 16 bytes")
    
    iv = iv16 if iv16 is not None else os.urandom(16)       # fresh random IV
    padded = PKCS7_pad(plaintext, 16)   # PKCS#7 padding

    out = b""
    prev = iv

    for i in range(0, len(padded), 16):
        block = padded[i:i+16]
        x = xor_block(block, prev)
        c = AES_Encryption(x, key16)
        out += c
        prev = c

    return iv + out

def Decrypt_message_CBC(iv_and_ct: bytes, key16: bytes) -> bytes:
    """
    AES-128 CBC Decryption
    Input format: IV || CIPHERTEXT
    """
    if len(iv_and_ct) < 16:
        raise ValueError("Invalid input: missing IV")
    
    if (len(iv_and_ct) - 16) % 16 != 0:
        raise ValueError("Invalid ciphertext length")


    iv = iv_and_ct[:16]
    ciphertext = iv_and_ct[16:]

    out = b""
    prev = iv

    for i in range(0, len(ciphertext), 16):
        c = ciphertext[i:i+16]
        x = AES_Decryption(c, key16)
        p = xor_block(x, prev)
        out += p
        prev = c

    return PKCS7_unpad(out, 16)

