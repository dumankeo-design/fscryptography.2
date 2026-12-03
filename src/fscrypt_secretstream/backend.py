 """Backend de cifrado streaming usando XChaCha20-Poly1305 SecretStream (libsodium)."""

from __future__ import annotations

from nacl.secret import SecretStream


class SecretStreamBackend:
    """
    Streaming AEAD basado en XChaCha20-Poly1305 (SecretStream de libsodium).

    Formato de archivo resultante:
        [HEADER 24 bytes] [seg1: ct+17B] [seg2: ct+17B] ... [segN: ct+17B, TAG_FINAL]

    - Bounded-memory: no buffer, procesa chunk a chunk.
    - Sin límite práctico de tamaño (counter 64-bit interno).
    """

    ALGORITHM = "XChaCha20-Poly1305-SecretStream"
    KEY_SIZE = SecretStream.KEY_SIZE        # 32
    HEADER_SIZE = SecretStream.HEADERBYTES  # 24
    TAG_SIZE = SecretStream.ABYTES          # 17

    def __init__(self) -> None:
        self._stream: SecretStream | None = None

    # ─── Cifrado ───────────────────────────────────────────────

    def init_encrypt(self, key: bytes) -> bytes:
        """Inicializa el stream de cifrado. Devuelve el header (24 bytes)."""
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"Key must be {self.KEY_SIZE} bytes, got {len(key)}")
        self._stream = SecretStream(key)
        return self._stream.initialize_push()

    def encrypt_segment(self, plaintext: bytes, ad: bytes = b"", *, final: bool = False) -> bytes:
        """Cifra un segmento. Devuelve ciphertext + tag (17 bytes extra)."""
        if self._stream is None:
            raise RuntimeError("Backend no inicializado: llama init_encrypt() primero")
        tag = SecretStream.TAG_FINAL if final else SecretStream.TAG_MESSAGE
        return self._stream.push_chunk(plaintext, tag=tag, ad=ad)

    # ─── Descifrado ─────────────────────────────────────────────

    def init_decrypt(self, key: bytes, header: bytes) -> None:
        """Inicializa el stream de descifrado con la clave y el header del archivo."""
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"Key must be {self.KEY_SIZE} bytes, got {len(key)}")
        if len(header) != self.HEADER_SIZE:
            raise ValueError(f"Header must be {self.HEADER_SIZE} bytes, got {len(header)}")
        self._stream = SecretStream(key)
        self._stream.initialize_pull(header)

    def decrypt_segment(self, ciphertext: bytes, ad: bytes = b"") -> tuple[bytes, bool]:
        """Descifra un segmento. Devuelve (plaintext, is_final)."""
        if self._stream is None:
            raise RuntimeError("Backend no inicializado: llama init_decrypt() primero")
        plaintext, tag = self._stream.pull_chunk(ciphertext, ad=ad)
        return plaintext, tag == SecretStream.TAG_FINAL

    # ─── Cleanup ────────────────────────────────────────────────

    def close(self) -> None:
        self._stream = None

    def __enter__(self) -> "SecretStreamBackend":
        return self

    def __exit__(self, *exc) -> None:
        self.close()   
