# fscryptography.2
# fscrypt-secretstream

Backend de cifrado streaming AEAD basado en XChaCha20-Poly1305 (libsodium SecretStream).

## Instalación

```bash
pip install -e .   

USO
from fscrypt_secretstream import SecretStreamBackend
from nacl.utils import random

key = random(32)

# Cifrar
with SecretStreamBackend() as enc:
    header = enc.init_encrypt(key)
    ct1 = enc.encrypt_segment(b"hola ")
    ct2 = enc.encrypt_segment(b"mundo", final=True)

# Descifrar
with SecretStreamBackend() as dec:
    dec.init_decrypt(key, header)
    pt1, _ = dec.decrypt_segment(ct1)
    pt2, is_final = dec.decrypt_segment(ct2)

print(pt1 + pt2)  # b"hola mundo"

Formato de archivo

[HEADER 24B] [seg1: ct+17B] [seg2: ct+17B] ... [segN: ct+17B, TAG_FINAL]

pytest tests/ -v


**Para qué:** Documenta cómo instalar, usar y testear. Es lo primero que ve quien clona el repo.

---

## Orden de creación (copia y pega)

| # | Archivo | Acción |
|---|---------|--------|
| 1 | `pyproject.toml` | Crear |
| 2 | `src/fscrypt_secretstream/__init__.py` | Crear |
| 3 | `src/fscrypt_secretstream/backend.py` | Crear |
| 4 | `tests/__init__.py` | Crear (vacío) |
| 5 | `tests/test_backend.py` | Crear |
| 6 | `README.md` | Crear |

## Después, en la terminal:

```bash
cd fscrypt-secretstream
pip install -e ".[dev]"
pytest tests/ -v   
