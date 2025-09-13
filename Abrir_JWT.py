# validar_jwt_3casos.py
import json
import time
import base64
import hmac
import hashlib
from getpass import getpass
from pathlib import Path

# ---------------- helpers ----------------
def b64url_decode(data: str) -> bytes:
    pad = '=' * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)

def sign_hs256(message: bytes, secret: bytes) -> bytes:
    return hmac.new(secret, message, hashlib.sha256).digest()

def verify_jwt(token: str, secret: bytes):
    """
    Devuelve un código y mensaje:
    'valido', 'clave_erronea', 'caducado'
    """
    try:
        header_b64, payload_b64, signature_b64 = token.split('.')
    except ValueError:
        return "clave_erronea", "Formato de token incorrecto", None

    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')

    try:
        sig_token = b64url_decode(signature_b64)
    except Exception:
        return "clave_erronea", "Firma malformada", None

    expected_sig = sign_hs256(signing_input, secret)
    if not hmac.compare_digest(sig_token, expected_sig):
        return "clave_erronea", "Firma inválida (clave incorrecta o token manipulado)", None

    # firma correcta -> decodificar payload
    try:
        payload = json.loads(b64url_decode(payload_b64))
    except Exception:
        return "clave_erronea", "Payload malformado", None

    now = int(time.time())
    if 'exp' in payload and now > int(payload['exp']):
        return "caducado", f"Token expirado (ahora {now} > exp {payload['exp']})", payload

    return "valido", "Token válido", payload

# ---------------- flujo principal ----------------
def main():
    path = Path("token.json")
    if not path.exists():
        print("No se encontró 'token.json'.")
        return

    store = json.loads(path.read_text(encoding="utf-8"))
    token = store.get("token")
    if not token:
        print("El archivo JSON no contiene el campo 'token'.")
        return

    clave = getpass("Introduce la clave secreta para validar el token: ")
    if not clave:
        print("No se proporcionó clave.")
        return

    codigo, msg, payload = verify_jwt(token, clave.encode('utf-8'))

    print("\n--- Resultado de validación ---")
    print(msg)

    if codigo == "valido":
        # mostrar payload solo si es válido
        print("\n--- Payload ---")
        print(f"Número de carnet: {payload.get('numero_carnet', '<no existe>')}")
        print(f"Nombre completo:  {payload.get('nombre_completo', '<no existe>')}")
        print(f"Curso:            {payload.get('curso', '<no existe>')}")
        print(f"Sección:          {payload.get('seccion', '<no existe>')}")
        print(f"iat:              {payload.get('iat', '<no existe>')}")
        print(f"exp:              {payload.get('exp', '<no existe>')}")
    elif codigo == "caducado":
        # opcional: mostrar payload aunque esté caducado
        print("\nNota: El token está caducado")
        
if __name__ == "__main__":
    main()
