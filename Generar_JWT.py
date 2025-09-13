# generar_jwt_manual.py
import json, time, hmac, hashlib, base64

# --- helpers ---
def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")

def sign_hs256(message: bytes, secret: bytes) -> bytes:
    return hmac.new(secret, message, hashlib.sha256).digest()

def create_jwt(payload: dict, secret: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
    payload_b64 = b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
    signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')
    sig = sign_hs256(signing_input, secret.encode('utf-8'))
    return f"{header_b64}.{payload_b64}.{b64url_encode(sig)}"

# --- Configuración ---
clave_secreta = "clave123"   #Firma 
exp_seconds = 10       # Duración

# --- Datos del estudiante ---
info = {
    "numero_carnet": "1990-20-4402",
    "nombre_completo": "Oscar Evanilson Cua Noj",
    "curso": "SEGURIDAD Y AUDITORÍA DE SISTEMAS",
    "seccion": "B"
}

# Crear payload con iat y exp
now = int(time.time())
payload = {**info, "iat": now, "exp": now + exp_seconds}

# Generar el JWT
token = create_jwt(payload, clave_secreta)

# Guardar en archivo JSON
store = {
    "token": token,
    "payload": payload,
    "secret": clave_secreta,          
    "exp_seconds_used": exp_seconds
}

with open("token.json", "w", encoding="utf-8") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)

print("JWT generado y guardado en token.json")
print(f"Clave secreta usada: {clave_secreta}")
print(f"exp (timestamp): {payload['exp']}  —  duración (segundos): {exp_seconds}")
