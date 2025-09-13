import jwt
import time
from datetime import datetime, timedelta

# --- Configuración del usuario y la clave secreta ---
# El número de carnet, nombre completo, curso y sección se usarán en el payload del JWT
CARNET = '1990-20-4402'
NOMBRE = 'Oscar Evanilson Cua Noj'
CURSO = 'SEGURIDAD Y AUDITORÍA DE SISTEMAS'
SECCION = 'B'

# Secreto para firmar el JWT. ¡Mantén este secreto seguro!
# Es crucial que la clave sea la misma para la firma y la validación.
SECRET_KEY = 'mi_clave_secreta_super_segura_123'

# --- 1. Crear el JWT ---
# La clave "exp" define el tiempo de expiración del token.
# Usamos un tiempo corto (ej. 5 segundos) para que la expiración sea fácil de probar.
# La función 'datetime.utcnow()' es la mejor práctica para evitar problemas de zona horaria.
expiracion = datetime.utcnow() + timedelta(seconds=5) 

# El payload contiene la información que queremos almacenar en el token.
# En este caso, la información del carnet, nombre, curso, etc.
payload = {
    'carnet': CARNET,
    'nombre': NOMBRE,
    'curso': CURSO,
    'seccion': SECCION,
    'exp': expiracion  
}

# Codificar el JWT. Esto lo firma con la clave secreta.
# 'HS256' es el algoritmo de encriptación que se usa para la firma.
jwt_token = jwt.encode(payload, SECRET_KEY, algorithm='HS256')

print("--- 1. Token JWT creado ---")
print(f"Token JWT: {jwt_token}")
print("El token expirará en 5 segundos.")

print("\n--- Información del usuario ---")
print(f"Número de carnet: {CARNET}")
print(f"Nombre completo: {NOMBRE}")
print(f"Curso: {CURSO}")
print(f"Sección: {SECCION}")

# --- 2. Validar el JWT con la clave secreta correcta ---
print("\n" + "="*50)
print("\n--- 2. Validando JWT con la clave secreta correcta ---")

try:
    # jwt.decode() decodifica el token. Si la firma es correcta, retorna el payload.
    # Si la firma es incorrecta o el token ha expirado, lanza una excepción.
    decoded_payload = jwt.decode(jwt_token, SECRET_KEY, algorithms=['HS256'])
    print("✅ ¡Validación exitosa!")
    print("Payload decodificado:")
    print(decoded_payload)
except jwt.ExpiredSignatureError:
    print("❌ Error: El token ha expirado.")
except jwt.InvalidTokenError:
    print("❌ Error: El token es inválido.")

# --- 3. Validar el JWT con una clave secreta incorrecta ---
print("\n" + "="*50)
print("\n--- 3. Validando JWT con una clave secreta incorrecta ---")
incorrect_secret_key = 'clave_secreta_incorrecta_123'
print("Se está usando una clave secreta incorrecta para la validación.")

try:
    jwt.decode(jwt_token, incorrect_secret_key, algorithms=['HS256'])
    print("✅ Validación exitosa (esto no debería ocurrir).")
except jwt.InvalidSignatureError:
    print("❌ ¡Error! Firma inválida. Esto es esperado.")
except jwt.ExpiredSignatureError:
    print("❌ Error: El token ha expirado.")
except jwt.InvalidTokenError as e:
    print(f"❌ Error: El token es inválido. Detalle: {e}")

# --- 4. Esperar a que el token expire y volver a validar ---
print("\n" + "="*50)
print("\n--- 4. Esperando a que el token expire... ---")
# La función time.sleep() detiene la ejecución del script por el tiempo especificado.
time.sleep(6)  # Espera 6 segundos, un poco más que el tiempo de expiración (5 segundos).
print("¡El token ha expirado!")
print("Revalidando el JWT...")

try:
    jwt.decode(jwt_token, SECRET_KEY, algorithms=['HS256'])
    print("✅ Validación exitosa (esto no debería ocurrir).")
except jwt.ExpiredSignatureError:
    print("❌ ¡Error! El token ha expirado. Esto es esperado.")
except jwt.InvalidTokenError as e:
    print(f"❌ Error: El token es inválido. Detalle: {e}")