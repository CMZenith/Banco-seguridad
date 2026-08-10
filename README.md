import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa

# --- MÓDULO 1: Integridad de Datos con Funciones Hash (SHA-256) ---

def generar_hash_transaccion(datos_transaccion: str) -> str:
    """
    Genera un hash SHA-256 para asegurar la integridad de los datos de la transacción.
    Si un solo carácter cambia, el hash resultante será completamente diferente.
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(datos_transaccion.encode('utf-8'))
    hash_resultado = digest.finalize()
    # Retornamos en formato hexadecimal para su fácil lectura/almacenamiento
    return hash_resultado.hex()

# --- MÓDULO 2: Autenticidad e Integridad Avanzada con Firmas Digitales (RSA) ---

def generar_claves_banco():
    """
    Simula la gestión segura de claves generando un par de claves RSA 
    (Privada para el servidor del banco / Pública para validación).
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def firmar_transaccion(private_key, datos_transaccion: str) -> bytes:
    """
    Firma digitalmente los datos de una transacción utilizando la clave privada del banco.
    """
    firma = private_key.sign(
        datos_transaccion.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return firma

def verificar_firma_transaccion(public_key, datos_transaccion: str, firma: bytes) -> bool:
    """
    Verifica la firma digital utilizando la clave pública para asegurar que 
    la transacción es legítima y no ha sufrido alteraciones.
    """
    try:
        public_key.verify(
            firma,
            datos_transaccion.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# --- EJEMPLO DE PRUEBA / SIMULACIÓN ---
if __name__ == "__main__":
    print("=== SIMULACIÓN DE SEGURIDAD - STATE SAFE BANK ===")
    
    # Datos sensibles de la transacción financiera
    transaccion = "ID_Tx: 98452 | CuentaOrigen: 1234-5678 | CuentaDestino: 8765-4321 | Monto: $5,500.00 USD"
    print(f"\n[1] Transacción original:\n -> {transaccion}")
    
    # 1. Prueba de Integridad con SHA-256
    hash_original = generar_hash_transaccion(transaccion)
    print(f"\n[2] Hash SHA-256 generado:\n -> {hash_original}")
    
    # 2. Prueba de Firma Digital
    print("\n[3] Generando par de claves criptográficas del banco...")
    priv_key, pub_key = generar_claves_banco()
    
    firma_digital = firmar_transaccion(priv_key, transaccion)
    print(" -> Transacción firmada digitalmente con éxito.")
    
    # 3. Validación de Autenticidad e Integridad
    es_valida = verificar_firma_transaccion(pub_key, transaccion, firma_digital)
    print(f"\n[4] Verificación de la firma en el sistema receptor: {'AUTÉNTICA Y VÁLIDA' if es_valida else 'FALSIFICADA O ALTERADA'}")
    
    # Simulación de ataque por alteración (Man-in-the-Middle o modificación maliciosa)
    transaccion_alterada = "ID_Tx: 98452 | CuentaOrigen: 1234-5678 | CuentaDestino: 9999-9999 | Monto: $5,500.00 USD"
    print(f"\clearn[5] Simulando alteración maliciosa en tránsito:\n -> {transaccion_alterada}")
    
    es_valida_alterada = verificar_firma_transaccion(pub_key, transaccion_alterada, firma_digital)
    print(f" -> Verificación de la transacción alterada: {'AUTÉNTICA Y VÁLIDA' if es_valida_alterada else 'ALERTA: Integridad violada o firma inválida'}")
