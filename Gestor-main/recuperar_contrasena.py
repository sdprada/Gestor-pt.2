import bcrypt
from datetime import datetime, timedelta
from database import get_connection
from utilidades import generar_token


def solicitar_recuperacion(email):
    """
    Genera un token de recuperacion para el usuario con el email dado.
    Devuelve el token si existe el usuario, o None si no.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM usuarios WHERE email = %s",
                (email,)
            )
            usuario = cursor.fetchone()
            if not usuario:
                return None

            token = generar_token()
            expiracion = datetime.now() + timedelta(hours=1)

            cursor.execute(
                "UPDATE usuarios SET token_recuperacion = %s, token_expiracion = %s WHERE id = %s",
                (token, expiracion, usuario["id"])
            )
            conn.commit()
            return token
    except Exception as e:
        print(f"Error al solicitar recuperacion: {e}")
        return None
    finally:
        conn.close()


def resetear_contrasena(token, nueva_clave):
    """
    Valida un token de recuperacion y cambia la contrasena.
    Devuelve True si tuvo exito, False en caso contrario.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM usuarios WHERE token_recuperacion = %s",
                (token,)
            )
            usuario = cursor.fetchone()
            if not usuario:
                print("ERROR: Token invalido.")
                return False

            expiracion = usuario["token_expiracion"]
            if expiracion and datetime.now() > expiracion:
                print("ERROR: El token ha expirado. Solicita uno nuevo.")
                return False

            clave_hash = bcrypt.hashpw(
                nueva_clave.encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")

            cursor.execute(
                "UPDATE usuarios SET clave = %s, token_recuperacion = NULL, token_expiracion = NULL WHERE id = %s",
                (clave_hash, usuario["id"])
            )
            conn.commit()
            print("Contrasena actualizada con exito.")
            return True

    except Exception as e:
        print(f"Error al resetear contrasena: {e}")
        return False
    finally:
        conn.close()
