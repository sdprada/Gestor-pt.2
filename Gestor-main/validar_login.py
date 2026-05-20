import bcrypt
from database import get_connection
from datetime import datetime, timedelta


def _registrar_log(cursor, nombre_usuario, accion, detalle="", ip=None):
    cursor.execute(
        "INSERT INTO logs_acceso (nombre_usuario, accion, ip_address, detalle) VALUES (%s, %s, %s, %s)",
        (nombre_usuario, accion, ip, detalle)
    )


def verifica_login(usuario, clave, ip_address=None):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            # Verificar si usuario esta bloqueado
            cursor.execute(
                "SELECT * FROM usuarios WHERE nombre_usuario = %s",
                (usuario,)
            )
            datos = cursor.fetchone()

            if not datos:
                _registrar_log(cursor, usuario, "LOGIN_FALLIDO", "Usuario no existe", ip_address)
                conn.commit()
                return "no_usuario"

            bloqueado = datos.get("bloqueado_hasta")
            if bloqueado and datetime.now() < bloqueado:
                _registrar_log(cursor, usuario, "LOGIN_BLOQUEADO", f"Bloqueado hasta {bloqueado}", ip_address)
                conn.commit()
                return "bloqueado"

            clave_hash = datos["clave"]
            exito = bcrypt.checkpw(clave.encode("utf-8"), clave_hash.encode("utf-8"))

            cursor.execute(
                "INSERT INTO intentos_login (nombre_usuario, ip_address, exito) VALUES (%s, %s, %s)",
                (usuario, ip_address, int(exito))
            )

            if exito:
                if bloqueado:
                    cursor.execute(
                        "UPDATE usuarios SET bloqueado_hasta = NULL WHERE nombre_usuario = %s",
                        (usuario,)
                    )
                _registrar_log(cursor, usuario, "LOGIN_EXITOSO", "Acceso correcto", ip_address)
                conn.commit()
                return "exito"
            else:
                _registrar_log(cursor, usuario, "LOGIN_FALLIDO", "Contrasena incorrecta", ip_address)

                cursor.execute("""
                    SELECT COUNT(*) as total FROM intentos_login
                    WHERE nombre_usuario = %s AND exito = 0
                    AND fecha > DATE_SUB(NOW(), INTERVAL 15 MINUTE)
                """, (usuario,))
                fallidos = cursor.fetchone()["total"]

                if fallidos >= 5:
                    bloqueo = datetime.now() + timedelta(minutes=30)
                    cursor.execute(
                        "UPDATE usuarios SET bloqueado_hasta = %s WHERE nombre_usuario = %s",
                        (bloqueo, usuario)
                    )
                    _registrar_log(cursor, usuario, "USUARIO_BLOQUEADO", f"Bloqueado por {fallidos} intentos fallidos", ip_address)
                    conn.commit()
                    return "bloqueado"

                conn.commit()
                return "no_clave"

    except Exception as e:
        print(f"Error al validar login: {e}")
        return "no_usuario"
    finally:
        conn.close()
