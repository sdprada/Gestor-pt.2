from database import get_connection
from utilidades import estado_caducidad
from alertas_seguridad import generar_alertas_automaticas


def analizar_caducidad(nombre_usuario):
    """
    Devuelve todas las contrasenas del usuario con su estado de caducidad.
    Tambien genera alertas automaticas.
    """
    generar_alertas_automaticas(nombre_usuario)

    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, usuario, contrasena, nivel_seguridad, fecha_expiracion, creado_en, categoria_id
                FROM contrasenas WHERE nombre_usuario = %s
                ORDER BY fecha_expiracion ASC
                """,
                (nombre_usuario,)
            )
            filas = cursor.fetchall()
            for f in filas:
                f["estado"] = estado_caducidad(f["fecha_expiracion"])
            return filas
    except Exception as e:
        print(f"Error al analizar caducidad: {e}")
        return []
    finally:
        conn.close()


def resumen_seguridad(nombre_usuario):
    """
    Devuelve un resumen con conteos por nivel y estado de caducidad.
    """
    filas = analizar_caducidad(nombre_usuario)
    resumen = {
        "total": len(filas),
        "seguridad": {"FUERTE": 0, "MEDIA": 0, "DEBIL": 0},
        "caducidad": {"VIGENTE": 0, "POR_VENCER": 0, "VENCIDA": 0, "SIN_FECHA": 0}
    }
    for f in filas:
        nivel = f.get("nivel_seguridad", "DESCONOCIDO")
        if nivel in resumen["seguridad"]:
            resumen["seguridad"][nivel] += 1
        est = f.get("estado", "SIN_FECHA")
        if est in resumen["caducidad"]:
            resumen["caducidad"][est] += 1
    return resumen


def obtener_historial(nombre_usuario, limite=50):
    """
    Devuelve el historial de acciones del usuario.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_contrasena, accion, detalle, fecha
                FROM historial_seguridad
                WHERE nombre_usuario = %s
                ORDER BY fecha DESC
                LIMIT %s
                """,
                (nombre_usuario, limite)
            )
            return cursor.fetchall()
    except Exception as e:
        print(f"Error al obtener historial: {e}")
        return []
    finally:
        conn.close()


def obtener_logs_acceso(nombre_usuario, limite=50):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT accion, ip_address, detalle, fecha
                FROM logs_acceso
                WHERE nombre_usuario = %s
                ORDER BY fecha DESC
                LIMIT %s
                """,
                (nombre_usuario, limite)
            )
            return cursor.fetchall()
    except Exception as e:
        print(f"Error al obtener logs: {e}")
        return []
    finally:
        conn.close()
