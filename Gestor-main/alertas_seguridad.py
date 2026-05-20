from database import get_connection
from utilidades import estado_caducidad
from datetime import datetime


def obtener_alertas(nombre_usuario, solo_no_leidas=False):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            if solo_no_leidas:
                cursor.execute(
                    """
                    SELECT id, tipo, mensaje, leida, fecha
                    FROM alertas_seguridad
                    WHERE nombre_usuario = %s AND leida = 0
                    ORDER BY fecha DESC
                    """,
                    (nombre_usuario,)
                )
            else:
                cursor.execute(
                    """
                    SELECT id, tipo, mensaje, leida, fecha
                    FROM alertas_seguridad
                    WHERE nombre_usuario = %s
                    ORDER BY fecha DESC
                    """,
                    (nombre_usuario,)
                )
            return cursor.fetchall()
    except Exception as e:
        print(f"Error al obtener alertas: {e}")
        return []
    finally:
        conn.close()


def marcar_alerta_leida(alerta_id, nombre_usuario):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE alertas_seguridad SET leida = 1 WHERE id = %s AND nombre_usuario = %s",
                (alerta_id, nombre_usuario)
            )
            conn.commit()
            return cursor.rowcount > 0
    except Exception as e:
        print(f"Error al marcar alerta: {e}")
        return False
    finally:
        conn.close()


def generar_alertas_automaticas(nombre_usuario):
    """
    Revisa contrasenas del usuario y genera alertas automaticas
    por contrasenas vencidas o por vencer.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, usuario, fecha_expiracion, nivel_seguridad
                FROM contrasenas WHERE nombre_usuario = %s
                """,
                (nombre_usuario,)
            )
            filas = cursor.fetchall()
            nuevas = 0
            for f in filas:
                est = estado_caducidad(f["fecha_expiracion"])
                app = f["usuario"]
                cid = f["id"]

                if est == "VENCIDA":
                    cursor.execute(
                        """
                        SELECT COUNT(*) as total FROM alertas_seguridad
                        WHERE nombre_usuario = %s AND tipo = 'CONTRASENA_VENCIDA'
                        AND mensaje LIKE %s AND leida = 0
                        """,
                        (nombre_usuario, f"%{app}%")
                    )
                    if cursor.fetchone()["total"] == 0:
                        cursor.execute(
                            """
                            INSERT INTO alertas_seguridad (nombre_usuario, tipo, mensaje)
                            VALUES (%s, %s, %s)
                            """,
                            (nombre_usuario, "CONTRASENA_VENCIDA",
                             f"La contrasena de '{app}' ha vencido. Deberias cambiarla.")
                        )
                        nuevas += 1

                elif est == "POR_VENCER":
                    cursor.execute(
                        """
                        SELECT COUNT(*) as total FROM alertas_seguridad
                        WHERE nombre_usuario = %s AND tipo = 'CONTRASENA_POR_VENCER'
                        AND mensaje LIKE %s AND leida = 0
                        """,
                        (nombre_usuario, f"%{app}%")
                    )
                    if cursor.fetchone()["total"] == 0:
                        cursor.execute(
                            """
                            INSERT INTO alertas_seguridad (nombre_usuario, tipo, mensaje)
                            VALUES (%s, %s, %s)
                            """,
                            (nombre_usuario, "CONTRASENA_POR_VENCER",
                             f"La contrasena de '{app}' vence pronto. Considera renovarla.")
                        )
                        nuevas += 1

            conn.commit()
            return nuevas
    except Exception as e:
        print(f"Error al generar alertas: {e}")
        return 0
    finally:
        conn.close()


def contar_alertas_no_leidas(nombre_usuario):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) as total FROM alertas_seguridad WHERE nombre_usuario = %s AND leida = 0",
                (nombre_usuario,)
            )
            return cursor.fetchone()["total"]
    except Exception as e:
        print(f"Error al contar alertas: {e}")
        return 0
    finally:
        conn.close()
