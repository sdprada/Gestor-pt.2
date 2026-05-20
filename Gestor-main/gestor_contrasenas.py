from database import get_connection
from utilidades import analizar_seguridad, calcular_expiracion, estado_caducidad
from datetime import datetime


def _registrar_historial(cursor, nombre_usuario, id_contrasena, accion, detalle=""):
    cursor.execute(
        "INSERT INTO historial_seguridad (nombre_usuario, id_contrasena, accion, detalle) VALUES (%s, %s, %s, %s)",
        (nombre_usuario, id_contrasena, accion, detalle)
    )


def _crear_alerta(cursor, nombre_usuario, tipo, mensaje):
    cursor.execute(
        "INSERT INTO alertas_seguridad (nombre_usuario, tipo, mensaje) VALUES (%s, %s, %s)",
        (nombre_usuario, tipo, mensaje)
    )


def listar_categorias():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM categorias ORDER BY nombre")
            return cursor.fetchall()
    except Exception as e:
        print(f"Error al listar categorias: {e}")
        return []
    finally:
        conn.close()


def guardar_contrasena(nombre_usuario, app, contrasena, es_generada=False,
                       categoria_id=None, notas=None, url=None):
    if not app or not contrasena:
        return False

    analisis = analizar_seguridad(contrasena)
    nivel = analisis["nivel"]
    fecha_exp = calcular_expiracion()

    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO contrasenas
                (nombre_usuario, usuario, contrasena, nivel_seguridad, fecha_expiracion,
                 es_generada, categoria_id, notas, url)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (nombre_usuario, app, contrasena, nivel, fecha_exp, int(es_generada),
                 categoria_id, notas, url)
            )
            nueva_id = cursor.lastrowid
            _registrar_historial(cursor, nombre_usuario, nueva_id, "CREADA",
                                 f"Nivel: {nivel}, Puntaje: {analisis['puntaje']}")
            if nivel == "DEBIL":
                _crear_alerta(cursor, nombre_usuario, "CONTRASENA_DEBIL",
                              f"La contrasena guardada para '{app}' es debil. Considera cambiarla.")

            conn.commit()
            print(f"Contrasena guardada. Nivel de seguridad: {nivel}")
            return True
    except Exception as e:
        print(f"Error al guardar contrasena: {e}")
        return False
    finally:
        conn.close()


def mostrar_contrasenas(nombre_usuario, categoria_id=None):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            if categoria_id:
                cursor.execute(
                    """
                    SELECT c.*, cat.nombre as categoria_nombre
                    FROM contrasenas c
                    LEFT JOIN categorias cat ON c.categoria_id = cat.id
                    WHERE c.nombre_usuario = %s AND c.categoria_id = %s
                    ORDER BY c.creado_en DESC
                    """,
                    (nombre_usuario, categoria_id)
                )
            else:
                cursor.execute(
                    """
                    SELECT c.*, cat.nombre as categoria_nombre
                    FROM contrasenas c
                    LEFT JOIN categorias cat ON c.categoria_id = cat.id
                    WHERE c.nombre_usuario = %s
                    ORDER BY c.creado_en DESC
                    """,
                    (nombre_usuario,)
                )
            filas = cursor.fetchall()
            for f in filas:
                f["estado"] = estado_caducidad(f["fecha_expiracion"])
            return filas
    except Exception as e:
        print(f"Error al mostrar contrasenas: {e}")
        return []
    finally:
        conn.close()


def editar_contrasena(nombre_usuario, id_contrasena, nueva_contrasena,
                      categoria_id=None, notas=None, url=None):
    analisis = analizar_seguridad(nueva_contrasena)
    nivel = analisis["nivel"]
    fecha_exp = calcular_expiracion()

    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE contrasenas
                SET contrasena = %s, nivel_seguridad = %s, fecha_expiracion = %s,
                    es_generada = 0, categoria_id = %s, notas = %s, url = %s
                WHERE id = %s AND nombre_usuario = %s
                """,
                (nueva_contrasena, nivel, fecha_exp, categoria_id, notas, url,
                 id_contrasena, nombre_usuario)
            )
            if cursor.rowcount > 0:
                _registrar_historial(cursor, nombre_usuario, id_contrasena, "EDITADA",
                                     f"Nuevo nivel: {nivel}")
            conn.commit()
            return cursor.rowcount > 0
    except Exception as e:
        print(f"Error al editar contrasena: {e}")
        return False
    finally:
        conn.close()


def eliminar_contrasena(nombre_usuario, id_contrasena):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            _registrar_historial(cursor, nombre_usuario, id_contrasena, "ELIMINADA")
            cursor.execute(
                "DELETE FROM contrasenas WHERE id = %s AND nombre_usuario = %s",
                (id_contrasena, nombre_usuario)
            )
            conn.commit()
            return cursor.rowcount > 0
    except Exception as e:
        print(f"Error al eliminar contrasena: {e}")
        return False
    finally:
        conn.close()


def eliminar_todas_contrasenas(nombre_usuario):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id FROM contrasenas WHERE nombre_usuario = %s",
                (nombre_usuario,)
            )
            ids = cursor.fetchall()
            for row in ids:
                _registrar_historial(cursor, nombre_usuario, row["id"], "ELIMINADA")

            cursor.execute(
                "DELETE FROM contrasenas WHERE nombre_usuario = %s",
                (nombre_usuario,)
            )
            conn.commit()
            return cursor.rowcount >= 0
    except Exception as e:
        print(f"Error al eliminar todas las contrasenas: {e}")
        return False
    finally:
        conn.close()


def obtener_perfil(nombre_usuario):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, nombre_usuario, email, nombre_completo, creado_en FROM usuarios WHERE nombre_usuario = %s",
                (nombre_usuario,)
            )
            return cursor.fetchone()
    except Exception as e:
        print(f"Error al obtener perfil: {e}")
        return None
    finally:
        conn.close()
