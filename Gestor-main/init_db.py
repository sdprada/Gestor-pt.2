import pymysql
from config import DB_CONFIG


def crear_base_de_datos():
    config_sin_db = {k: v for k, v in DB_CONFIG.items() if k != "database"}
    conn = pymysql.connect(**config_sin_db)
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            print(f"Base de datos '{DB_CONFIG['database']}' creada o ya existente.")
    finally:
        conn.close()


def _columna_existe(cursor, tabla, columna):
    cursor.execute("""
        SELECT COUNT(*) as total FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND COLUMN_NAME = %s
    """, (DB_CONFIG["database"], tabla, columna))
    return cursor.fetchone()["total"] > 0


def _tabla_existe(cursor, tabla):
    cursor.execute("""
        SELECT COUNT(*) as total FROM INFORMATION_SCHEMA.TABLES
        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
    """, (DB_CONFIG["database"], tabla))
    return cursor.fetchone()["total"] > 0


def crear_tablas():
    conn = pymysql.connect(
        **DB_CONFIG,
        cursorclass=pymysql.cursors.DictCursor
    )
    try:
        with conn.cursor() as cursor:
            # ── 1. USUARIOS ─────────────────────────────────────
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS usuarios (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    nombre_usuario VARCHAR(100) NOT NULL UNIQUE,
                    clave VARCHAR(255) NOT NULL,
                    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            print("Tabla 'usuarios' creada o ya existente.")

            nuevas_cols_usuarios = [
                ("email", "VARCHAR(150) UNIQUE"),
                ("nombre_completo", "VARCHAR(200)"),
                ("token_recuperacion", "VARCHAR(255)"),
                ("token_expiracion", "DATETIME"),
                ("bloqueado_hasta", "DATETIME"),
                ("activo", "TINYINT(1) DEFAULT 1"),
            ]
            for col, tipo in nuevas_cols_usuarios:
                if not _columna_existe(cursor, "usuarios", col):
                    cursor.execute(f"ALTER TABLE usuarios ADD COLUMN {col} {tipo}")
                    print(f"  -> Columna '{col}' agregada a 'usuarios'.")

            # ── 2. CATEGORIAS ───────────────────────────────────
            if not _tabla_existe(cursor, "categorias"):
                cursor.execute("""
                    CREATE TABLE categorias (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre VARCHAR(100) NOT NULL UNIQUE,
                        descripcion TEXT,
                        creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'categorias' creada.")
                cursor.execute("""
                    INSERT INTO categorias (nombre, descripcion) VALUES
                    ('Redes Sociales', 'Facebook, Instagram, Twitter, etc.'),
                    ('Bancos', 'Cuentas bancarias y financieras'),
                    ('Trabajo', 'Herramientas y plataformas laborales'),
                    ('Entretenimiento', 'Netflix, Spotify, juegos, etc.'),
                    ('Compras', 'Amazon, eBay, tiendas online'),
                    ('Otros', 'Cualquier otra categoria');
                """)
                print("  -> Categorias por defecto insertadas.")

            # ── 3. CONTRASENAS ──────────────────────────────────
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contrasenas (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    nombre_usuario VARCHAR(100) NOT NULL,
                    usuario VARCHAR(255) NOT NULL,
                    contrasena VARCHAR(255) NOT NULL,
                    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (nombre_usuario) REFERENCES usuarios(nombre_usuario) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            print("Tabla 'contrasenas' creada o ya existente.")

            nuevas_cols_contrasenas = [
                ("fecha_expiracion", "DATETIME"),
                ("nivel_seguridad", "VARCHAR(20)"),
                ("es_generada", "TINYINT(1) DEFAULT 0"),
                ("categoria_id", "INT"),
                ("notas", "TEXT"),
                ("url", "VARCHAR(500)"),
            ]
            for col, tipo in nuevas_cols_contrasenas:
                if not _columna_existe(cursor, "contrasenas", col):
                    cursor.execute(f"ALTER TABLE contrasenas ADD COLUMN {col} {tipo}")
                    print(f"  -> Columna '{col}' agregada a 'contrasenas'.")

            if _columna_existe(cursor, "contrasenas", "categoria_id"):
                cursor.execute("""
                    SELECT COUNT(*) as total FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS
                    WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'contrasenas'
                    AND CONSTRAINT_NAME = 'fk_contrasenas_categoria'
                """, (DB_CONFIG["database"],))
                if cursor.fetchone()["total"] == 0:
                    try:
                        cursor.execute("""
                            ALTER TABLE contrasenas
                            ADD CONSTRAINT fk_contrasenas_categoria
                            FOREIGN KEY (categoria_id) REFERENCES categorias(id) ON DELETE SET NULL
                        """)
                        print("  -> FK 'categoria_id' agregada a 'contrasenas'.")
                    except Exception as e:
                        print(f"  -> Nota: No se pudo agregar FK (puede que ya exista o datos previos lo impidan): {e}")

            # ── 4. HISTORIAL SEGURIDAD ─────────────────────────
            if not _tabla_existe(cursor, "historial_seguridad"):
                cursor.execute("""
                    CREATE TABLE historial_seguridad (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre_usuario VARCHAR(100) NOT NULL,
                        id_contrasena INT,
                        accion VARCHAR(50) NOT NULL,
                        detalle TEXT,
                        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (nombre_usuario) REFERENCES usuarios(nombre_usuario) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'historial_seguridad' creada.")

            # ── 5. SESIONES ─────────────────────────────────────
            if not _tabla_existe(cursor, "sesiones"):
                cursor.execute("""
                    CREATE TABLE sesiones (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre_usuario VARCHAR(100) NOT NULL,
                        token VARCHAR(255) NOT NULL UNIQUE,
                        ip_address VARCHAR(45),
                        user_agent TEXT,
                        creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        expira_en DATETIME NOT NULL,
                        activa TINYINT(1) DEFAULT 1,
                        FOREIGN KEY (nombre_usuario) REFERENCES usuarios(nombre_usuario) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'sesiones' creada.")

            # ── 6. INTENTOS LOGIN ─────────────────────────────
            if not _tabla_existe(cursor, "intentos_login"):
                cursor.execute("""
                    CREATE TABLE intentos_login (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre_usuario VARCHAR(100),
                        ip_address VARCHAR(45),
                        exito TINYINT(1) DEFAULT 0,
                        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'intentos_login' creada.")

            # ── 7. ALERTAS SEGURIDAD ────────────────────────────
            if not _tabla_existe(cursor, "alertas_seguridad"):
                cursor.execute("""
                    CREATE TABLE alertas_seguridad (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre_usuario VARCHAR(100) NOT NULL,
                        tipo VARCHAR(50) NOT NULL,
                        mensaje TEXT NOT NULL,
                        leida TINYINT(1) DEFAULT 0,
                        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (nombre_usuario) REFERENCES usuarios(nombre_usuario) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'alertas_seguridad' creada.")

            # ── 8. LOGS ACCESO ──────────────────────────────────
            if not _tabla_existe(cursor, "logs_acceso"):
                cursor.execute("""
                    CREATE TABLE logs_acceso (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        nombre_usuario VARCHAR(100) NOT NULL,
                        accion VARCHAR(50) NOT NULL,
                        ip_address VARCHAR(45),
                        detalle TEXT,
                        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (nombre_usuario) REFERENCES usuarios(nombre_usuario) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                print("Tabla 'logs_acceso' creada.")

        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    crear_base_de_datos()
    crear_tablas()
    print("\nBase de datos y tablas listas para usar.")
