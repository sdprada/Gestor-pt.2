from guardar_registro import registro_usuario
from validar_login import verifica_login
from recuperar_contrasena import solicitar_recuperacion, resetear_contrasena
from gestor_contrasenas import (
    guardar_contrasena,
    mostrar_contrasenas,
    editar_contrasena,
    eliminar_contrasena,
    eliminar_todas_contrasenas,
    obtener_perfil,
    listar_categorias
)
from historial_caducidad import (
    analizar_caducidad,
    resumen_seguridad,
    obtener_historial,
    obtener_logs_acceso
)
from alertas_seguridad import (
    obtener_alertas,
    marcar_alerta_leida,
    contar_alertas_no_leidas,
    generar_alertas_automaticas
)
from utilidades import generar_contrasena, analizar_seguridad


def menu_registro():
    print("\n--- REGISTRO ---")
    nombre = input("Nombre de usuario: ").strip()
    clave = input("Contrasena: ").strip()
    email = input("Correo electronico: ").strip()
    nombre_completo = input("Nombre completo: ").strip()
    registro_usuario(nombre, clave, email or None, nombre_completo or None)


def menu_recuperar():
    print("\n--- RECUPERAR CONTRASENA ---")
    email = input("Correo electronico registrado: ").strip()
    if not email:
        print("ERROR: Debes ingresar un email.")
        return
    token = solicitar_recuperacion(email)
    if token:
        print(f"\nToken generado (en produccion se enviaria por email):")
        print(f"  Token: {token}")
        nueva = input("Ingresa tu nueva contrasena: ").strip()
        confirmar = input("Confirma tu nueva contrasena: ").strip()
        if nueva != confirmar:
            print("ERROR: Las contrasenas no coinciden.")
            return
        resetear_contrasena(token, nueva)
    else:
        print("ERROR: Email no encontrado.")


def menu_login():
    print("\n--- ACCESO ---")
    usuario = input("Nombre de usuario: ").strip()
    clave = input("Contrasena: ").strip()
    resultado = verifica_login(usuario, clave)
    if resultado == "exito":
        print("Login finalizado con exito.")
        alertas = contar_alertas_no_leidas(usuario)
        if alertas > 0:
            print(f"[ATENCION] Tienes {alertas} alerta(s) de seguridad pendiente(s).")
        menu_principal(usuario)
    elif resultado == "no_clave":
        print("ERROR: Contrasena incorrecta.")
    elif resultado == "no_usuario":
        print("ERROR: Usuario no encontrado.")
    elif resultado == "bloqueado":
        print("ERROR: Cuenta bloqueada temporalmente por multiples intentos fallidos. Intenta en 30 minutos.")


def _mostrar_categorias():
    cats = listar_categorias()
    if cats:
        print("\n--- CATEGORIAS DISPONIBLES ---")
        for c in cats:
            print(f"  {c['id']}. {c['nombre']} - {c['descripcion']}")
    return cats


def _mostrar_tabla_contrasenas(contrasenas):
    if not contrasenas:
        print("No hay contrasenas guardadas.")
        return
    print("\n--- CONTRASENAS GUARDADAS ---")
    for c in contrasenas:
        estado_icono = ""
        estado = c.get("estado", "SIN_FECHA")
        if estado == "VENCIDA":
            estado_icono = "[VENCIDA]"
        elif estado == "POR_VENCER":
            estado_icono = "[POR VENCER]"
        nivel = c.get("nivel_seguridad", "-")
        cat = c.get("categoria_nombre", "Sin categoria")
        print(f"ID: {c['id']} | App: {c['usuario']} | Contrasena: {c['contrasena']} | Nivel: {nivel} | Cat: {cat} {estado_icono}")
        if c.get("url"):
            print(f"      URL: {c['url']}")
        if c.get("notas"):
            print(f"      Notas: {c['notas']}")


def menu_principal(usuario_activo):
    while True:
        print(f"\n--- MENU PRINCIPAL ({usuario_activo}) ---")
        print("1. Agregar nueva contrasena")
        print("2. Mostrar contrasenas guardadas")
        print("3. Editar una contrasena")
        print("4. Eliminar una contrasena")
        print("5. Eliminar todas las contrasenas")
        print("6. Ver mi perfil")
        print("7. Generar contrasena segura")
        print("8. Ver resumen de seguridad y caducidad")
        print("9. Ver historial")
        print("10. Ver logs de acceso")
        print("11. Ver alertas de seguridad")
        print("12. Cerrar sesion")

        opcion = input("Selecciona una opcion: ").strip()

        if opcion == "1":
            app = input("Usuario o aplicacion: ").strip()
            gen = input("Quieres generar una contrasena automaticamente? (s/n): ").strip().lower()
            categoria_id = None
            notas = None
            url = None
            if gen == "s":
                longitud = input("Longitud (default 16): ").strip()
                longitud = int(longitud) if longitud.isdigit() else 16
                contrasena = generar_contrasena(longitud=longitud)
                analisis = analizar_seguridad(contrasena)
                print(f"Contrasena generada: {contrasena}")
                print(f"Nivel de seguridad: {analisis['nivel']} ({analisis['puntaje']}/100)")
                guardar = input("Guardar esta contrasena? (s/n): ").strip().lower()
                if guardar != "s":
                    continue
                cats = _mostrar_categorias()
                if cats:
                    cid = input("ID de categoria (Enter para ninguna): ").strip()
                    if cid.isdigit():
                        categoria_id = int(cid)
                url = input("URL del sitio (opcional): ").strip() or None
                notas = input("Notas adicionales (opcional): ").strip() or None
                guardar_contrasena(usuario_activo, app, contrasena, es_generada=True,
                                   categoria_id=categoria_id, notas=notas, url=url)
            else:
                contrasena = input("Contrasena: ").strip()
                cats = _mostrar_categorias()
                if cats:
                    cid = input("ID de categoria (Enter para ninguna): ").strip()
                    if cid.isdigit():
                        categoria_id = int(cid)
                url = input("URL del sitio (opcional): ").strip() or None
                notas = input("Notas adicionales (opcional): ").strip() or None
                guardar_contrasena(usuario_activo, app, contrasena,
                                   categoria_id=categoria_id, notas=notas, url=url)

        elif opcion == "2":
            cats = _mostrar_categorias()
            filtro = input("Filtrar por categoria ID (Enter para todas): ").strip()
            categoria_id = int(filtro) if filtro.isdigit() else None
            contrasenas = mostrar_contrasenas(usuario_activo, categoria_id=categoria_id)
            _mostrar_tabla_contrasenas(contrasenas)

        elif opcion == "3":
            contrasenas = mostrar_contrasenas(usuario_activo)
            _mostrar_tabla_contrasenas(contrasenas)
            if contrasenas:
                id_c = input("\nID de la contrasena a editar: ").strip()
                if id_c.isdigit():
                    nueva = input("Nueva contrasena: ").strip()
                    cats = _mostrar_categorias()
                    cid = input("Nueva categoria ID (Enter para mantener): ").strip()
                    categoria_id = int(cid) if cid.isdigit() else None
                    notas = input("Nuevas notas (Enter para mantener): ").strip() or None
                    url = input("Nueva URL (Enter para mantener): ").strip() or None
                    editar_contrasena(usuario_activo, int(id_c), nueva,
                                      categoria_id=categoria_id, notas=notas, url=url)

        elif opcion == "4":
            contrasenas = mostrar_contrasenas(usuario_activo)
            _mostrar_tabla_contrasenas(contrasenas)
            if contrasenas:
                id_c = input("\nID de la contrasena a eliminar: ").strip()
                if id_c.isdigit():
                    eliminar_contrasena(usuario_activo, int(id_c))

        elif opcion == "5":
            confirmar = input("Seguro que quieres eliminar todo? (s/n): ").strip().lower()
            if confirmar == "s":
                eliminar_todas_contrasenas(usuario_activo)

        elif opcion == "6":
            perfil = obtener_perfil(usuario_activo)
            if perfil:
                print("\n--- MI PERFIL ---")
                print(f"Usuario: {perfil['nombre_usuario']}")
                print(f"Nombre completo: {perfil['nombre_completo'] or 'No especificado'}")
                print(f"Email: {perfil['email'] or 'No especificado'}")
                print(f"Registrado: {perfil['creado_en']}")

        elif opcion == "7":
            longitud = input("Longitud de la contrasena (default 16): ").strip()
            longitud = int(longitud) if longitud.isdigit() else 16
            nueva = generar_contrasena(longitud=longitud)
            analisis = analizar_seguridad(nueva)
            print(f"\nContrasena generada: {nueva}")
            print(f"Longitud: {len(nueva)}")
            print(f"Nivel: {analisis['nivel']}")
            print(f"Puntaje: {analisis['puntaje']}/100")

        elif opcion == "8":
            resumen = resumen_seguridad(usuario_activo)
            print("\n--- RESUMEN DE SEGURIDAD ---")
            print(f"Total contrasenas: {resumen['total']}")
            print(f"  Fuertes: {resumen['seguridad']['FUERTE']}")
            print(f"  Medias:  {resumen['seguridad']['MEDIA']}")
            print(f"  Debiles: {resumen['seguridad']['DEBIL']}")
            print("\n--- ESTADO DE CADUCIDAD ---")
            print(f"  Vigentes:    {resumen['caducidad']['VIGENTE']}")
            print(f"  Por vencer:  {resumen['caducidad']['POR_VENCER']}")
            print(f"  Vencidas:    {resumen['caducidad']['VENCIDA']}")
            print(f"  Sin fecha:   {resumen['caducidad']['SIN_FECHA']}")

        elif opcion == "9":
            hist = obtener_historial(usuario_activo)
            if not hist:
                print("No hay historial.")
            else:
                print("\n--- HISTORIAL ---")
                for h in hist:
                    print(f"[{h['fecha']}] {h['accion']} | ID Contrasena: {h['id_contrasena']} | {h['detalle'] or ''}")

        elif opcion == "10":
            logs = obtener_logs_acceso(usuario_activo)
            if not logs:
                print("No hay logs de acceso.")
            else:
                print("\n--- LOGS DE ACCESO ---")
                for l in logs:
                    print(f"[{l['fecha']}] {l['accion']} | IP: {l['ip_address'] or '-'} | {l['detalle'] or ''}")

        elif opcion == "11":
            generar_alertas_automaticas(usuario_activo)
            alertas = obtener_alertas(usuario_activo, solo_no_leidas=True)
            if not alertas:
                print("No tienes alertas pendientes.")
            else:
                print(f"\n--- ALERTAS PENDIENTES ({len(alertas)}) ---")
                for a in alertas:
                    print(f"[{a['fecha']}] {a['tipo']}: {a['mensaje']}")
                marcar = input("\nMarcar todas como leidas? (s/n): ").strip().lower()
                if marcar == "s":
                    for a in alertas:
                        marcar_alerta_leida(a["id"], usuario_activo)
                    print("Alertas marcadas como leidas.")

        elif opcion == "12":
            print("Sesion cerrada.")
            break
        else:
            print("Opcion no valida.")


def main():
    while True:
        print("\n=== GESTOR DE CONTRASENAS ===")
        print("1. Acceder")
        print("2. Registrarse")
        print("3. Recuperar contrasena")
        print("4. Salir")
        opcion = input("Escoja su opcion: ").strip()
        if opcion == "1":
            menu_login()
        elif opcion == "2":
            menu_registro()
        elif opcion == "3":
            menu_recuperar()
        elif opcion == "4":
            print("Hasta luego.")
            break
        else:
            print("Opcion no valida.")


if __name__ == "__main__":
    main()
