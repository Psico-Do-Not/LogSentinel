from log_analyzer import analizar_logs, mostrar_resultados
from database import consultar_eventos
from database import consultar_incidentes
from reports import exportar_csv, exportar_json
from incident_detector import detectar_incidentes


def iniciar():

    while True:

        print("\n================================")
        print("       LOGSENTINEL v1.0")
        print("================================")

        print("\n1. Analizar registros")
        print("2. Consultar eventos guardados")
        print("3. Exportar informe CSV")
        print("4. Exportar informe JSON")
        print("5. Detectar incidentes")
        print("6. Consultar historial de incidentes")
        print("7. Salir")
        
        opcion = input("\nSeleccioná una opción: ")

        if opcion == "1":

            fallidos, exitosos, nuevos, duplicados = analizar_logs(
                "logs/auth.log"
            )

            mostrar_resultados(
                fallidos, exitosos, nuevos, duplicados
            )

        elif opcion == "2":

            eventos = consultar_eventos()

            print("\n========== HISTORIAL ==========")

            for evento in eventos:
                print(evento)

            print(f"\nTotal de eventos: {len(eventos)}")

        elif opcion == "3":

            exportar_csv()

        elif opcion == "4":

            exportar_json()

        elif opcion == "5":

            detectar_incidentes()

        elif opcion == "6":

            incidentes = consultar_incidentes()

            print("\n========== HISTORIAL DE INCIDENTES ==========")

            if not incidentes:
                print("\nNo hay incidentes registrados.")

            else:
                for incidente in incidentes:
                    print("\nID:", incidente[0])
                    print("Fecha:", incidente[1])
                    print("IP sospechosa:", incidente[2])
                    print("Nivel:", incidente[3])
                    print("Intentos:", incidente[4])
                    print("Usuarios afectados:", incidente[5])
                    print("Descripción:", incidente[6])

            print(f"\nTotal de incidentes: {len(incidentes)}")

        elif opcion == "7":

            print("\nCerrando LogSentinel...")
            break

        else:

            print("\nOpción no válida.")


if __name__ == "__main__":
    iniciar()
