import nmap
import csv
from datetime import datetime

# Configuración del rango (10.190.0.1 a 10.190.7.255 es un /21)
TARGET_RANGE = "10.190.0.1-10.190.7.255"

def run_scan():
    # 1. Generar el nombre del archivo con la fecha y hora actual
    ahora = datetime.now()
    timestamp_archivo = ahora.strftime("%Y%m%d_%H%M%S")
    nombre_archivo = f"barrido_{timestamp_archivo}.csv"
    
    nm = nmap.PortScanner()
    
    print(f"--- Iniciando escaneo en: {ahora.strftime('%Y-%m-%d %H:%M:%S')} ---")
    print(f"Rango: {TARGET_RANGE}")
    print(f"Guardando en: {nombre_archivo}")

    # Ejecutar escaneo (-sn para ping scan, optimiza velocidad)
    nm.scan(hosts=TARGET_RANGE, arguments='-sn')

    # 2. Crear y escribir el archivo CSV
    with open(nombre_archivo, mode='w', newline='') as file:
        writer = csv.writer(file)
        # Cabeceras
        writer.writerow(["IP", "Estado", "Latencia", "Fecha_Hora_Escaneo"])

        # Nmap devuelve solo los hosts que respondieron por defecto
        for host in nm.all_hosts():
            ip = host
            estado = "Activo" if nm[host].state() == 'up' else "Sin respuesta"
            
            # Extraer latencia
            # A veces nmap no devuelve la latencia si es demasiado baja o por el tipo de ping
            latencia = nm[host].get('status', {}).get('latency', 'N/A')
            
            # Marca de tiempo para la fila específica
            registro_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            writer.writerow([ip, estado, latencia, registro_hora])
            print(f"[+] {ip} respondido.")

    print(f"\nProceso finalizado. Se han registrado {len(nm.all_hosts())} IPs activas.")

if __name__ == "__main__":
    try:
        run_scan()
    except KeyboardInterrupt:
        print("\nEscaneo cancelado por el usuario.")
    except Exception as e:
        print(f"Ocurrió un error: {e}")