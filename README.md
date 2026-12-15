<!--
# -*- coding: utf-8 -*-
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⠤⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⢊⣤⣄⣀⠀⠉⠛⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⢠⠁⣾⣿⠏⠀⠈⠲⣤⣄⣀⠈⠙⠛⠿⠿⣿⣿⣿⣿⠇⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠈⢸⣿⣿⠀⠀⠀⠛⠈⠻⣿⣿⣶⣦⣤⣀⡀⠀⠉⠉⢂⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠘⡈⠿⣿⡄⠀⠀⠀⠀⠀⢈⡟⠛⠛⠛⣛⡛⠛⠒⣦⡀⠃
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣦⣌⡙⠲⢤⣀⣠⣴⣿⡇⠀⠀⠀⠈⠁⠀⢀⣿⡗⠸
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⣿⣿⣶⣤⣉⠙⠻⠿⣿⣄⡀⠀⠀⠀⣠⣾⡿⢁⠃
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡟⠉⠿⢿⣿⣿⣿⣷⣶⣤⣌⣉⣙⠛⠛⠛⢋⠐⠁⠀
# ⠀⠀⠀⠀⠀⠀⢀⣀⡀⡿⠄⠘⠠⢀⠌⠉⠛⠻⠿⢿⣿⣿⣿⣿⡟⠁⠀⠀⠀⠀
# ⠀⣀⣤⣶⣾⣿⣿⣿⢻⣷⣀⠁⠀⡀⠀⠂⠤⢀⡀⡀⠀⠘⢹⡿⠀⠀⠀⠀⠀⠀
# ⠙⢿⣿⣿⣿⣿⣿⣿⣧⡻⣿⣷⣤⣀⠁⠐⠀⠀⠰⠀⣀⣀⣼⠁⠀⠀⠀⠀⠀⠀
# ⠀⠀⠉⠻⣿⣿⣿⣿⣿⣿⣮⣛⢿⣿⣿⣷⣦⣤⣤⣤⣤⣾⢣⣦⡀⠀⠀⠀⠀⠀
# ⠀⠀⠀⠀⠀⠙⠻⣿⣿⣿⣿⣿⣿⣾⣭⣽⣟⣛⣛⣛⣻⣥⣿⣿⣿⣦⠀⠀⠀⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠉⠛⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀⠀⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠉⠛⠛⠿⠿⠿⣿⣿⣿⣿⣿⣿⠿⠿⠓⠀⠀
# SIVA EDR
# Carlos Enrique Miguel Martinez 2027 - 2030
-->
# SIVA EDR

Plataforma defensiva para supervisar endpoints Windows y Linux, centralizar telemetria, administrar reglas, detectar malware y aplicar acciones de respuesta desde un Portal unico.

**Producto:** EDR INTELIGENCIA SIVA  
**Proyecto:** SIVA EDR  
**Registro interno:** Version Original SIVA  
**Propietario:** Carlos Enrique Miguel Martinez  
**Fecha del producto:** Enero 2027 al 2030  
**Puerto del Portal:** TCP/8888

## Estructura

```text
SIVA.EDR/
|-- README.md
|-- Empaquetar-SIVA-EDR.ps1
|-- PAQUETES/
|-- SIVA.EDR.PORTAL/
|-- SIVA.EDR.WINDOWS/
|-- SIVA.EDR.LINUX/
`-- SIVA.EDR.FULL/
```

### SIVA.EDR.PORTAL

Servidor central y dashboard. Recibe telemetria, registra endpoints, almacena eventos, distribuye reglas e indicadores, administra aislamiento, cuarentena, reportes y exportaciones.

Archivos principales:

- `start_portal.bat`: iniciador recomendado.
- `start_dasboard.bat`: iniciador compatible con versiones anteriores.
- `close_portal.bat`: detiene el dashboard.
- `bin/SIVA-Dashboard.exe`: servidor compilado.
- `dashboard.py`: codigo fuente del Portal.
- `templates/` y `assets/`: interfaz web.
- `edr/`: biblioteca compartida.
- `config.json`: configuracion limpia del servidor.
- `data/`: datos creados durante la primera ejecucion.
- `Bakup-Logs/`: exportaciones de logs remotos.
- `INSTRUCCIONES.txt`: guia operativa.

El Portal escucha en `0.0.0.0:8888`. Se abre localmente con `http://127.0.0.1:8888` y desde la red con `http://IP-DEL-SERVIDOR:8888`.

### SIVA.EDR.WINDOWS

Agente para endpoints Windows. Recolecta procesos, conexiones, Windows Event Logs, hashes y telemetria; descarga politicas y ejecuta respuestas autorizadas.

Archivos principales:

- `start_agent.bat` y `close_agent.bat`.
- `bin/SIVA-Agent.exe`.
- `bin/SIVA-Notifier.exe`.
- `bin/SIVA-File-Scanner.exe`.
- `bin/SIVA-RuleTester.exe`.
- `SIVA-EDR-Agent-Windows-Setup_v1.0.0.exe`: instalador grafico que solicita y valida IPv4, puerto y token del Portal antes de instalar.
- `Configure-SIVA-Agent.ps1`.
- `Install-SIVA-ContextMenu.ps1`.
- `agent.py`, `edr/` y `config.json` sin credenciales.
- `INSTRUCCIONES.txt`.

La forma recomendada de vincularlo es descargar `agent-config.json` desde el Portal, copiarlo junto a `start_agent.bat` y ejecutar como administrador.

### Instaladores Windows

Los paquetes finales se generan en `SIVA.EDR/Instaladores`:

- `SIVA-EDR-Agent-Windows-Setup_v1.0.0.exe` instala el agente y crea la regla de salida `SIVA EDR` limitada a la IPv4 y puerto del Portal.
- `SIVA-EDR-Dashboard-Windows-Setup_v1.0.0.exe` instala el Portal y crea la regla de entrada `SIVA EDR Portal` para la subred local privada.

Ambos requieren elevacion administrativa, emplean una interfaz grafica SIVA en negro y rojo y protegen sus datos operativos mediante atributos y permisos de Windows.

### SIVA.EDR.LINUX

Agente Python nativo para Ubuntu, Debian, Kali Linux, Linux Mint, Pop!_OS, Fedora, RHEL, Rocky, AlmaLinux, CentOS, Arch, Manjaro, EndeavourOS, openSUSE y SUSE Linux Enterprise.

Archivos principales:

- `siva_linux_agent.py`.
- `install.sh` y `uninstall.sh`.
- `siva-edr.service`.
- `config.example.json`.
- Banners para terminal, SSH y escritorio.
- `INSTRUCCIONES.txt`.

Ejemplo HTTP de laboratorio:

```bash
sudo bash install.sh \
  --server http://192.168.74.144:8888 \
  --token "TOKEN_DEL_ENDPOINT" \
  --allow-http
```

Comprobacion:

```bash
sudo systemctl status siva-edr
sudo journalctl -u siva-edr -f
```

La version Linux 1.1.4 usa bloqueo seguro. SSH, FTP, RDP, red, shells y escritorio grafico no se terminan. Los procesos iniciados mediante `sudo`, `sudoedit`, `su`, `doas` o `pkexec` generan alertas sin cerrar la sesion. El banner CDC aparece una vez por terminal interactiva o sesion SSH y la alerta grafica se inicia mediante XDG Autostart.

Prueba manual de banners:

```bash
source /etc/profile.d/siva-edr-banner.sh
/usr/local/bin/siva-edr-desktop-banner
cat "${XDG_RUNTIME_DIR:-/tmp}/siva-edr-desktop-banner-${UID}.log"
```

### SIVA.EDR.FULL

Implementacion principal para desarrollo, mantenimiento, compilacion y validacion. Contiene Portal, agentes, biblioteca EDR, plantillas, activos, pruebas, herramientas de construccion y documentacion.

No debe distribuirse completo a cada endpoint. Para despliegues use el modulo correspondiente.

## Flujo de despliegue

### 1. Portal

1. Copie `SIVA.EDR.PORTAL` al servidor central.
2. Ejecute `start_portal.bat` como administrador.
3. Permita TCP/8888 en el perfil privado.
4. Inicie sesion con la contraseña creada en `data` y cambiela.
5. Descargue la configuracion de agentes desde Equipos.

### 2. Windows

1. Copie `SIVA.EDR.WINDOWS` al endpoint.
2. Coloque el `agent-config.json` generado por el Portal en su raiz.
3. Ejecute `start_agent.bat` como administrador.
4. Confirme el equipo en el Portal.

### 3. Linux

1. Copie `SIVA.EDR.LINUX` al endpoint.
2. Use la IP y token generados por el Portal.
3. Ejecute `install.sh` con `sudo`.
4. Compruebe el servicio y sus logs.
5. Confirme el equipo en el Portal.

## Seguridad del empaquetado

Los modulos se entregan sin tokens, contraseñas, bases de datos ni identidades de endpoint. No copie entre equipos:

```text
data/edr.db
data/ingest.token
data/management.token
data/session.secret
data/initial_administrator_password.txt
data/endpoint.id
data/endpoint.identity.json
data/pending.json
data/policy.json
agent-config.json
```

HTTP se reserva para laboratorios controlados. Para produccion use HTTPS. No publique tokens ni contraseñas generadas durante la operación.

## Desarrollo y validacion

Use `SIVA.EDR.FULL` para cambios de codigo. Antes de publicar:

1. Crear respaldo incremental.
2. Ejecutar validaciones Python.
3. Comprobar Bash con `bash -n`.
4. Comprobar Python con `py_compile`.
5. Confirmar que los ZIP no contienen secretos o identidades.
6. Actualizar `CHANGELOG.txt` y los README.
7. Generar los paquetes desde una estructura limpia.

El proyecto original permanece conservado. Los respaldos se almacenan fuera de esta estructura en `SIVA.BAKUPS/SIVA.EDR`.

## Generar paquetes

Ejecute desde PowerShell:

```powershell
.\Empaquetar-SIVA-EDR.ps1 -Version "1.0.1"
```

Los ZIP y sus hashes SHA-256 se generan en `PAQUETES`.
