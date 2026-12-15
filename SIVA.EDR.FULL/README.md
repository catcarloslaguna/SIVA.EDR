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
# SIVA EDR - Implementacion completa

Esta carpeta constituye el desarrollo principal de SIVA EDR. Incluye Portal, agente Windows, agente Linux, biblioteca defensiva, dashboard, plantillas, activos, herramientas de construccion, validaciones y documentacion.

La distribucion modular se encuentra en las carpetas hermanas:

- `SIVA.EDR.PORTAL`: servidor central y dashboard.
- `SIVA.EDR.WINDOWS`: agente Windows.
- `SIVA.EDR.LINUX`: agente Linux.

Este arbol se utiliza para desarrollar, compilar y validar. No debe copiarse completo a cada endpoint.

## Componentes principales

- `dashboard.py`: API y dashboard central.
- `agent.py`: sensor Windows.
- `linux-agent/`: sensor Linux, instalador y servicio systemd.
- `edr/`: detecciones, almacenamiento, transporte, autenticacion, aislamiento, Event Logs, antimalware y respuesta.
- `templates/`: interfaz del dashboard y reporte ejecutivo.
- `assets/`: identidad visual.
- `validation/`: pruebas automatizadas.
- `Build-SIVA.ps1`: compilacion de binarios.
- `Package-SIVA.ps1`: empaquetado historico.
- `requirements.txt`: dependencias productivas.
- `requirements-build.txt`: dependencias de construccion.

## Configuracion limpia

El `config.json` incluido no contiene token ni direccion de endpoint. El servidor genera credenciales durante el primer inicio. No agregue secretos al repositorio ni a los ZIP.

---

# Documentacion funcional

~Analizar Mejorar Replicar~. ~SIVA.MEM.AK0625
Autor: Carlos Enrique Miguel Martinez 2027 - 2030.
Documentacion operativa de la instalacion local, actualizada el 15 de octubre de 2026.

## Agente Linux

SIVA incorpora un agente nativo para Ubuntu, Debian, Kali Linux, Linux Mint, Pop!_OS, Fedora, RHEL, Rocky Linux, AlmaLinux, CentOS, Arch, Manjaro, EndeavourOS, openSUSE y SUSE Linux Enterprise. El paquete se encuentra en `linux-agent` y se instala como servicio systemd:

```bash
sudo bash install.sh --server https://IP-SERVIDOR:8888 --token TOKEN_DEL_ENDPOINT
```

Para una red de laboratorio HTTP use conscientemente `--allow-http`. El agente Linux aparece en la misma vista Equipos y utiliza las mismas reglas, indicadores SHA-256, cuarentena, heartbeat y servidor central.

La version Linux 1.1.3 registra una identidad independiente por instalacion y detecta perfiles nativos para Nmap, SMB, Ncat/Netcat, Curl/Wget, manipulacion de logs y herramientas de acceso remoto. Utiliza bloqueo seguro: SSH, FTP, RDP, red, shells y escritorio grafico nunca se terminan. Los comandos iniciados mediante `sudo`, `sudoedit`, `su`, `doas` o `pkexec` generan alerta, pero no se terminan para proteger la sesion privilegiada. Las ejecuciones directas conservan la politica de bloqueo seguro configurada. Muestra identidad SIVA EDR al abrir una terminal o sesion SSH y una notificacion al iniciar el escritorio grafico.

Para actualizar una instalacion Linux existente, extraiga el paquete nuevo y ejecute nuevamente `install.sh` con la misma URL y token. El servicio se reemplaza y reinicia conservando configuracion, cola y cuarentena. En la primera ejecucion de esta version se crea el metadato de identidad del equipo para impedir colisiones entre copias del agente.

Si varios endpoints antiguos compartian identidad, todos apareceran por separado despues de actualizar y reiniciar cada agente. La fila antigua quedara sin conexion y puede darse de baja desde la pestana Equipos cuando hayan transcurrido al menos dos minutos.

## Proposito

Supervision de endpoints Windows y Linux mediante telemetria, reglas de deteccion y funciones de respuesta.

## Acceso desde dispositivos moviles

El dashboard escucha en `0.0.0.0:8888`. Desde un telefono o tableta conectado a la misma red abra `http://IP-DEL-SERVIDOR:8888`. No utilice `127.0.0.1` desde el movil porque esa direccion apunta al propio dispositivo. La interfaz adapta el menu, inventario, botones, comentarios y paneles al ancho de la pantalla. El Firewall del servidor debe permitir TCP 8888 para el perfil de red correspondiente.

## Funciones y caracteristicas

- Dashboard de equipos, eventos, alertas, severidad y cobertura de endpoints.
- Inventario de sistema operativo por equipo: nombre, edicion, version, compilacion, arquitectura, dominio y usuario activo.
- Historial de cambios de sistema operativo disponible desde la pestana Equipos.
- Navegacion lateral permanente con accesos agrupados para monitoreo, administracion y documentacion.
- Consulta y administracion de reglas, politicas y hashes de malware.
- Analisis de archivos y consulta de cuarentena. Un SHA-256 agregado a Indicadores de malware se distribuye y provoca la revision inmediata de las rutas vigiladas; cualquier coincidencia se mueve a cuarentena y se reporta al servidor.
- Reporte ejecutivo local con eventos, alertas, cobertura, indicadores SHA-256, actividad antimalware y archivos en cuarentena.
- Agente separado del dashboard: el arranque integrado inicia solamente la interfaz y su API.

## Inicio y acceso

Desde la carpeta SIVA.EDR, ejecutar `iniciador.bat`. Este iniciador autonomo activa primero el servidor y dashboard en el puerto 8888 y despues valida e inicia el agente local.
`start_dasboard.bat` inicia unicamente el servidor central como administrador, habilita TCP/8888 para el perfil privado y genera `agent-config.json` con la IPv4 LAN, el puerto y el token vigentes. `start_agent.bat` inicia unicamente el agente; si encuentra `agent-config.json` en su misma carpeta, importa automaticamente `server_url`, `ingest_token` y la politica de transporte sin reemplazar el resto de `config.json`. Tambien puede ejecutarse `python iniciador.py` para invocar el mismo flujo autonomo.

Para apagar completamente el modulo, ejecutar `close_edr.bat`. El cierre detiene el agente, el dashboard, los notificadores, las herramientas auxiliares y cualquier ejecucion Python iniciada desde SIVA.EDR; conserva la configuracion, eventos, reglas y la tarea programada.
El principal llama a los iniciadores de cada proyecto y notifica los modulos que no pudieron arrancar.

Direccion de este proyecto: http://192.168.1.71:8888/
Para entrar desde la propia PC tambien puede usarse http://127.0.0.1:8888/.
`--sin-navegador` inicia sin abrir una pestana. En CDC, `--solo-consola` inicia unicamente el control maestro.

## Autenticacion y sesiones

Desde una sesion activa de CDC en http://192.168.1.71:8050/, sus hipervinculos abren cada modulo sin volver a solicitar credenciales, incluido EDR. Se utiliza un ticket de un solo uso y 30 segundos de validez, validado contra la sesion y los permisos vigentes.

La entrada por URL directa solicita iniciar sesion. Se utilizan las cuentas existentes y se respetan los permisos asignados; el arranque no restablece contrasenas. EDR conserva su autenticacion nativa para la entrada directa.
Cada modulo ofrece Cerrar sesion y termina tras 300 segundos de inactividad real; el sondeo automatico no cuenta como actividad. Si el acceso fue desde CDC, Cerrar sesion revoca la sesion central y todos los modulos asociados, y vuelve al login CDC. Si el acceso fue por URL directa, cierra unicamente el modulo y vuelve a su login. Las sesiones directas tienen su ciclo independiente; cerrar la sesion central revoca las sesiones asociadas a ella.

## Funcionamiento

Iniciar el dashboard → revisar cobertura y alertas → validar evidencia → aplicar la respuesta disponible → verificar y documentar el resultado. El agente se inicia manualmente cuando el operador lo decide.

## Requisitos

Windows, Python 3.11 o posterior para el iniciador integrado y dependencias de requirements.txt. El iniciador prepara las dependencias del dashboard en SIVA.CONSOLE/.runtime si faltan. No requiere Docker para el dashboard.

## Arquitectura y configuracion

En modo autonomo, el dashboard escucha en `0.0.0.0:8888` y el agente local se conecta a `http://127.0.0.1:8888`. El iniciador del dashboard sincroniza el token activo con `data/ingest.token`. Para endpoints remotos, publique el servidor mediante HTTPS, configure `server_url` con esa direccion y conserve el mismo token de ingesta.

La IP del servidor y el puerto CDC se configuran en SIVA.CONSOLE/config.toml. Los contratos de los modulos se declaran en SIVA.CONSOLE/modules/*.toml; launcher.py y los adaptadores comparten esa configuracion. El firewall permite unicamente LocalSubnet para TCP 8050–8090. No se publica la plataforma en Internet.
La apariencia visual, el icono autorun.ico, el lema y los controles nativos se conservan. La musica permanece apagada.

## Archivos principales

dashboard.py: servidor y dashboard. agent.py: agente. edr/: recoleccion, reglas, almacenamiento, transporte y respuesta. templates/: interfaz. config.json: configuracion local. start_agent.bat: arranque manual del agente. `coamndos prueba.txt`: guia integral de validacion operativa y simulaciones seguras. Build-SIVA.ps1 y Package-SIVA.ps1: compilacion y empaquetado. validation/: verificaciones.

## Reportes y datos

Los modulos ofrecen Reporte ejecutivo con identidad SIVA, estadisticas de sus registros y alcance de los resultados. El HTML puede imprimirse o guardarse como PDF desde el navegador. CDC coordina el acceso a estos reportes; los indicadores proceden de cada modulo.
Los datos, cuentas y volumenes existentes no se borran al iniciar. En SGIS la persistencia es propia del navegador y debe exportarse explicitamente para transferirla o respaldarla.

## Alcance y limites

La ausencia de alertas no demuestra ausencia de actividad maliciosa. La cobertura depende de agentes activos y correctamente configurados. La autenticacion nativa EDR sigue disponible para el acceso directo. Fechas de actualizacion y activacion del producto: noviembre de 2026; no se alteran fechas historicas.

## Verificacion y solucion de problemas

Si no abre el dashboard, revisar que el iniciador termine sin errores y que el puerto 8888 este disponible. No sustituirlo automaticamente por otro puerto.
Consultar los archivos *.stdout.log, *.stderr.log y *.pid de SIVA.CONSOLE/data. Si el modulo usa contenedores, comprobar Docker Desktop y su estado. En SGIS, comprobar Node.js; en EDR, revisar las dependencias del dashboard y la configuracion manual del agente.
Si una sesion expira, abrir de nuevo desde CDC o usar el login directo.
La comprobacion conjunta es `python SIVA.CONSOLE/tests/smoke_local.py --lan`, ejecutada desde la raiz. Revisa acceso, sesiones y dashboards; no inicia agentes ni escaneos.

## Logs y eventos de seguridad

La seccion **Logs y Eventos de Seguridad** centraliza telemetria normalizada de procesos, conexiones TCP/UDP, consultas DNS, autenticacion, privilegios, PowerShell, archivos, Registro, tareas programadas, Defender e instalacion de servicios o software. Muestra Event ID, EventRecordID, canal, proveedor, nivel, SID, fuente, severidad, categoria, proceso padre y detalle tecnico; permite filtrar por fecha, equipo, usuario, IP, proceso, comando, Event ID, canal, fuente y proveedor, y exportar CSV o JSON.

El agente utiliza la API nativa Windows Event Log mediante `EvtSubscribe`, `EvtQuery` y `EvtRender`. Monitorea los canales seleccionados en `event_log_channels`; la configuracion inicial incluye Application, Security, System, Setup, ForwardedEvents, PowerShell, Sysmon, Task Scheduler y Windows Defender. No instala Sysmon ni modifica la auditoria de Windows. En Equipos se informa si una fuente esta esperando validacion, recibe eventos, no esta disponible o fue denegada. Para obtener Security se recomienda ejecutar el agente con privilegios administrativos o conceder los permisos minimos apropiados. Para Sysmon, el producto debe estar instalado y su canal operativo activo.

Los bookmarks de `event_log_bookmark_path` reanudan las suscripciones despues de reiniciar sin reproducir el historial completo. La cola SQLite local conserva eventos durante interrupciones de red. La deduplicacion combina endpoint, canal, EventRecordID y TimeCreated para tolerar reinicios o limpieza del registro. `event_retention_days`, `event_log_max_per_channel` y `event_log_max_xml_chars` controlan retencion, volumen y tamano. Las correlaciones iniciales cubren fallos repetidos de autenticacion, PsExec/PSEXESVC y claves comunes de persistencia.

Los eventos remotos aceptados por el servidor tambien se respaldan como JSON Lines en `Bakup-Logs`. El nombre sigue `AAAAMMDD_IP_TIPO.jsonl`, por ejemplo `20261019_127.0.0.1_eventlog.jsonl`. Los lotes posteriores del mismo dia, equipo y tipo se agregan al archivo sin sobrescribir los registros anteriores.

## Distribucion selectiva y aislamiento

La seccion **Distribucion de reglas** permite seleccionar uno o varios equipos y solicitar **Actualizar**, **Aislar** o **Recuperar**. Cada solicitud queda pendiente hasta que el agente la recibe y confirma su resultado. La vista muestra si la accion esta pendiente, aplicada o fallida, junto con el mensaje del endpoint.

El aislamiento usa reglas identificadas de Windows Defender Firewall para bloquear el trafico entrante y el trafico saliente excepto la IPv4 del servidor SIVA. Las exclusiones se generan como listas CIDR validas para `netsh`, sin incluir las direcciones reservadas `0.0.0.0` y `255.255.255.255`. El agente debe ejecutarse con privilegios administrativos y `server_url` debe contener una IPv4 remota explicita. Si estas condiciones no se cumplen, no se aplica un aislamiento parcial. **Recuperar** elimina exclusivamente las reglas de Firewall creadas por SIVA.

La importacion EVTX se realiza desde la vista Logs y Eventos de Seguridad. Se valida la cabecera, se limita el archivo a 100 MB, se calcula SHA-256, se procesa mediante `EvtQuery` en modo archivo y se deduplican sus eventos. Los filtros Event ID, proveedor y fecha pueden aplicarse antes de importar. El XML original se conserva hasta el limite configurado y se marca cuando fue truncado.

Para una validacion controlada ejecute `Validate-SIVA-EventLogs.ps1`. Sin parametros genera un proceso y un intento de autenticacion fallido; `-IncludeServiceInstall` agrega una creacion y eliminacion de servicio sin iniciarlo y requiere una consola elevada. El script consulta la politica de auditoria, pero nunca la cambia automaticamente.

El token de ingesta protege el acceso del agente al servidor y `transport_require_https` obliga HTTPS para destinos remotos; HTTP se acepta unicamente para loopback. Coloque el dashboard detras de un proxy TLS confiable, limite el puerto 8888 a la red autorizada y proteja `config.json`, `data/ingest.token`, los bookmarks y la base SQLite.

En una distribucion limpia, `data` no contiene base, identidad, credenciales ni tokens. Ejecute primero `start_dasboard.bat`: el servidor generara el token de ingesta, la contrasena administrativa inicial y `agent-config.json`. Copie manualmente `agent-config.json` a la carpeta raiz de cada agente antes de ejecutar `start_agent.bat`. Tambien puede descargarlo desde Equipos o Reglas y respuesta, en “Distribucion de reglas”. Trate este archivo como secreto porque contiene el token de ingesta. Los registros nuevos apareceran unicamente despues de iniciar los componentes.

En Distribucion de reglas, los equipos se muestran en dos grupos: permitidos y aislados. Un endpoint aislado mantiene unicamente la comunicacion de control necesaria para enviar heartbeat y recibir una orden de recuperacion; no descarga reglas, hashes ni nuevas versiones de politica. Debe recuperarse antes de utilizar “Actualizar seleccionados”.

La vista Equipos permite alternar entre Todos, Conectados y Sin conexion. Solo un equipo sin conexion puede darse de baja. Esta operacion elimina su registro de inventario, historial tecnico y acciones pendientes, pero conserva sus eventos y alertas como evidencia. Si el agente vuelve a conectarse, reaparecera automaticamente.

## Respaldos y mantenimiento

Los respaldos se centralizan en SIVA.BAKUPS/SIVA.EDR; no crear carpetas bakup dentro del proyecto. Conservar los respaldos anteriores y excluir credenciales, bases privadas y entornos de ejecucion de los respaldos de codigo.

Package-SIVA.ps1 guarda los paquetes en SIVA.BAKUPS/SIVA.EDR/paquetes. Las copias mensuales de alertas se destinan a SIVA.BAKUPS/SIVA.EDR/log_backups. Consultar GUIA_VALIDACION.txt, README tecnico previo respaldado y los scripts de configuracion antes de instalar o reconfigurar agentes.
