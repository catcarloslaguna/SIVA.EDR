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

SIVA EDR · SIVA ORIGINAL
Fecha del producto: Enero 2027 al 2030.

~Analizar Mejorar Replicar~. ~SIVA.MEM.AK0625
Autor: Carlos Enrique Miguel Martinez 2027 - 2030.
Documentacion operativa de la instalacion local, actualizada el 15 de octubre de 2026.

AGENTE LINUX
SIVA incorpora un agente nativo para Ubuntu, Debian, Kali Linux, Linux Mint, Pop!_OS, Fedora, RHEL, Rocky Linux, AlmaLinux, CentOS, Arch, Manjaro, EndeavourOS, openSUSE y SUSE Linux Enterprise. Se encuentra en la carpeta linux-agent y se instala como servicio systemd con install.sh. Utiliza el mismo servidor, token, reglas, indicadores SHA-256, cuarentena y dashboard. Consulte linux-agent/README.md para los comandos completos.

La version Linux 1.1.3 evita identidades duplicadas y agrega bloqueo seguro. SSH, FTP, RDP, servicios de red, shells y escritorio grafico nunca se terminan. Los comandos iniciados mediante sudo, sudoedit, su, doas o pkexec generan alerta sin terminar el comando hijo ni la sesion. Muestra un banner SIVA EDR en terminales y SSH, ademas de una notificacion al iniciar el escritorio grafico. Para actualizar, vuelva a ejecutar install.sh con la misma URL y token.

Proposito

Supervision de endpoints Windows mediante telemetria, reglas de deteccion y funciones de respuesta.

ACCESO DESDE MOVILES
Desde un telefono o tableta en la misma red abra http://IP-DEL-SERVIDOR:8888. No utilice 127.0.0.1 desde otro dispositivo. El dashboard escucha en 0.0.0.0:8888 y adapta menu, inventario, botones, comentarios y paneles a pantallas pequenas. El Firewall del servidor debe permitir TCP 8888.

Funciones y caracteristicas

- Dashboard de equipos, eventos, alertas, severidad y cobertura de endpoints.
- Inventario de sistema operativo por equipo: nombre, edicion, version, compilacion, arquitectura, dominio y usuario activo.
- Historial de cambios de sistema operativo disponible desde la pestana Equipos.
- Navegacion lateral permanente con accesos agrupados para monitoreo, administracion y documentacion.
- Consulta y administracion de reglas, politicas y hashes de malware.
- Analisis de archivos y consulta de cuarentena. Un SHA-256 agregado a Indicadores de malware se distribuye y provoca la revision inmediata de las rutas vigiladas; cualquier coincidencia se mueve a cuarentena y se reporta al servidor.
- Reporte ejecutivo local con eventos, alertas, cobertura, indicadores SHA-256, actividad antimalware y archivos en cuarentena.
- Agente separado del dashboard: el arranque integrado inicia solamente la interfaz y su API.

Inicio y acceso

Desde la carpeta SIVA.EDR, ejecutar iniciador.bat. Este iniciador autonomo activa primero el servidor y dashboard en el puerto 8888 y despues valida e inicia el agente local.
start_dasboard.bat inicia unicamente el servidor central como administrador, habilita TCP/8888 para el perfil privado y genera agent-config.json con la IPv4 LAN, el puerto y el token vigentes. start_agent.bat inicia unicamente el agente; si encuentra agent-config.json en su misma carpeta, importa automaticamente server_url, ingest_token y la politica de transporte sin reemplazar el resto de config.json. Tambien puede ejecutarse python iniciador.py para invocar el mismo flujo autonomo.

Para apagar completamente el modulo, ejecutar close_edr.bat. El cierre detiene el agente, el dashboard, los notificadores, las herramientas auxiliares y cualquier ejecucion Python iniciada desde SIVA.EDR; conserva la configuracion, eventos, reglas y la tarea programada.
El principal llama a los iniciadores de cada proyecto y notifica los modulos que no pudieron arrancar.

Direccion de este proyecto: http://192.168.1.71:8888/
Para entrar desde la propia PC tambien puede usarse http://127.0.0.1:8888/.
--sin-navegador inicia sin abrir una pestana. En CDC, --solo-consola inicia unicamente el control maestro.

Autenticacion y sesiones

Desde una sesion activa de CDC en http://192.168.1.71:8050/, sus hipervinculos abren cada modulo sin volver a solicitar credenciales, incluido EDR. Se utiliza un ticket de un solo uso y 30 segundos de validez, validado contra la sesion y los permisos vigentes.

La entrada por URL directa solicita iniciar sesion. Se utilizan las cuentas existentes y se respetan los permisos asignados; el arranque no restablece contrasenas. EDR conserva su autenticacion nativa para la entrada directa.
Cada modulo ofrece Cerrar sesion y termina tras 300 segundos de inactividad real; el sondeo automatico no cuenta como actividad. Si el acceso fue desde CDC, Cerrar sesion revoca la sesion central y todos los modulos asociados, y vuelve al login CDC. Si el acceso fue por URL directa, cierra unicamente el modulo y vuelve a su login. Las sesiones directas tienen su ciclo independiente; cerrar la sesion central revoca las sesiones asociadas a ella.

Funcionamiento

Iniciar el dashboard → revisar cobertura y alertas → validar evidencia → aplicar la respuesta disponible → verificar y documentar el resultado. El agente se inicia manualmente cuando el operador lo decide.

Requisitos

Windows, Python 3.11 o posterior para el iniciador integrado y dependencias de requirements.txt. El iniciador prepara las dependencias del dashboard en SIVA.CONSOLE/.runtime si faltan. No requiere Docker para el dashboard.

Arquitectura y configuracion

En modo autonomo, el dashboard escucha en 0.0.0.0:8888 y el agente local se conecta a http://127.0.0.1:8888. El iniciador del dashboard sincroniza el token activo con data/ingest.token. Para endpoints remotos, publique el servidor mediante HTTPS, configure server_url con esa direccion y conserve el mismo token de ingesta.

La IP del servidor y el puerto CDC se configuran en SIVA.CONSOLE/config.toml. Los contratos de los modulos se declaran en SIVA.CONSOLE/modules/*.toml; launcher.py y los adaptadores comparten esa configuracion. El firewall permite unicamente LocalSubnet para TCP 8050–8090. No se publica la plataforma en Internet.
La apariencia visual, el icono autorun.ico, el lema y los controles nativos se conservan. La musica permanece apagada.

Archivos principales

dashboard.py: servidor y dashboard. agent.py: agente. edr/: recoleccion, reglas, almacenamiento, transporte y respuesta. templates/: interfaz. config.json: configuracion local. start_agent.bat: arranque manual del agente. coamndos prueba.txt: guia integral de validacion operativa y simulaciones seguras. Build-SIVA.ps1 y Package-SIVA.ps1: compilacion y empaquetado. validation/: verificaciones.

Reportes y datos

Los modulos ofrecen Reporte ejecutivo con identidad SIVA, estadisticas de sus registros y alcance de los resultados. El HTML puede imprimirse o guardarse como PDF desde el navegador. CDC coordina el acceso a estos reportes; los indicadores proceden de cada modulo.
Los datos, cuentas y volumenes existentes no se borran al iniciar. En SGIS la persistencia es propia del navegador y debe exportarse explicitamente para transferirla o respaldarla.

Alcance y limites

La ausencia de alertas no demuestra ausencia de actividad maliciosa. La cobertura depende de agentes activos y correctamente configurados. La autenticacion nativa EDR sigue disponible para el acceso directo. Fechas de actualizacion y activacion del producto: noviembre de 2026; no se alteran fechas historicas.

Verificacion y solucion de problemas

Si no abre el dashboard, revisar que el iniciador termine sin errores y que el puerto 8888 este disponible. No sustituirlo automaticamente por otro puerto.
Consultar los archivos *.stdout.log, *.stderr.log y *.pid de SIVA.CONSOLE/data. Si el modulo usa contenedores, comprobar Docker Desktop y su estado. En SGIS, comprobar Node.js; en EDR, revisar las dependencias del dashboard y la configuracion manual del agente.
Si una sesion expira, abrir de nuevo desde CDC o usar el login directo.
La comprobacion conjunta es python SIVA.CONSOLE/tests/smoke_local.py --lan, ejecutada desde la raiz. Revisa acceso, sesiones y dashboards; no inicia agentes ni escaneos.

Logs y eventos de seguridad

El agente utiliza EvtSubscribe, EvtQuery y EvtRender de la API nativa Windows Event Log. Los canales se seleccionan en event_log_channels; por defecto incluye Application, Security, System, Setup, ForwardedEvents, PowerShell, Sysmon, Task Scheduler y Windows Defender.

Los bookmarks se guardan en event_log_bookmark_path. Event ID, EventRecordID, Provider, Channel, Computer, TimeCreated, Level, EventData, SID y XML original se conservan junto con los campos normalizados. El dashboard filtra por Event ID, canal, proveedor, fuente, fecha, equipo, usuario, IP, proceso y comando.

RESPALDO DE LOGS REMOTOS
Los eventos aceptados por el servidor se guardan adicionalmente en Bakup-Logs como JSON Lines. El formato es AAAAMMDD_IP_TIPO.jsonl; por ejemplo, 20261019_127.0.0.1_eventlog.jsonl. Los nuevos eventos se agregan sin sobrescribir los anteriores.

DISTRIBUCION SELECTIVA Y AISLAMIENTO
En Distribucion de reglas seleccione uno o varios equipos y use Actualizar seleccionados, Aislar seleccionados o Recuperar seleccionados. El agente confirma si la accion quedo aplicada o fallo. Para aislar, el agente necesita privilegios administrativos y server_url debe usar una IPv4 remota explicita. La comunicacion con esa IP se conserva mediante listas CIDR validas para Windows Defender Firewall. Recuperar elimina solamente las reglas de Firewall creadas por SIVA.

PRIMER INICIO LIMPIO
La distribucion no incluye eventos, alertas, identidades, tokens ni credenciales anteriores. Ejecute primero start_dasboard.bat para generar el token de ingesta, la contrasena administrativa inicial y agent-config.json. Copie manualmente agent-config.json a la carpeta raiz de cada agente antes de ejecutar start_agent.bat. Tambien puede descargarlo desde Distribucion de reglas. Trate este archivo como secreto porque contiene el token de ingesta.

En Distribucion de reglas, los equipos se muestran en dos grupos: permitidos y aislados. Un endpoint aislado mantiene unicamente la comunicacion de control necesaria para enviar heartbeat y recibir una orden de recuperacion; no descarga reglas, hashes ni nuevas versiones de politica. Debe recuperarse antes de utilizar Actualizar seleccionados.

La vista Equipos permite alternar entre Todos, Conectados y Sin conexion. Solo un equipo sin conexion puede darse de baja. Esta operacion elimina su registro de inventario, historial tecnico y acciones pendientes, pero conserva sus eventos y alertas como evidencia. Si el agente vuelve a conectarse, reaparecera automaticamente.

La vista Logs y Eventos de Seguridad permite importar EVTX de hasta 100 MB. La importacion valida la cabecera, calcula SHA-256, admite filtros previos y deduplica los registros. Ejecute Validate-SIVA-EventLogs.ps1 para generar eventos controlados. Use -IncludeServiceInstall solo desde una consola elevada; el script no habilita ni modifica politicas de auditoria.

transport_require_https obliga HTTPS para servidores remotos y permite HTTP solamente en loopback. El estado por canal distingue no validado, esperando evento, recibiendo eventos, no disponible, permiso denegado y error de lectura.

La seccion Logs y Eventos de Seguridad centraliza telemetria normalizada de procesos, conexiones TCP/UDP, consultas DNS, autenticacion, privilegios, PowerShell, archivos, Registro e instalacion de software. Muestra fuente, proveedor, severidad, categoria, proceso padre y detalle tecnico; permite filtrar por fecha, equipo, usuario, IP, proceso, comando, fuente y proveedor, y exportar CSV o JSON.

El agente consulta los canales Security, Microsoft-Windows-PowerShell/Operational y Microsoft-Windows-Sysmon/Operational cuando estan disponibles. No instala Sysmon ni modifica la auditoria de Windows. En Equipos se informa si una fuente esta accesible, no disponible o denegada. Para obtener eventos Security se recomienda ejecutar el agente con privilegios administrativos y habilitar las directivas de auditoria necesarias. Para eventos Sysmon, Sysmon debe estar instalado y su canal operativo activo.

Los checkpoints evitan reproducir el historial completo al iniciar. La cola SQLite local conserva eventos durante interrupciones de red, los identificadores UUID permiten deduplicar reintentos y event_retention_days controla la retencion central. event_log_max_per_channel limita los registros consultados por canal en cada ciclo. Las correlaciones iniciales cubren fallos repetidos de autenticacion, PsExec/PSEXESVC y claves comunes de persistencia.

El token de ingesta protege el acceso del agente al servidor. Para confidencialidad del transporte fuera de un laboratorio aislado, configure server_url con HTTPS mediante un proxy TLS confiable; HTTP no cifra el contenido en transito. Limite el puerto 8888 a la red autorizada y proteja config.json, data/ingest.token y la base SQLite.

Respaldos y mantenimiento

Los respaldos se centralizan en SIVA.BAKUPS/SIVA.EDR; no crear carpetas bakup dentro del proyecto. Conservar los respaldos anteriores y excluir credenciales, bases privadas y entornos de ejecucion de los respaldos de codigo.

Package-SIVA.ps1 guarda los paquetes en SIVA.BAKUPS/SIVA.EDR/paquetes. Las copias mensuales de alertas se destinan a SIVA.BAKUPS/SIVA.EDR/log_backups. Consultar GUIA_VALIDACION.txt, README tecnico previo respaldado y los scripts de configuracion antes de instalar o reconfigurar agentes.
