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
# SIVA EDR Linux

Agente nativo para endpoints Linux conectado al servidor central de SIVA EDR.

## Distribuciones soportadas

- Ubuntu, Debian, Kali Linux, Linux Mint y Pop!_OS mediante `apt`.
- Fedora, RHEL, Rocky Linux, AlmaLinux y CentOS mediante `dnf` o `yum`.
- Arch Linux, Manjaro y EndeavourOS mediante `pacman`.
- openSUSE Leap, openSUSE Tumbleweed y SUSE Linux Enterprise mediante `zypper`.

## Instalacion

Copie esta carpeta al endpoint y ejecute:

```bash
sudo bash install.sh --server https://IP-SERVIDOR:8888 --token TOKEN_DEL_ENDPOINT
```

Para un laboratorio aislado que todavía utiliza HTTP:

```bash
sudo bash install.sh --server http://IP-SERVIDOR:8888 --token TOKEN_DEL_ENDPOINT --allow-http
```

`--allow-http` debe usarse solamente en redes de laboratorio confiables. Para producción configure HTTPS con un certificado válido.

## Operacion

```bash
sudo systemctl status siva-edr
sudo journalctl -u siva-edr -f
sudo systemctl restart siva-edr
sudo python3 /opt/siva-edr/siva_linux_agent.py --config /etc/siva-edr/config.json --once
```

El agente 1.1.0 registra distribución, versión, kernel, arquitectura, hostname, IP y usuario; monitorea procesos mediante `/proc`; descarga reglas e indicadores SHA-256; aplica cuarentena y transmite alertas al dashboard. Los perfiles Linux integrados cubren Nmap, SMB, Ncat/Netcat, Curl/Wget, manipulación de logs, archivos comprimidos con contraseña y software de acceso remoto.

Para comprobar la comunicación y observar alertas:

```bash
sudo systemctl restart siva-edr
sudo journalctl -u siva-edr -f
nmap -sV 127.0.0.1
```

Si `PROC-021` tiene bloqueo habilitado en el dashboard, el agente termina el proceso y envía `PROC-021` junto con `RESP-001`. Los comandos extremadamente breves todavía dependen del sondeo de `/proc`; el intervalo predeterminado es de 250 ms.

## Modo de bloqueo seguro

Linux 1.1.1 utiliza `blocking_mode: safe`. SSH, SFTP, SCP, FTP, RDP, NetworkManager, systemd-networkd, shells, gestores de acceso y escritorios graficos se consideran procesos protegidos y nunca se terminan. Las transferencias y herramientas de acceso remoto generan alertas, pero no interrumpen conexiones.

Linux 1.1.2 agrega identidad visible en ambos entornos. Al iniciar una sesion SSH o abrir una terminal local se muestra el banner textual de SIVA EDR. Al iniciar GNOME, KDE, XFCE u otro escritorio compatible con XDG Autostart aparece una notificacion de endpoint protegido. Ninguno de estos banners solicita credenciales ni modifica la sesion.

Linux 1.1.3 protege las sesiones privilegiadas. Un comando iniciado mediante `sudo`, `sudoedit`, `su`, `doas` o `pkexec` se registra y puede generar una alerta, pero no se termina automaticamente. Esta proteccion incluye al proceso hijo y evita cerrar la terminal, el escritorio o la sesion SSH. Un comando ejecutado directamente, sin esos iniciadores, conserva la politica de bloqueo seguro configurada.

Linux 1.1.4 corrige la presentacion del banner CDC. Cada terminal interactiva y sesion SSH muestra su propio banner. La alerta grafica espera a que D-Bus y X11 o Wayland esten disponibles, usa `notify-send` y dispone de alternativas con Zenity o Xmessage. El diagnostico se guarda en `${XDG_RUNTIME_DIR:-/tmp}/siva-edr-desktop-banner-${UID}.log`.

En modo seguro solo pueden terminarse coincidencias directas de `PROC-021`, `PROC-022`, `PROC-025` y `PROC-028`. Las reglas manuales `USR-*` son solo de alerta. El modo `advanced` y `allow_custom_process_blocking` existen para laboratorio, pero no deben habilitarse en endpoints productivos sin pruebas previas.

Recuperacion inmediata:

```bash
sudo systemctl stop siva-edr
sudo systemctl disable siva-edr
```

Despues de instalar la version corregida:

```bash
sudo systemctl enable --now siva-edr
```

Al actualizar desde 1.0.0, vuelva a ejecutar `install.sh` con la misma URL y token. La primera ejecución crea un metadato ligado al equipo y reemplaza cualquier identidad que pudiera haberse copiado entre endpoints.

## Desinstalacion

```bash
sudo bash uninstall.sh
```

La desinstalación conserva deliberadamente configuración, identidad, cola y cuarentena para evitar pérdida accidental de evidencia.
