# Securizando un servidor Linux desde cero

> **KernexAcademy** — Porque la seguridad no se aprende leyendo, se aprende rompiendo cosas en un entorno controlado.

Guía práctica de hardening para servidores Linux dividida en dos partes. Cada sección incluye comandos reales, escenarios de producción y verificaciones paso a paso.

---

## Índice

**Parte 1 — Acceso y control de tráfico**
- [01 SSH Hardening](#01-ssh-hardening)
- [02 Firewall con Rich Rules](#02-firewall-con-rich-rules)
- [03 Usuarios y ACLs](#03-usuarios-y-acls)

**Parte 2 — Monitorización y auditoría**
- [04 Journal persistente](#04-journal-persistente)
- [05 rsyslog con alertas personalizadas](#05-rsyslog-con-alertas-personalizadas)
- [06 auditd](#06-auditd)

---

## Escenario

Te acaban de dar acceso root a un servidor Linux nuevo en producción. Nadie lo ha tocado antes. Tu trabajo: asegurarlo antes de que entre en servicio — y saber exactamente qué pasa en él una vez esté funcionando.

---

## Parte 1 — Acceso y control de tráfico

### 01 SSH Hardening

Por defecto, SSH en un servidor nuevo permite el login de root con contraseña. Eso es inaceptable en producción. Lo primero es hacer una copia de seguridad del fichero de configuración y aplicar los cambios mínimos de seguridad.

#### Paso 1 — Copia de seguridad

```bash
# Siempre hacer backup antes de tocar sshd_config
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
```

#### Paso 2 — Configurar sshd_config

Edita `/etc/ssh/sshd_config` y aplica los siguientes cambios:

```bash
# Deshabilitar login directo de root
PermitRootLogin no
# Deshabilitar autenticación por contraseña
PasswordAuthentication no
# Solo autenticación por clave pública
PubkeyAuthentication yes
# Cambiar puerto por defecto (ejemplo: 2222)
Port 2222
# Limitar intentos de autenticación
MaxAuthTries 3
# Desconectar sesiones inactivas tras 5 minutos
ClientAliveInterval 300
ClientAliveCountMax 0
```

#### Paso 3 — Generar clave pública y copiarla al servidor

```bash
# En el cliente (tu máquina local)
ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa -N ""
# Copiar la clave pública al servidor
ssh-copy-id -p 2222 usuario@IP_SERVIDOR
```

#### Paso 4 — Aplicar cambios y verificar

```bash
# Verificar sintaxis antes de reiniciar
sshd -t
# Reiniciar el servicio
systemctl restart sshd
systemctl enable sshd
# Ver configuración activa completa
sshd -T | grep -E 'permitrootlogin|passwordauth|port|maxauthtries'
```

#### Verificación

```
sshd -T | grep -E 'permitrootlogin|passwordauthentication'
=> permitrootlogin no
=> passwordauthentication no
```

> **⚠️ IMPORTANTE:** No cierres la sesión actual hasta haber verificado que puedes conectar con la nueva configuración desde otra terminal. Si cometes un error y te quedas fuera necesitarás acceso por consola.

---

### 02 Firewall con Rich Rules

`firewalld` organiza el tráfico por zonas. Las rich rules permiten reglas con condiciones complejas: por IP de origen, por puerto, por protocolo y por dirección. Son el nivel intermedio-avanzado que distingue a un sysadmin que entiende el tráfico de red de uno que solo sabe abrir puertos.

#### Paso 1 — Estado inicial del firewall

```bash
# Ver estado general
systemctl status firewalld
# Ver toda la configuración activa
firewall-cmd --list-all
# Ver zonas disponibles
firewall-cmd --get-zones
```

#### Paso 2 — Abrir solo los puertos necesarios

```bash
# Permitir SSH en el nuevo puerto (permanente)
firewall-cmd --permanent --add-port=2222/tcp
# Permitir HTTP y HTTPS si es un servidor web
firewall-cmd --permanent --add-service=http
firewall-cmd --permanent --add-service=https
# Aplicar cambios
firewall-cmd --reload
```

#### Paso 3 — Rich rule: bloquear rango de IPs sospechosas

Escenario real: detectas intentos de conexión desde la red `10.10.0.0/16` que no debería tener acceso a este servidor.

```bash
# Bloquear un rango de red completo
firewall-cmd --permanent --add-rich-rule=\
'rule family="ipv4" source address="10.10.0.0/16" drop'
# Verificar que la regla se añadió
firewall-cmd --permanent --list-rich-rules
# Aplicar
firewall-cmd --reload
```

#### Paso 4 — Rich rule: permitir SSH solo desde una IP concreta

Solo el administrador (IP conocida) puede conectar por SSH. Todo lo demás se rechaza.

```bash
# Permitir SSH solo desde la IP del administrador
firewall-cmd --permanent --add-rich-rule=\
'rule family="ipv4" source address="203.0.113.10/32" service name="ssh" accept'
# Denegar SSH para el resto
firewall-cmd --permanent --add-rich-rule=\
'rule family="ipv4" service name="ssh" drop'
firewall-cmd --reload
```

#### Verificación

```bash
firewall-cmd --list-all
firewall-cmd --permanent --list-rich-rules
```

> **⚠️ IMPORTANTE:** El orden de las rich rules importa. Las reglas se evalúan de arriba hacia abajo. Pon siempre las reglas de ACCEPT antes que las de DROP para la misma condición.

---

### 03 Usuarios y ACLs

Los permisos tradicionales de Linux (`rwxr-xr--`) son binarios: o tienes acceso o no lo tienes. Las ACLs (Access Control Lists) permiten asignar permisos específicos a usuarios o grupos concretos sobre un fichero o directorio, sin modificar la propiedad ni los permisos base.

#### Paso 1 — Crear usuarios y grupos con roles definidos

```bash
# Crear grupo de desarrollo y grupo de operaciones
groupadd developers
groupadd operations
# Crear usuarios y asignarlos a sus grupos
useradd -G developers alice
useradd -G developers bob
useradd -G operations carlos
# Establecer contraseñas
echo 'changeme' | passwd --stdin alice
echo 'changeme' | passwd --stdin bob
echo 'changeme' | passwd --stdin carlos
```

#### Paso 2 — Crear estructura de directorios del proyecto

```bash
# Crear directorios del proyecto
mkdir -p /srv/proyecto/{code,logs,config}
# El grupo developers gestiona el código
chown -R root:developers /srv/proyecto/code
chmod 2770 /srv/proyecto/code
# Los logs son solo lectura para developers
chown -R root:operations /srv/proyecto/logs
chmod 2750 /srv/proyecto/logs
```

#### Paso 3 — Aplicar ACLs para control granular

Escenario: `carlos` de operations necesita leer los logs pero NO el código. `alice` necesita leer la configuración aunque no sea su grupo. Con permisos tradicionales esto es imposible sin cambiar la estructura. Con ACLs es trivial.

```bash
# Instalar soporte ACL si no está instalado
dnf install -y acl
# Dar a carlos acceso de lectura a los logs
setfacl -m u:carlos:rx /srv/proyecto/logs
# Dar a alice acceso de lectura a la configuración
setfacl -m u:alice:rx /srv/proyecto/config
# ACL por defecto: nuevos ficheros heredan los permisos
setfacl -d -m u:carlos:rx /srv/proyecto/logs
setfacl -d -m u:alice:rx /srv/proyecto/config
```

#### Paso 4 — Auditar permisos con getfacl

```bash
# Ver ACLs de un directorio
getfacl /srv/proyecto/logs
# Salida esperada:
# file: srv/proyecto/logs
# owner: root
# group: operations
# user::rwx
# user:carlos:r-x
# group::r-x
# mask::r-x
# other::---

# Ver ACLs de todos los directorios del proyecto
getfacl /srv/proyecto/*
```

#### Verificación

```
getfacl /srv/proyecto/logs  => user:carlos:r-x visible
getfacl /srv/proyecto/config => user:alice:r-x visible
ls -la /srv/proyecto/ => los + en permisos indican ACL activa
```

> **⚠️ IMPORTANTE:** Para que las ACLs funcionen el sistema de ficheros debe estar montado con soporte ACL. En RHEL/Rocky 9, ext4 y xfs lo tienen habilitado por defecto. Verifícalo con: `tune2fs -l /dev/sda1 | grep 'Default mount'`

---

## Parte 2 — Monitorización y auditoría

> Configurar un servidor es la mitad del trabajo. Saber qué está pasando en él es la otra mitad.

---

### 04 Journal persistente

`systemd-journald` almacena los logs en memoria por defecto. Al reiniciar el servidor los pierdes. En un entorno de producción o en un incidente de seguridad eso es inaceptable. Tres parámetros en un fichero y el problema desaparece.

#### Paso 1 — Configurar journald.conf

```bash
# Crear el directorio obligatorio primero
mkdir -p /var/log/journal
# Editar /etc/systemd/journald.conf
# Quitar el # de estas tres líneas:
Storage=persistent
SystemMaxUse=200M
SystemKeepFree=100M
# Aplicar cambios
systemctl restart systemd-journald
```

#### Paso 2 — journalctl con filtros reales

```bash
# Ver logs del boot actual
journalctl -b
# Ver logs del boot anterior
journalctl -b -1
# Ver todos los boots disponibles
journalctl --list-boots
# Filtrar por prioridad: err o superior (err, crit, alert, emerg)
journalctl -b -p err
# Filtrar por unidad de servicio
journalctl -b -u sshd.service
journalctl -b -u firewalld.service
# Seguir logs en tiempo real (como tail -f)
journalctl -f
# Exportar errores críticos a fichero
journalctl -b -p err > /root/errores-boot-actual.txt
```

#### Verificación

```
journalctl --list-boots => debe mostrar más de un boot
ls -lh /var/log/journal/ => directorio con subdirectorio y ficheros .journal
```

> **⚠️ IMPORTANTE:** Si `/var/log/journal` no existe antes de reiniciar journald, `Storage=persistent` no tiene efecto aunque esté configurado. El `mkdir -p` es obligatorio.

---

### 05 rsyslog con alertas personalizadas

`rsyslog` recibe mensajes del sistema y los distribuye según reglas. Puedes filtrar por facility (quién genera el mensaje), por severity (qué tan grave es) o por el nombre del programa. El resultado: ficheros de log dedicados para lo que realmente importa.

#### Paso 1 — Crear fichero de reglas personalizadas

Nunca edites `/etc/rsyslog.conf` directamente. Crea un fichero en `/etc/rsyslog.d/` — se carga automáticamente:

```bash
cat > /etc/rsyslog.d/alertas.conf << 'EOF'
# Regla 1: authpriv warning o superior -> log de autenticación
# Facility authpriv = login, sudo, ssh, autenticación
# Severity warning = warning, err, crit, alert, emerg
authpriv.warning /var/log/auth-warnings.log

# Regla 2: todos los mensajes del programa sshd
:programname, isequal, "sshd" /var/log/sshd-custom.log

# Regla 3: mensajes de sudo (quién ejecuta qué como root)
:programname, isequal, "sudo" /var/log/sudo-audit.log
EOF

# Reiniciar rsyslog
systemctl restart rsyslog
systemctl enable rsyslog
```

#### Paso 2 — Verificar con logger

`logger` envía mensajes al sistema de logs manualmente. Es la herramienta perfecta para probar que las reglas funcionan:

```bash
# Enviar mensaje de prueba con facility authpriv y severity warning
logger -p authpriv.warning 'Test de alerta de autenticación'
# Verificar que llegó al fichero correcto
tail /var/log/auth-warnings.log
# Probar filtro por programa
logger -p authpriv.info -t sshd 'Test de mensaje sshd'
tail /var/log/sshd-custom.log
# Validar sintaxis del fichero de configuración sin reiniciar
rsyslogd -N1
```

#### Verificación

```
rsyslogd -N1 => sin errores de sintaxis
tail /var/log/auth-warnings.log => mensaje de prueba visible
tail /var/log/sshd-custom.log => mensaje sshd visible
```

> **⚠️ IMPORTANTE:** Los ficheros de log se crean automáticamente al arrancar rsyslog. Si no aparecen tras reiniciar, comprueba los permisos de `/var/log/` y revisa el estado con: `systemctl status rsyslog`

---

### 06 auditd

`auditd` es el sistema de auditoría del kernel Linux. A diferencia de rsyslog que registra mensajes de aplicaciones, `auditd` registra eventos a nivel de sistema: accesos a ficheros, llamadas al sistema, cambios de usuario, ejecución de comandos. Es la herramienta que usan los auditores de seguridad.

#### Paso 1 — Instalar y activar auditd

```bash
dnf install -y audit
systemctl enable --now auditd
# Verificar que está corriendo
systemctl status auditd
auditctl -s
```

#### Paso 2 — Auditar acceso a ficheros sensibles

Escenario real: quieres saber si alguien accede o modifica `/etc/passwd` o `/etc/shadow`:

```bash
# Auditar lectura y escritura en /etc/passwd
auditctl -w /etc/passwd -p rwa -k acceso-passwd
# Auditar lectura y escritura en /etc/shadow
auditctl -w /etc/shadow -p rwa -k acceso-shadow
# Auditar el directorio /etc/ssh completo
auditctl -w /etc/ssh -p rwa -k config-ssh
# Ver reglas activas
auditctl -l
```

#### Paso 3 — Hacer las reglas persistentes

Las reglas de `auditctl` se pierden al reiniciar. Para hacerlas persistentes se añaden a `/etc/audit/rules.d/`:

```bash
cat > /etc/audit/rules.d/seguridad.rules << 'EOF'
-w /etc/passwd -p rwa -k acceso-passwd
-w /etc/shadow -p rwa -k acceso-shadow
-w /etc/ssh -p rwa -k config-ssh
# Auditar comandos ejecutados como root
-a always,exit -F arch=b64 -F euid=0 -S execve -k cmds-root
EOF

# Recargar reglas
augenrules --load
```

#### Paso 4 — Buscar eventos con ausearch

`ausearch` es la herramienta para consultar el log de auditoría. Busca por clave, por usuario, por tiempo:

```bash
# Buscar todos los eventos de la clave acceso-passwd
ausearch -k acceso-passwd
# Buscar eventos recientes (última hora)
ausearch -k acceso-passwd -ts recent
# Buscar eventos de hoy
ausearch -k acceso-shadow -ts today
# Buscar eventos AVC de SELinux
ausearch -m avc -ts recent
# Buscar por usuario concreto
ausearch -ua natasha
# Ver log en formato legible
ausearch -k config-ssh | aureport -f
```

#### Verificación

```bash
auditctl -l  # reglas activas listadas
cat /etc/passwd && ausearch -k acceso-passwd -ts recent
# => evento registrado con usuario, PID y timestamp
```

> **⚠️ IMPORTANTE:** `auditd` genera muchos eventos en sistemas activos. Usa claves (`-k`) específicas para cada regla — facilita enormemente el filtrado con `ausearch`. Sin clave, buscar en el log de auditoría es como buscar una aguja en un pajar.

---

## Resumen de lo aplicado

| Área | Qué hemos configurado |
|---|---|
| **SSH** | Root login desactivado, clave pública, puerto no estándar, intentos limitados |
| **Firewall** | Solo puertos necesarios abiertos, redes bloqueadas, acceso SSH restringido por IP |
| **Usuarios** | Roles definidos por grupo, ACLs para control granular sin tocar permisos base |
| **Journal** | Logs persistentes entre reboots, tamaño controlado, filtros por prioridad y unidad |
| **rsyslog** | Alertas separadas por severidad y por programa, verificadas con logger |
| **auditd** | Registro de accesos a ficheros críticos, comandos root, búsqueda con ausearch |

---

## Stack técnico

- OS: RHEL 9 / Rocky Linux 9
- Seguridad: SELinux, firewalld, rich rules, hardening SSH
- Auditoría: auditd, rsyslog, systemd-journald
- Control de acceso: ACLs, grupos, permisos POSIX

---

## Autor

**José Lezama** — Linux SysAdmin | Cofundador de KernexAcademy  
[linkedin.com/in/jose-lezama-b6a6313aa](https://linkedin.com/in/jose-lezama-b6a6313aa)

> *Porque la seguridad no se aprende leyendo — se aprende rompiendo cosas en un entorno controlado.*