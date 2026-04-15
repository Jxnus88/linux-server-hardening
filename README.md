# SSH Mal Configurado + Escalada de Privilegios + SELinux al Rescate

> **KernexAcademy** — Porque la seguridad no se aprende leyendo, se aprende rompiendo cosas en un entorno controlado.

Un atacante entra por SSH. Intenta escalar a root. SELinux lo para.

---

## Índice

- [01 SSH Mal Configurado — El problema](#01-ssh-mal-configurado--el-problema)
- [02 Escalada de Privilegios — El ataque](#02-escalada-de-privilegios--el-ataque)
- [03 SELinux y auditd — Todo queda registrado](#03-selinux-y-auditd--todo-queda-registrado)
- [Resumen](#resumen)

---

## Escenario

| Fase | Qué ocurre |
|---|---|
| 01 | SSH mal configurado — PasswordAuthentication activo, sin fail2ban |
| 02 | Acceso por fuerza bruta — intentos fallidos hasta conseguir entrar |
| 03 | Escalada de privilegios — binario SUID en /tmp como vector de ataque |
| 04 | SELinux bloquea — el kernel deniega la ejecución, AVC denial |
| 05 | auditd lo registra — todo queda en el log: quién, cuándo, qué |

---

## 01 SSH Mal Configurado — El problema

Un servidor con SSH mal configurado es una puerta abierta. `PasswordAuthentication` habilitado permite que cualquiera intente conectarse con usuario y password. Sin `fail2ban` ni limitación de intentos, un atacante puede probar combinaciones hasta acertar.

### Paso 1 — Configuración vulnerable (lo que NO debes tener)

```bash
# Ver configuración actual de SSH
grep -E "PasswordAuthentication|PermitRootLogin|Port|MaxAuthTries" /etc/ssh/sshd_config

# Salida que indica vulnerabilidad:
PasswordAuthentication yes   # PELIGRO: permite login con password
PermitRootLogin yes          # PELIGRO: root puede conectar directamente
Port 22                      # Puerto estándar: el primero que escanean
# MaxAuthTries no definido   # Sin límite de intentos
```

### Paso 2 — Preparar el usuario objetivo

Creamos un usuario con password débil para simular una cuenta real del servidor:

```bash
# Crear usuario con password débil (simulación)
useradd operador
echo "linux123" | passwd --stdin operador

# Verificar que el usuario existe
id operador
```

### Paso 3 — El atacante intenta conectarse — intentos fallidos

Desde otro nodo del laboratorio, el atacante prueba passwords hasta acertar. Cada intento fallido queda registrado en el log del servidor:

```bash
# Desde el nodo atacante — intentos fallidos
ssh operador@192.168.x.x   # intento 1 — password incorrecta
ssh operador@192.168.x.x   # intento 2 — password incorrecta
ssh operador@192.168.x.x   # intento 3 — password incorrecta

# Intento exitoso
ssh operador@192.168.x.x   # password correcta: linux123 — ACCESO CONSEGUIDO
```

### Paso 4 — Ver los intentos en el log del servidor

```bash
# En el servidor — ver intentos fallidos y acceso exitoso
grep -E "Failed|Accepted" /var/log/secure

# o con journalctl
journalctl -u sshd | grep -E "Failed|Accepted"

# Salida esperada:
sshd[1234]: Failed password for operador from 192.168.x.x port 54321 ssh2
sshd[1234]: Failed password for operador from 192.168.x.x port 54322 ssh2
sshd[1234]: Failed password for operador from 192.168.x.x port 54323 ssh2
sshd[1235]: Accepted password for operador from 192.168.x.x port 54324 ssh2
```

> **⚠️ IMPORTANTE:** Con `fail2ban` instalado y configurado, el atacante hubiera sido bloqueado tras 3 intentos fallidos. Sin él, puede intentarlo indefinidamente hasta acertar.

---

## 02 Escalada de Privilegios — El ataque

El atacante ha entrado como usuario sin privilegios. Su siguiente objetivo: escalar a root. Un vector clásico es aprovechar binarios con el bit SUID activo para ejecutar comandos como root.

### Paso 1 — Preparar el vector de ataque (como root)

Creamos un binario SUID en `/tmp` que el atacante intentará usar para obtener una shell de root:

```bash
# Como root — preparar el escenario
cp /bin/bash /tmp/bash_suid

# Asignar el bit SUID
chmod u+s /tmp/bash_suid

# Verificar el bit SUID activo
ls -la /tmp/bash_suid
# Salida: -rwsr-xr-x. 1 root root ... /tmp/bash_suid
# La "s" en lugar de "x" indica SUID activo

# Ver el contexto SELinux del binario
ls -Z /tmp/bash_suid
# Salida: unconfined_u:object_r:tmp_t:s0 /tmp/bash_suid
# Contexto tmp_t — SELinux sabe que está en /tmp
```

### Paso 2 — El atacante intenta escalar (como usuario operador)

```bash
# Conectado como operador — intentos de escalada
su - operador

# Intento 1: ejecutar el binario SUID para obtener shell de root
/tmp/bash_suid -p
# Resultado con SELinux en enforcing: Permission denied

# Intento 2: leer ficheros de sistema sensibles
cat /etc/shadow
# Resultado: Permission denied

# Intento 3: escribir en directorios del sistema
touch /etc/pwned
# Resultado: Permission denied

# Intento 4: ver contenido de /root
ls /root
# Resultado: Permission denied
```

> **⚠️ IMPORTANTE:** El bit SUID en binarios dentro de `/tmp` es bloqueado por SELinux en RHEL/Rocky 9 gracias al contexto `tmp_t`. Sin SELinux en enforcing, `/tmp/bash_suid -p` abriría una shell con privilegios de root.

#### Verificación

```
getenforce                => Enforcing
id                        => uid=1001(operador) — no es root
/tmp/bash_suid -p         => Permission denied — SELinux bloquea
```

---

## 03 SELinux y auditd — Todo queda registrado

SELinux ha bloqueado el ataque en silencio. `auditd` lo ha registrado todo. Aquí es donde el sysadmin entra en acción: revisar los logs, entender exactamente qué intentó el atacante y cuándo.

### Paso 1 — Ver los AVC denials de SELinux

```bash
# Buscar denials recientes de SELinux
ausearch -m avc -ts recent

# o en tiempo real mientras ocurre el ataque
tail -f /var/log/audit/audit.log | grep denied

# Salida esperada:
type=AVC msg=audit(1234567890.123:456): avc: denied { execute }
  for pid=2345 comm="bash_suid" path="/tmp/bash_suid"
  scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
  tcontext=system_u:object_r:tmp_t:s0 tclass=file permissive=0

# Lo que nos dice esta línea:
# denied { execute }     = intento de ejecutar el binario — denegado
# comm="bash_suid"       = el comando que intentó ejecutarse
# path="/tmp/bash_suid"  = ruta exacta del binario
# tcontext=tmp_t         = SELinux reconoció el contexto /tmp
# permissive=0           = modo enforcing — el acceso fue bloqueado de verdad
```

### Paso 2 — Buscar todos los intentos del usuario atacante

```bash
# Ver todos los eventos del usuario operador
ausearch -ua operador -ts today

# Ver intentos de acceso a /etc/shadow
ausearch -f /etc/shadow -ts today

# Resumen legible con aureport
aureport --avc --summary

# Ver intentos fallidos SSH + denials SELinux juntos
grep -E "Failed|denied" /var/log/secure /var/log/audit/audit.log
```

### Paso 3 — La corrección: SSH bien configurado

Esto es lo que hubiera impedido el acceso desde el principio:

```bash
# Configuración correcta de SSH
PasswordAuthentication no   # Solo clave pública
PermitRootLogin no          # Root no puede conectar
Port 2222                   # Puerto no estándar
MaxAuthTries 3              # Máximo 3 intentos

# Instalar y configurar fail2ban
dnf install -y fail2ban
systemctl enable --now fail2ban

# Verificar que SSH quedó bien configurado
sshd -T | grep -E "passwordauthentication|permitrootlogin|port|maxauthtries"
```

#### Verificación

```
ausearch -m avc -ts recent       => AVC denials visibles con usuario, PID y timestamp
ausearch -ua operador -ts today  => todos los intentos del atacante registrados
grep "Failed" /var/log/secure    => intentos SSH fallidos visibles
```

---

## Resumen

| Fase | Resultado |
|---|---|
| SSH mal configurado | PasswordAuthentication activo permitió el acceso por fuerza bruta |
| Acceso conseguido | El atacante entró como usuario sin privilegios |
| Escalada bloqueada | SELinux denegó la ejecución del binario SUID desde /tmp |
| Todo registrado | auditd capturó cada intento con usuario, PID y timestamp |
| La corrección | SSH con clave pública + fail2ban hubiera impedido el acceso |

---

## Stack técnico

- OS: RHEL 9 / Rocky Linux 9
- Seguridad: SELinux enforcing, firewalld
- Auditoría: auditd, ausearch, aureport
- Acceso remoto: SSH, fail2ban

---

## Autor

**José Lezama** — Linux SysAdmin | Cofundador de KernexAcademy  
[linkedin.com/in/jose-lezama-b6a6313aa](https://linkedin.com/in/jose-lezama-b6a6313aa)

> *Porque la seguridad no se aprende leyendo — se aprende rompiendo cosas en un entorno controlado.*

#LinuxSecurity #SELinux #SSH #ServerHardening #auditd #Sysadmin #RHCSA #RedHat #KernexAcademy #CyberSecurity