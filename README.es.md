# hkr-connector

[English](README.md)

Permite que [HKr](https://app.hkr.chrom.ar) pruebe una red desde dentro:
servidores de la intranet, aplicaciones web internas, cámaras, impresoras,
equipos NAS, todo lo que no se alcanza desde la nube.

Lo ejecutas en una máquina Linux dentro de la red. Abre **una sola conexión
saliente a HKr por el puerto 443** y nada más: ningún puerto de entrada,
ninguna VPN. A través de ella, HKr maneja un contenedor de herramientas, con
el mismo agente y las mismas herramientas que usa en internet, y los
hallazgos y las evidencias aparecen en HKr como en cualquier análisis.

Es visible, lo ejecuta quien opera la red y se puede revocar. No es un
implante: no se oculta, no persiste por su cuenta ni se propaga. Este
repositorio es público para que puedas leer exactamente qué hace antes de
ejecutarlo. Consulta [docs/security.md](docs/security.md) (en inglés).

## Qué necesitas

- Linux 5.16 o posterior, amd64 o arm64. Por ahora, el contenedor de
  herramientas de HKr funciona solo en amd64: en arm64, como una Raspberry
  Pi o un Mac con Apple Silicon, el conector se instala y se registra, pero
  HKr todavía no puede lanzar análisis a través de él.
- Docker o Podman, si los tienes. Sin ninguno de los dos, el conector
  ejecuta el contenedor por sí mismo, con un entorno de ejecución que lleva
  incluido (crun, fijado y verificado), que necesita cgroup v2 y overlayfs,
  como tienen las distribuciones actuales.
- `iproute2`, `nftables` y `util-linux`, que traen la mayoría de las
  distribuciones.
- Permisos de root, porque crea la red del contenedor y la cerca.
- HTTPS saliente hacia HKr, y nada más: la imagen del contenedor llega por
  la misma conexión. Se respeta `HTTPS_PROXY`.
- Unos 20 GiB de disco libre para la imagen del contenedor. Hasta 8 GiB son
  una caché que reduce el tamaño de las actualizaciones (cámbialo con
  `hkr-connector run --image-cache-gb N`); el conector la libera si el
  disco se llena. El contenedor puede escribir hasta 20 GiB más
  (`--toolbox-disk-gb`) antes de que se detenga.

El contenedor puede usar hasta el 75 % de la memoria de la máquina
(`--toolbox-memory-gb`) y ejecutar hasta 4096 procesos (`--toolbox-pids`).
Añade estas opciones a `HKR_CONNECTOR_FLAGS` (consulta *Raspberry Pi* más
abajo).

## Instalación

### Debian, Ubuntu

```sh
curl -fsSL https://packages.chrom.ar/chroma.gpg | sudo tee /usr/share/keyrings/chroma.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/chroma.gpg] https://packages.chrom.ar/apt stable main" | sudo tee /etc/apt/sources.list.d/chroma.list
sudo apt update && sudo apt install hkr-connector
```

### Fedora, RHEL

```sh
sudo curl -fsSLo /etc/yum.repos.d/chroma.repo https://packages.chrom.ar/rpm/chroma.repo
sudo dnf install hkr-connector
```

Los paquetes instalan `hkr-connector` y un servicio de systemd,
`hkr-connector`, que se pone en marcha al registrar el conector (consulta
*Uso*).

### Raspberry Pi

Usa Raspberry Pi OS de 64 bits y los pasos de Debian. Conéctala por cable
Ethernet: el contenedor tiene una dirección física propia, que la mayoría
de los puntos de acceso wifi rechazan. Si el wifi también está activo,
prueba solo la red cableada poniendo esto en `/etc/default/hkr-connector`:

```sh
HKR_CONNECTOR_FLAGS="--interface eth0"
```

### macOS

El conector necesita un núcleo Linux, así que en un Mac se ejecuta en una
pequeña máquina virtual de [Lima](https://lima-vm.io) con su propia
dirección en tu red. Conecta el Mac por cable Ethernet, por el mismo motivo
que en la Raspberry Pi.

1. Instala Lima (`brew install lima`) y después `socket_vmnet` y su archivo
   de sudoers, como indica la
   [guía de Lima](https://lima-vm.io/docs/config/network/managed/macos/).
2. En `~/.lima/_config/networks.yaml`, pon en `interface` de la red
   `bridged` tu puerto Ethernet (`networksetup -listallhardwareports` te
   dice su nombre).
3. Crea la máquina virtual, que instala el conector, y abre una terminal en
   ella para los pasos de *Uso*:

   ```sh
   limactl start --name hkr https://raw.githubusercontent.com/chrom-ar/hkr-connector/master/packaging/lima.yaml
   limactl shell hkr
   ```

   En la máquina virtual, el registro lo pone en marcha como servicio. No
   lo ejecutes nunca en primer plano: el servicio prueba solo tu red local,
   mientras que `hkr-connector run` a secas también tomaría la red propia
   de Lima, que lleva a tu Mac.

### Otro Linux

Descarga `hkr-connector_linux_amd64.tar.gz` (o `_arm64`) y `checksums.txt`
de la [última versión](https://github.com/chrom-ar/hkr-connector/releases/latest),
compruébalos como se indica a continuación e instálalo con root como
propietario:

```sh
sudo install -o root -g root -m 0755 hkr-connector /usr/local/bin/
```

### Comprueba lo que ejecutas

Cada versión la compila GitHub Actions a partir de su etiqueta, y se firma
allí. Antes de ejecutarla:

1. **Las sumas de comprobación:** `sha256sum --ignore-missing -c checksums.txt`.
2. **La firma:** con la [CLI de GitHub](https://cli.github.com),

   ```sh
   gh attestation verify hkr-connector_linux_amd64.tar.gz --repo chrom-ar/hkr-connector
   ```

   Esto demuestra que el archivo lo compiló el flujo de publicación de este
   repositorio, a partir de la etiqueta que indica.
3. **El código fuente, si quieres ir más allá:** las compilaciones son
   reproducibles. Con Go en la versión que indica `go.mod`:

   ```sh
   git clone https://github.com/chrom-ar/hkr-connector && cd hkr-connector
   git checkout v1.2.3
   make reproduce V=1.2.3
   ```

   Muestra el SHA-256 de los binarios que compiló, que coinciden byte a
   byte con los de los archivos de la versión.

### Actualización

Con los paquetes, `sudo apt upgrade` o `sudo dnf upgrade`, y después
`sudo systemctl restart hkr-connector`. Si no, reemplaza el binario por una
versión más reciente y comprobada. HKr muestra la versión de cada conector,
y el conector conserva su identidad entre actualizaciones. Al reiniciarlo
se elimina el contenedor en marcha, y HKr retoma la prueba en uno nuevo.

## Uso

1. **Añade la red en HKr**, desde la página de dominios, con la opción de
   probar una red interna. Ponle un nombre, indica su dominio interno (por
   ejemplo, `corp.internal`) y enumera lo que quieras dejar fuera.
2. **Crea el comando de registro** en la página de la red: te da un comando
   para ejecutar en la máquina y una credencial para pegar cuando la pida:

   ```sh
   sudo hkr-connector enroll --url https://app.hkr.chrom.ar
   ```

   La credencial se muestra una sola vez, sirve durante una hora y registra
   una sola máquina. También puedes pasarla por una tubería
   (`… | sudo hkr-connector enroll --url …`); `--token` también funciona,
   pero la deja a la vista de otros usuarios de la máquina mientras se
   ejecuta. El conector solo confía en la clave de HKr, que lleva cada
   versión, así que un proxy intermedio no puede hacerse pasar por HKr.
   Para registrarlo en otro servidor de HKr, añade `--hkr-key-sha256` con
   la huella de la clave de ese servidor, comprobada con quienes lo operan.
3. **Se pone en marcha solo.** Si lo instalaste desde un paquete, el
   registro pone en marcha el servicio `hkr-connector`, y aparece en HKr
   como conectado en menos de un minuto. Si no, el registro te indica qué
   ejecutar: `sudo hkr-connector run`. Añade `--no-start` para solo
   registrarlo.

   Informa a HKr de lo que puede alcanzar: cada segmento privado en el que
   está la máquina, menos lo que dejaste fuera. HKr lo muestra como
   constancia de lo que autorizaste. Lanza los análisis desde HKr.

| Comando | Qué hace |
|---|---|
| `hkr-connector status` | Muestra a qué red sirve y en qué clave de HKr confía |
| `hkr-connector version` | Muestra su versión |

**Revocarlo** (con el botón de revocar en la página de la red) lo detiene
al instante y termina cualquier análisis en curso en esa red. Elimina su
contenedor y termina con el estado 3, y systemd lo deja detenido. El
conector elimina su contenedor siempre que se detiene, y también cuando
lleva 15 minutos sin comunicarse con HKr, porque entonces no le llegaría
una revocación ni una nueva exclusión.

## Qué garantiza

- **El perímetro.** El contenedor solo alcanza los segmentos que informó el
  conector, nunca lo que excluiste ni internet. El tráfico de HKr pasa por
  el conector.
  - Las reglas están en el espacio de nombres de red del propio
    contenedor, fuera de su control: no tiene `CAP_NET_ADMIN`.
  - Cada paquete rechazado se informa a HKr.
  - El conjunto completo de reglas es `netplumb.Ruleset`; `nft list ruleset`
    dentro del espacio de nombres del contenedor lo muestra en vivo.
- **Dentro del perímetro no se recorta nada.** HKr prueba como lo haría un
  atacante dentro de la red, sin llegar a causar daños.

## Desarrollo

Consulta la sección *Development* de [README.md](README.md#development).
