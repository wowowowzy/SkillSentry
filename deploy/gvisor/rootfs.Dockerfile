# syntax=docker/dockerfile:1
# Build the skill-execution rootfs used by the gVisor runner.
#
# Base: node:20-bookworm-slim (Node 20 + Debian minimal + bash/coreutils).
# Pruned: package managers, apt/dpkg state, docs/man/locales, logs, caches,
#         shadow/gshadow files, setuid/setgid bits, device/FIFO/socket nodes.
# Result is world-readable (uid 65534 in the unprivileged runner copies it),
# has no credentials/lock files and no device nodes.
#
# Build / export (on server):
#   docker build -f rootfs.Dockerfile -t skillsecurity-rootfs:20261229 .
#   CID=$(docker create skillsecurity-rootfs:20261229)
#   docker export "$CID" -o rootfs.tar
#   docker rm "$CID"
#   mkdir -p /opt/skillsecurity/rootfs.new
#   tar -xf rootfs.tar -C /opt/skillsecurity/rootfs.new
#   find /opt/skillsecurity/rootfs.new \( -type b -o -type c -o -type p -o -type s \) -print
#   find /opt/skillsecurity/rootfs.new -type f ! -perm -004 -print
#   find /opt/skillsecurity/rootfs.new -type d ! -perm -005 -print
#   find /opt/skillsecurity/rootfs.new -perm /6000 -print

FROM node:20-bookworm-slim

RUN set -eux; \
    find /usr/local/lib/node_modules -delete; \
    find /opt/yarn-v1.22.22 -delete; \
    rm -f \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/docker-entrypoint.sh \
      /usr/local/README.md /usr/local/LICENSE /usr/local/CHANGELOG.md \
      /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow- /etc/security/opasswd; \
    find /usr/local/include -delete; \
    find /usr/local/share -delete; \
    find /var/lib/apt -delete; \
    find /var/lib/dpkg -delete; \
    [ ! -e /var/lib/ucf ] || find /var/lib/ucf -delete; \
    find /var/cache -mindepth 1 -delete; \
    find /var/log -mindepth 1 -delete; \
    find /etc/apt -mindepth 1 -delete; \
    find /usr/share/doc -mindepth 1 -delete; \
    find /usr/share/man -mindepth 1 -delete; \
    find /usr/share/info -mindepth 1 -delete; \
    find /usr/share/locale -mindepth 1 -delete; \
    rm -f \
      /usr/bin/apt /usr/bin/apt-cache /usr/bin/apt-cdrom /usr/bin/apt-config \
      /usr/bin/apt-get /usr/bin/apt-key /usr/bin/apt-mark \
      /usr/bin/dpkg /usr/bin/dpkg-deb /usr/bin/dpkg-divert /usr/bin/dpkg-maintscript-helper \
      /usr/bin/dpkg-query /usr/bin/dpkg-split /usr/bin/dpkg-statoverride \
      /usr/bin/dpkg-trigger; \
    find /usr/lib/apt -delete; \
    find /usr/lib/x86_64-linux-gnu -maxdepth 1 -name 'libapt-*' -delete; \
    mkdir -p /workspace /root /home/sandbox /dev /tmp /var/tmp; \
    chmod 755 /workspace /root /home/sandbox /dev; \
    chmod 1777 /tmp /var/tmp; \
    find /bin /boot /etc /home /lib /lib64 /media /mnt /opt /root /run /sbin /srv /tmp /usr /var /workspace -xdev -type f -perm /6000 -exec chmod a-s {} +; \
    find /bin /boot /etc /home /lib /lib64 /media /mnt /opt /root /run /sbin /srv /tmp /usr /var /workspace -xdev \( -type b -o -type c -o -type p -o -type s \) -exec rm -f {} +; \
    find /bin /boot /etc /home /lib /lib64 /media /mnt /opt /root /run /sbin /srv /tmp /usr /var /workspace -xdev ! -type l ! -path /etc/resolv.conf ! -path /etc/hosts ! -path /etc/hostname -exec chmod a+rX {} +; \
    chmod 1777 /tmp /var/tmp;
