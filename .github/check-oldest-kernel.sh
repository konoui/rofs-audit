#!/bin/bash
# Runs "rofs-audit check" on Linux 5.15, the oldest supported version, in a
# virtual machine. Needs Docker and ./rofs-audit for x86-64; KVM is optional.
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

# Everything comes from Ubuntu 22.04.
docker run --rm --platform linux/amd64 -v "$PWD/rofs-audit:/rofs-audit:ro" ubuntu:22.04 sh -euc '
  exec 3>&1 >&2
  apt-get -qq update
  apt-get -qq install -y --no-install-recommends cpio busybox-static >/dev/null
  version=$(apt-cache depends linux-image-generic | sed -n "s/.*Depends: linux-image-\([0-9]\)/\1/p")
  cd "$(mktemp -d)"
  apt-get -qq -o APT::Sandbox::User=root download "linux-image-$version" "linux-modules-$version" >/dev/null
  for package in *.deb; do dpkg-deb -x "$package" .; done
  mkdir -p root/bin root/boot root/dev root/proc root/sys root/tmp
  cp /bin/busybox root/bin/
  cp /rofs-audit "lib/modules/$version/kernel/fs/overlayfs/overlay.ko" root/
  cp "boot/config-$version" root/boot/
  cat >root/init <<INIT
#!/bin/busybox sh
busybox=/bin/busybox
\$busybox mount -t proc proc /proc
\$busybox mount -t sysfs sys /sys
\$busybox mount -t devtmpfs dev /dev
\$busybox uname -r
\$busybox insmod /overlay.ko
/rofs-audit check
\$busybox reboot -f
INIT
  chmod +x root/init
  (cd root && find . | cpio -o -H newc --quiet | gzip -1) >initrd
  mv "boot/vmlinuz-$version" vmlinuz
  tar -c vmlinuz initrd >&3
' | tar -x -C "$dir"

kvm=()
if [ -e /dev/kvm ]; then kvm=(--device /dev/kvm); fi
docker run --rm ${kvm[@]+"${kvm[@]}"} -v "$dir:/vm:ro" ubuntu:24.04 sh -euc '
  apt-get -qq update
  apt-get -qq install -y --no-install-recommends qemu-system-x86 >/dev/null 2>&1
  timeout 300 qemu-system-x86_64 -accel kvm -accel tcg -cpu max -smp 2 -m 1024 -nic none -nographic -no-reboot \
    -kernel /vm/vmlinuz -initrd /vm/initrd -append "console=ttyS0 quiet panic=-1"
' | tr -d '\r' | tee "$dir/log.txt"
grep -q '^PASS:' "$dir/log.txt"
