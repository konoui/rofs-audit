#!/bin/bash
# Boots another kernel in a virtual machine and runs the full self-test there, and the
# comparison of test/compare.sh on overlayfs mounts that stand in for containers.
#
#   test/kernel.sh <kernel> [amd64|arm64]
#
# <kernel> is an Ubuntu release such as ubuntu:22.04 or amazonlinux:2023 (EKS and ECS nodes),
# for its current kernel, or a version such as v7.3 from https://kernel.ubuntu.com/mainline,
# which is kept in bin/. On arm64, rofs-audit needs Linux 6.4 or later. Uses KVM if there is
# /dev/kvm.
set -euo pipefail
cd "$(dirname "$0")/.."
kernel=$1 arch=${2:-$(go env GOARCH)}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/root/"{bin,dev,proc,sys,tmp}

case $arch in
amd64) qemu="qemu-system-x86_64 -machine q35 -cpu max" package=qemu-system-x86 console=ttyS0 ;;
arm64) qemu="qemu-system-aarch64 -machine virt -cpu max" package=qemu-system-arm console=ttyAMA0 ;;
esac
docker build -q -t rofs-audit-vm-$arch - >/dev/null <<END
FROM debian:stable-slim
RUN apt-get -qq update && apt-get -qq install -y --no-install-recommends $package cpio zstd >/dev/null
END

# The kernel, and the overlayfs module if there is one.
files="$dir/kernel"
case $kernel in
v*) files=$PWD/bin/kernels/$kernel-$arch ;;
esac
if [ ! -e "$files/vmlinuz" ]; then
  case $kernel in
  v*)
    url=https://kernel.ubuntu.com/mainline/$kernel
    for package in image-unsigned modules; do
      name=$(curl -fsS "$url/" | grep -oE "$arch/linux-$package-[0-9.]+-[0-9]+-generic_[^\"]*\.deb" | head -1)
      curl -fsS -o "$dir/$package.deb" "$url/$name" &
    done
    wait
    ;;
  amazonlinux:*)
    docker run --rm --platform "linux/$arch" -v "$dir:/packages" "$kernel" sh -euc '
      dnf -q -y install cpio dnf-plugins-core
      cd /tmp
      dnf -q download kernel6.12
      rpm2cpio kernel6.12-*.rpm | cpio -idm --quiet "./lib/modules/*/vmlinuz" "*/overlay.ko*"
      mkdir -p /packages/files/boot
      cp lib/modules/*/vmlinuz /packages/files/boot/vmlinuz-6.12
      cp lib/modules/*/kernel/fs/overlayfs/overlay.ko* /packages/files/' >/dev/null
    ;;
  *)
    docker run --rm --platform "linux/$arch" -v "$dir:/packages" "$kernel" sh -euc '
      apt-get -qq update
      version=$(apt-cache depends linux-image-generic | sed -n "s/.*Depends: linux-image-\([0-9]\)/\1/p")
      cd /packages
      apt-get -qq -o APT::Sandbox::User=root download "linux-image-$version" "linux-modules-$version"' >/dev/null
    ;;
  esac
  mkdir -p "$files"
  docker run --rm -v "$dir:/packages:ro" -v "$files:/out" rofs-audit-vm-$arch sh -euc '
    cd /tmp
    if [ -d /packages/files ]; then cp -R /packages/files/* .; fi
    for package in /packages/*.deb; do if [ -e "$package" ]; then dpkg-deb -x "$package" .; fi; done
    module=$(find . -name "overlay.ko*")
    case $module in
    *.zst) zstd -qdc "$module" >/out/overlay.ko ;;
    ?*) cp "$module" /out/overlay.ko ;;
    esac
    image=$(echo boot/vmlinuz-*)
    if [ "$(dd if="$image" bs=1 skip=4 count=4 2>/dev/null)" = zimg ]; then
      # An EFI program that unpacks the kernel. QEMU does not know this one with zstd.
      word() { od -An -tu4 -j "$1" -N4 "$image" | tr -d " "; }
      tail -c "+$(($(word 8) + 1))" "$image" | head -c "$(word 12)" >payload
      zstd -qdc payload >/out/vmlinuz || zcat payload >/out/vmlinuz
    else
      zcat "$image" >/out/vmlinuz 2>/dev/null || cp "$image" /out/vmlinuz
    fi'
fi
if [ -e "$files/overlay.ko" ]; then cp "$files/overlay.ko" "$dir/root/"; fi

export CGO_ENABLED=0 GOOS=linux GOARCH=$arch
go build -o "$dir/root/" ./cmd/rofs-audit ./test/fileops
busybox=$(docker create --platform "linux/$arch" busybox:musl)
docker cp -q "$busybox:/bin/busybox" "$dir/root/bin/busybox"
docker rm "$busybox" >/dev/null

cat >"$dir/root/init" <<'END'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t cgroup2 cgroup /sys/fs/cgroup
hostname vm
uname -r
if [ -e /overlay.ko ]; then insmod /overlay.ko; fi
/rofs-audit check

mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/lower/etc /tmp/lower/dev /tmp/lower/proc
/fileops prepare /tmp/lower 300
cp /fileops /tmp/lower/
touch /tmp/lower/etc/hosts /tmp/lower/etc/hostname /tmp/lower/etc/resolv.conf
for mode in ro rw; do
  cd /tmp
  mkdir -p $mode/upper $mode/work $mode/root $mode/etc
  mount -t overlay -o lowerdir=lower,upperdir=$mode/upper,workdir=$mode/work overlay $mode/root
  cp -a lower/vol lower/vol.conf $mode/
  mount --bind $mode/vol $mode/root/vol
  mount --bind $mode/vol.conf $mode/root/vol.conf
  mount -t tmpfs tmpfs $mode/root/dev # not the real one, because null gets deleted
  mknod -m 666 $mode/root/dev/null c 1 3
  mount -t proc proc $mode/root/proc
  for file in etc/hosts etc/hostname etc/resolv.conf; do
    echo data >$mode/$file
    mount --bind $mode/$file $mode/root/$file
    mount -o remount,bind,$mode $mode/root/$file
  done
  mount -o remount,bind,$mode $mode/root
done
chroot ro/root /fileops run 1 300 >vm.read-only
/rofs-audit run --json >report.json 2>log &
audit=$!
until grep -q Auditing log; do
  if ! kill -0 $audit; then cat log; break; fi
  sleep 1
done
id=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
mkdir /sys/fs/cgroup/$id
sh -c "echo \$\$ >/sys/fs/cgroup/$id/cgroup.procs; exec chroot rw/root /fileops run 1 300" >vm.writable
kill -INT $audit
wait $audit
/fileops compare . vm && echo "PASS: the report agrees with a read-only root filesystem."
poweroff -f
END
chmod +x "$dir/root/init"

kvm=()
if [ -e /dev/kvm ]; then kvm=(--device /dev/kvm); fi
docker run --rm ${kvm[@]+"${kvm[@]}"} -v "$dir/root:/root:ro" -v "$files:/kernel:ro" rofs-audit-vm-$arch sh -euc "
  cd /root
  find . | cpio -o -H newc --quiet | gzip -1 >/tmp/initrd
  timeout 300 $qemu -accel kvm -accel tcg -smp 2 -m 1500 -nic none -nographic -no-reboot \
    -kernel /kernel/vmlinuz -initrd /tmp/initrd -append 'console=$console quiet panic=-1'
" | tr -d '\r' | tee "$dir/log"
[ "$(grep -c '^PASS:' "$dir/log")" = 2 ]
