#!/bin/bash
# Builds the S3 gateway image: Linux kernel, the "gateway" program and the two ext4 tools.
# Usage: build-image.sh OUTPUT.iso      (Linux x86-64 with Go, gcc, make, flex, bison, bc, libelf, openssl, mtools, dosfstools, xorriso and zstd)
# Everything has a fixed version and a verified checksum; with the same tools the same file comes out.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); OUT=$(realpath -m "$1"); T=${WORK_DIR:-$(mktemp -d)}; mkdir -p "$T"
LINUX=6.18.71 LINUX_SHA=d11c81147c62c5e79497a5b21c53e157cc76ffca768b677f52d8433664896536
E2=1.47.4 E2_SHA=2cec05f39c20ee621f14926195664e66e6017190ac8e4bbdb16d86082e43c5da
export SOURCE_DATE_EPOCH=1798416000 TZ=UTC LC_ALL=C KBUILD_BUILD_TIMESTAMP="2026-12-28" KBUILD_BUILD_USER=gateway KBUILD_BUILD_HOST=gateway
VER=$(sed -n 's/.*version *= "\(.*\)"/\1/p' "$HERE/main.go")

fetch() { [ -f "$T/$2" ] || curl -fsSL "$1" -o "$T/$2"; echo "$3  $T/$2" | sha256sum -c --quiet; }
fetch "${LINUX_MIRROR:-https://cdn.kernel.org/pub/linux/kernel/v6.x}/linux-$LINUX.tar.xz" linux.tar.xz $LINUX_SHA
fetch "http://archive.ubuntu.com/ubuntu/pool/main/e/e2fsprogs/e2fsprogs_$E2.orig.tar.gz" e2.tar.gz $E2_SHA
[ -d "$T/linux" ] || { mkdir "$T/linux"; tar xJf "$T/linux.tar.xz" -C "$T/linux" --strip 1; }
if [ ! -f "$T/e2/done" ]; then
  rm -rf "$T/e2"; mkdir "$T/e2"; tar xf "$T/e2.tar.gz" -C "$T/e2" --strip 1
  (cd "$T/e2"; ./configure -q --disable-nls --disable-uuidd --disable-fuse2fs --disable-debugfs --disable-imager --disable-defrag \
     --enable-libuuid --enable-libblkid LDFLAGS=-static CFLAGS="-Os -ffile-prefix-map=$T=."; make -s -j"$(nproc)" libs; make -s -C misc mke2fs; make -s -C e2fsck e2fsck; strip misc/mke2fs e2fsck/e2fsck; touch done) >"$T/e2.log" 2>&1
fi
"$HERE/build.sh" "$T/gateway"
# The programs go in a file of their own beside the kernel, not linked into it: they are separate works with their own licences
cat > "$T/gateway.list" <<L
dir /dev 755 0 0
nod /dev/console 600 0 0 c 5 1
file /gateway $T/gateway 755 0 0
file /mke2fs $T/e2/misc/mke2fs 755 0 0
file /e2fsck $T/e2/e2fsck/e2fsck 755 0 0
L
touch -d @$SOURCE_DATE_EPOCH "$T/gateway" "$T/e2/misc/mke2fs" "$T/e2/e2fsck/e2fsck"
cd "$T/linux"; make -s tinyconfig; scripts/kconfig/merge_config.sh -m .config "$HERE/image/kernel.config" >/dev/null; make -s olddefconfig
make -s -j"$(nproc)" bzImage
usr/gen_init_cpio -t $SOURCE_DATE_EPOCH "$T/gateway.list" | zstd -19 -q -f -o "$T/gateway.img"
cd "$T"; rm -rf cd efi.img; mkdir cd
N=$(( ($(stat -c %s linux/arch/x86/boot/bzImage) + $(stat -c %s gateway.img) + 2097152) / 1048576 ))
truncate -s "${N}M" efi.img; mkfs.vfat -n GATEWAY -i 50415341 --invariant efi.img >/dev/null
export MTOOLS_SKIP_CHECK=1; mmd -i efi.img ::EFI ::EFI/BOOT; touch -d @$SOURCE_DATE_EPOCH linux/arch/x86/boot/bzImage gateway.img
mcopy -m -i efi.img linux/arch/x86/boot/bzImage ::EFI/BOOT/BOOTX64.EFI; mcopy -m -i efi.img gateway.img ::EFI/BOOT/GATEWAY.IMG
mv efi.img cd/efi.img; WORK_DIR="$T" "$HERE/image/licenses.sh" "$T/gateway" "$T/cd/licenses.txt"
printf '%-65536s' GATEWAY-CONFIG-HERE > cd/config.jsn
find cd -exec touch -d @$SOURCE_DATE_EPOCH {} +
xorriso -as mkisofs -quiet -V S3_GATEWAY -o "$OUT" -e efi.img -no-emul-boot --modification-date="$(date -u -d @$SOURCE_DATE_EPOCH +%Y%m%d%H%M%S00)" cd
echo "$VER $(sha256sum "$OUT" | cut -d' ' -f1) $(stat -c %s "$OUT")"
