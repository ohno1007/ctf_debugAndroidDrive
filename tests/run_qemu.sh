#!/bin/bash
# 在 QEMU 中启动 DDK 镜像自带的 GKI 内核，加载 out/ 下的 ko 并跑测试
#   ./tests/run_qemu.sh android14-6.1 ...
# 依赖: docker qemu-system-aarch64 aarch64-linux-gnu-gcc cpio
set -u
cd "$(dirname "$0")/.."
IMAGE=${DDK_IMAGE:-ghcr.io/ylarod/ddk-min}
CROSS=${CROSS_COMPILE:-aarch64-linux-gnu-}
W=$PWD/out/qemu
mkdir -p "$W"

CF="-static -O2 -Wall -mbranch-protection=pac-ret+leaf -fno-omit-frame-pointer"
"${CROSS}gcc" $CF -pthread -Wno-unused-result -o "$W/init" tests/guest_init.c || exit 1
"${CROSS}gcc" $CF -o "$W/ctfdbg" tools/ctfdbg.c || exit 1

run_one() {
	local kmi=$1 d=$W/$1
	mkdir -p "$d/root"
	[ -s "$d/Image" ] || docker run --rm -v "$d:/o" "$IMAGE:$kmi" \
		sh -c 'llvm-objcopy -O binary $KDIR/vmlinux /o/Image' || return 1
	cp "$W/init" "$W/ctfdbg" "$d/root/"
	cp "out/ctfdbg-$kmi.ko" "$d/root/ctfdbg.ko" || return 1
	(cd "$d/root" && printf '%s\n' init ctfdbg ctfdbg.ko | cpio -o -H newc --quiet) >"$d/initrd"
	timeout 420 qemu-system-aarch64 -M virt,gic-version=3 \
		-cpu max,pauth-impdef=on -smp 2 -m 1G -nographic -no-reboot \
		-kernel "$d/Image" -initrd "$d/initrd" \
		-append "console=ttyAMA0 loglevel=4 panic=-1" >"$d/log" 2>&1 </dev/null
	if grep -q 'RESULT fails=0' "$d/log"; then
		echo "OK    $kmi ($(grep -c '^PASS' "$d/log") 项通过)"
	else
		echo "FAIL  $kmi，日志见 $d/log"
		return 1
	fi
}
export -f run_one; export IMAGE W
printf '%s\n' "$@" | xargs -P 4 -I{} bash -c 'run_one {}'
