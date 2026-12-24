#!/bin/bash
# 用 DDK 并行编译各 GKI 版本的 ctfdbg.ko，输出到 out/
#   ./build.sh                      全部版本
#   ./build.sh android14-6.1 ...    指定版本
# 环境变量 DDK_IMAGE 可换镜像源，默认 ghcr.io/ylarod/ddk-min
set -u
cd "$(dirname "$0")"
IMAGE=${DDK_IMAGE:-ghcr.io/ylarod/ddk-min}
ALL="android12-5.10 android13-5.10 android13-5.15 android14-5.15 android14-6.1 android15-6.6 android16-6.12 android17-6.18"
mkdir -p out

build_one() {
	local kmi=$1 log=out/$1.log
	# 源码只读挂载，拷到容器内编译，多版本互不干扰
	if docker run --rm -v "$PWD/driver:/src:ro" -v "$PWD/out:/out" \
		"$IMAGE:$kmi" bash -ec '
			mkdir /build
			cp /src/*.[ch] /src/Kbuild /src/Makefile /build
			make -C /build
			# 真机的 GKI 只导出 KMI 列表里的符号，DDK 的内核没有裁剪，所以要单独查
			cat "$KDIR"/source/android/abi_gki_aarch64* \
			    "$KDIR"/source/gki/aarch64/symbols/* 2>/dev/null |
				grep -av "[<(]" | tr -d " \t" | sort -u >/tmp/kmi || true
			grep -qx module_layout /tmp/kmi || { echo "error: 找不到 KMI 符号列表"; exit 1; }
			llvm-nm -u /build/ctfdbg.ko | awk "{print \$2}" | sort -u >/tmp/undef
			bad=$(comm -23 /tmp/undef /tmp/kmi)
			[ -z "$bad" ] || { echo "error: 不在 KMI 列表中:" $bad; exit 1; }
			llvm-strip -d -o "/out/$1" /build/ctfdbg.ko
			chown "$2" "/out/$1"' _ "ctfdbg-$kmi.ko" "$(id -u):$(id -g)" >"$log" 2>&1
	then
		echo "OK    out/ctfdbg-$kmi.ko"
	else
		echo "FAIL  $kmi，日志见 $log"
		return 1
	fi
}

pids=()
for kmi in ${*:-$ALL}; do
	build_one "$kmi" &
	pids+=($!)
done
ret=0
for p in "${pids[@]}"; do wait "$p" || ret=1; done
exit $ret
