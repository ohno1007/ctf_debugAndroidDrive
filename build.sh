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
