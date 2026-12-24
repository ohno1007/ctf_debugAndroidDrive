# ctfdbg

用于 CTF 逆向的 Android arm64 内核驱动，用 [DDK](https://github.com/Ylarod/ddk) 编译。需要已 root 的 GKI 设备（内核 5.10 – 6.18）。

| 功能 | 说明 |
|---|---|
| 硬件断点 | 执行断点和读/写观察点，覆盖进程所有线程；可只记录寄存器，也可停住线程 |
| 只读物理页 | 走页表定位物理页后读取，不触发缺页，能读 `PROT_NONE` 和只可执行的页；也可按物理地址读。没有写接口 |
| 内存布局 | VMA 列表、代码/堆/栈区间、虚拟地址转物理地址 |

## 编译

```sh
./build.sh android14-6.1        # 输出 out/ctfdbg-android14-6.1.ko；不带参数则编译全部版本
DDK_IMAGE=ylarod/ddk-min ./build.sh    # 改用 Docker Hub 镜像

# 命令行工具
$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang -O2 -o ctfdbg tools/ctfdbg.c
# 或
aarch64-linux-gnu-gcc -static -O2 -o ctfdbg tools/ctfdbg.c
```

版本按 `uname -r` 选择，例如 `6.1.75-android14-11-...` 对应 `android14-6.1`。

## 使用

```sh
adb push out/ctfdbg-android14-6.1.ko ctfdbg /data/local/tmp/
adb shell
su
cd /data/local/tmp && chmod +x ctfdbg
insmod ctfdbg-android14-6.1.ko

./ctfdbg info                                   # 断点槽数量
./ctfdbg maps  $PID libnative                   # 内存映射，可按名字过滤
./ctfdbg mm    $PID                             # 代码/堆/栈区间
./ctfdbg read  $PID libnative.so+0x1234 64      # 读内存
./ctfdbg dumpso $PID libnative.so /sdcard/a.so  # 导出内存中的 so（脱壳）
./ctfdbg vtop  $PID 0x7a12345678                # 虚拟地址转物理地址
./ctfdbg readp 0x9a345678 64                    # 按物理地址读

./ctfdbg bp $PID x libnative.so+0x1234          # 执行断点，命中时打印寄存器
./ctfdbg bp $PID x libnative.so+0x1234 -s       # 命中时停住：c 继续，x 地址 长度 看内存
./ctfdbg bp $PID w 0x7a12345678 -l 8 -n 10      # 写观察点，8 字节，命中 10 次后退出

rmmod ctfdbg
```

`模块+偏移` 的基址是该文件的第一个映射，通常等于 IDA 里基址为 0 时的地址。直接从 APK 里加载的 so 在 maps 中显示为 `base.apk`，需要自己算绝对地址。

工具退出或崩溃时，驱动会自动移除断点并放行停住的线程。

自己写程序时，接口见 `driver/ctfdbg_uapi.h`：`ioctl` 下命令，`read`/`poll` 取断点事件。

## 限制

- 只支持 64 位目标进程的断点；32 位进程可读内存和布局。
- 硬件断点槽由 CPU 决定，常见为 6 个执行、4 个观察。每个观察点还会额外占用一个执行槽。
- 断点按线程安装。新线程由工具每 200ms 补装一次，这之前的命中会漏掉。
- 观察点只报告用户态指令的访问，系统调用（如 `read()` 写入缓冲区）不报告。
- 观察点落在 `ldxr`/`stxr` 循环内会清掉独占标记，可能让该循环一直重试；请避开锁和原子变量。
- 越过断点的瞬间若线程转去执行信号处理函数，其中对同一断点的命中会漏掉。
- 事件缓冲 512 条，满后丢弃新事件并计数；高频地址请配合 `-n`。
- 不在内存中的页（未访问过或已换出到 zram）读不到，`dump` 会填 0 并报告页数。
- 没有做任何隐藏，目标可以发现 `/dev/ctfdbg` 或已加载的模块。

加载失败时先看 `dmesg`。`disagrees about version of symbol` 或 `Exec format error` 一般是 KMI 版本选错；`symbol ... not found` 表示厂商内核裁掉了所需函数或 kprobes。

## 测试

```sh
./tests/run_qemu.sh android14-6.1
```

在 QEMU 中启动 DDK 镜像自带的 GKI 内核，加载编译好的 ko 并运行 `tests/guest_init.c`。
