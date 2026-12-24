# ctfdbg

用于 CTF 逆向的 Android arm64 内核驱动，用 [DDK](https://github.com/Ylarod/ddk) 编译。需要已 root 的 GKI 设备（内核 5.10 – 6.18）。

| 功能 | 说明 |
|---|---|
| 影子页执行断点 | 不用调试寄存器，数量不受硬件限制；目标读到的代码始终是原样；可只记录寄存器，也可停住线程 |
| 读/写观察点 | 使用 CPU 的观察点寄存器，精确到字节 |
| 硬件执行断点 | 使用 CPU 的执行断点寄存器，数量有限，但能下在 `svc` 上，也不改动断点所在代码页的映射 |

所有断点都不经过 perf，不占 perf 的槽位，并自动覆盖进程的所有线程。每个断点可以带条件（寄存器比较、指定线程、跳过前 N 次），条件在内核里判断，不成立时不上报也不停住；命中时可以顺带读一段内存和调用栈。

| 其他 | |
|---|---|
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

./ctfdbg bp $PID x libnative.so+0x1234          # 影子页执行断点，命中时打印寄存器
./ctfdbg bp $PID x libnative.so+0x1234 -s       # 命中时停住：c 继续，x 地址 长度 看内存
./ctfdbg bp $PID hx libnative.so+0x1234         # 改用硬件执行断点
./ctfdbg bp $PID w 0x7a12345678 -l 8 -n 10      # 写观察点，8 字节，命中 10 次后退出

# 条件、采集、调用栈；一次可以下多个断点，选项跟在各自的断点后面
./ctfdbg bp $PID x libc.so+0x4f2a0 -if x2==32 -cap x0:32 -cap x1:32 -bt \
                 x libnative.so+0x1234 -tid 12345 -skip 100 -s
./ctfdbg addr $PID libnative.so+0x1234          # 解析地址，并显示成 模块+偏移

rmmod ctfdbg
```

`模块+偏移` 的基址是该文件的第一个映射，通常等于 IDA 里基址为 0 时的地址。直接从 APK 里加载的 so（maps 中显示为 `base.apk`）同样按名字写，工具会读 APK 找到它的位置，事件里显示成 `base.apk!libfoo.so+偏移`。

断点选项：

| 选项 | 含义 |
|---|---|
| `-s` | 命中时停住线程 |
| `-if 条件` | 如 `x0==5`、`x1!=0`、`x2<0x100`、`x3&0x80`、`sp>=...`、`pc==...`；最多 4 个，同时成立才算命中；大小按无符号数比较 |
| `-tid TID` | 只看这个线程 |
| `-skip N` | 忽略前 N 次满足条件的命中 |
| `-cap 位置:长度` | 命中时读内存，如 `x0:32`、`x1+0x10:16`、`sp-8:8`；最多 2 处，每处最多 64 字节 |
| `-bt` | 按帧指针回溯调用栈，最多 16 层 |
| `-l LEN` | 观察点长度 1..8 |

工具退出时会打印每个断点的触发次数和上报次数。工具退出或崩溃时，驱动会自动移除断点并放行停住的线程。

自己写程序时，接口见 `driver/ctfdbg_uapi.h`：`ioctl` 下命令，`read`/`poll` 取断点事件。

## 影子页断点的原理

给断点所在的代码页做一份副本，在副本里写 `BRK`，再让页表在两种视图间切换：

- 执行时映射副本，且只可执行；
- 读取时换回原页，且不可执行。

所以自校验、`/proc/pid/mem`、`process_vm_readv` 读到的都是原始字节。任何时刻都没有可执行的原页，多线程同时经过断点也不会漏。

命中后要执行被 `BRK` 盖住的原指令：

- 跳转和常见的整数指令（`mov`、加减、逻辑、移位、位域、条件选择、`ldr`/`str`/`ldp`/`stp`）直接在内核里模拟，每次命中只陷入一次；
- 其余指令（浮点/SIMD、原子操作、PAC 等）挪到别处执行（XOL），每次命中陷入两次。槽位在 vDSO 代码页尾部的空白里，只写进它的副本，因此 `maps` 不变，读 vDSO 也看不出来。信号到来时先把 pc 改回原处，信号处理函数看不到槽位地址。

## 硬件断点和观察点的原理

目标线程被调度上 CPU 时，驱动把地址写进该 CPU 的调试寄存器，换下时清除，不注册 perf 事件。触发后先上报，再用上述的模拟或 XOL 越过那条指令。观察点在此期间只对这个线程停用，其他线程照常触发。

`svc` 不能挪走，只能原地执行：对该线程把断点临时移到下一条指令，执行到那里再移回。

## 限制

影子页断点（`x`）：

- 每次命中都要陷入内核，会变慢。目标若用 `cntvct_el0` 之类计时，仍能发现热点上的断点；请下在执行次数少的位置。
- 读和执行交替访问同一页时会反复切换视图，每次切换是一次缺页。
- 不能下在 `svc`、`hvc`、`smc`、`hlt` 上，会提示改下在相邻指令或用 `hx`。
- 下在 `ldxr` 和 `stxr` 之间会清掉独占标记，可能让该循环一直重试。
- 透明大页（THP）映射的代码会先拆成 4K 映射再下断，做法与内核的 uprobes 相同；hugetlbfs 的大页不支持。
- 不支持卸掉了 vDSO 的进程。
- 目标改写自己的代码页后，断点通常在该线程返回用户态前重装，个别情况要等工具每 200ms 一次的同步，这期间的命中会漏掉。
- 目标对 vDSO 做 `mprotect` 没有问题；但若把 vDSO 整个 `munmap` 掉，正在槽位里执行的线程会崩溃。

观察点（`r`、`w`、`rw`）：

- 数量由 CPU 决定，常见为每个进程 4 个。目标自己也在用硬件观察点时共用这些寄存器；合计超过上限时让目标的先装，本驱动的装不上，工具会打印警告（接口里是 `CTFDBG_BP_STAT` 的 `unarmed`）。
- 在访问发生之前上报，此时读内存看到的是旧值。
- 只报告用户态指令的访问，系统调用（如 `read()` 写入缓冲区）不报告。
- 一条指令同时覆盖多个观察点时，可能只报告其中一个。
- 落在 `ldxr`/`stxr` 循环内会清掉独占标记，可能让该循环一直重试；请避开用这种方式实现的锁和原子变量。
- 每次命中都要陷入内核，同样会变慢。
- 需要目标进程有 vDSO。

硬件执行断点（`hx`）：

- 数量由 CPU 决定，常见为每个进程 6 个，同样与目标自己的硬件断点共用寄存器，装不上时同样会警告；此时可改用 `x`。
- 每次命中都要陷入内核，会变慢；避开 `ldxr` 和 `stxr` 之间。
- 断在 `svc` 上时，被信号打断后自动重启的系统调用会再报告一次。
- 需要目标进程有 vDSO。

通用：

- 只支持 64 位目标进程的断点；32 位进程可读内存和布局。
- 事件缓冲 4096 条，满后丢弃新事件并计数；高频地址请加条件或配合 `-n`。
- 条件不成立的命中仍要陷入内核，只是省掉了上报和停住。
- 调用栈依赖帧指针，目标若不保留帧指针，回溯会提前结束或不准。
- 不在内存中的页（未访问过或已换出到 zram）读不到，`dump` 会填 0 并报告页数。
- 没有隐藏驱动自身，目标若有权限，可以发现 `/dev/ctfdbg` 或已加载的模块。

加载失败时先看 `dmesg`。`disagrees about version of symbol` 或 `Exec format error` 一般是 KMI 版本选错；`symbol ... not found` 表示厂商内核裁掉了所需函数或 kprobes。

## 测试

```sh
./tests/run_qemu.sh android14-6.1
```

在 QEMU 中启动 DDK 镜像自带的 GKI 内核，加载编译好的 ko 并运行 `tests/guest_init.c`。
