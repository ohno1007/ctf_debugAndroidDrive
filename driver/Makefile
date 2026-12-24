# DDK 容器内已设置 KDIR、ARCH、LLVM 等变量
KDIR ?= $(KERNEL_SRC)

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
