CLANG ?= clang
ARCH ?= x86

all: onix_exec_monitor.bpf.o

onix_exec_monitor.bpf.o: onix_exec_monitor.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

clean:
	rm -f onix_exec_monitor.bpf.o
