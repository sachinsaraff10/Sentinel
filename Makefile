CFLAGS := -O2 -g -Wall

all: ebpf

ebpf:
	clang $(CFLAGS) -target bpf -c ebpf/bpf_kernel.c -o ebpf/bpf_kernel.o

clean:
	rm -f ebpf/*.o