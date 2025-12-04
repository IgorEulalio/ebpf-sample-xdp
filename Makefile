PROGRAM_ARGS := --iface lo

all: clean compile
.PHONY: all

run: compile
	sudo ./xdp_tracker $(PROGRAM_ARGS)

compile: gen
	go build -o xdp_tracker

gen:
	go generate

clean:
	- rm ebpf_bpf*.go
	- rm ebpf_bpf*.o
	- rm xdp_tracker
