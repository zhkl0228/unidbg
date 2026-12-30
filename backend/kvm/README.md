# KVM backend

KVM-based ARM64 emulator backend for Linux ARM64 hosts (e.g. Raspberry Pi 4B). Uses the Linux KVM hypervisor to run guest ARM64 code natively, and 32-bit ARM code on a CPU that runs AArch32 at EL0 (the Cortex-A72 of the Raspberry Pi 4B does, Apple silicon does not).

It needs neither a kernel module nor a patched kernel: any ARM64 Linux kernel with KVM (`/dev/kvm`) runs it.

The guest's own page tables map memory by pages of 4 KB, on a host with pages of 16 or 64 KB too, each with the permissions unidbg gives it, so a write to read-only memory or a jump into memory that is not executable stops the run as it does with unicorn, and an access to unmapped memory reports its address, size and value to the memory hooks on every kernel.

In 32-bit code an LDRD, STRD, LDM or STM of an address that is not word aligned, which the CPU faults on, runs as it does with unicorn: the backend runs it in place of the CPU, as 32-bit Linux fixes it up.

Code hooks (`traceCode` and `traceKtr` among them), the debugger's single step and breakpoints that stay run by the CPU's software step over the hooked code, the code outside it running at full speed, in 32-bit code as in 64-bit code. Read and write hooks (`traceRead` and `traceWrite` among them) each take one of the CPU's hardware watchpoints, in 32-bit code as in 64-bit code. The [Trace Limits by Backend](../../README.md#trace-limits-by-backend) table gives what they cost.

## Supported Platforms

| Platform | Architecture | Output |
|----------|-------------|--------|
| Linux | ARM64 | `linux_arm64/libkvm.so` |

## Prerequisites

### Docker Build (recommended)

- [Docker](https://www.docker.com/) (with ARM64 platform support)

### Native Build

- Linux ARM64 host (e.g. Raspberry Pi 4B with CentOS-7-aarch64)
- GCC and CMake 2.8.12 or later
- JDK (`JAVA_HOME` environment variable must be set)

### Host Setup

Tested on:

- Raspberry Pi 4B with [CentOS-7-aarch64](https://mirrors.bfsu.edu.cn/centos-altarch/7.9.2009/isos/aarch64/images/CentOS-Userland-7-aarch64-RaspberryPI-Minimal-4-2009-sda.raw.xz) and the kernel it comes with (5.4.72, which has KVM built in), 64-bit and 32-bit code.
- Ubuntu 26.10, kernel 7.3, in a [Lima](https://lima-vm.io/) VM with nested virtualization on Apple M5, 64-bit code.

In a VM of nested virtualization everything that leaves the guest costs more: about 32 us each time and 44 us for the first use of a page on that M5, against 10 us and 7 us on the Raspberry Pi. Plain code runs at full speed in both. So a program with many system calls and much memory, such as an app in `ArtApp`, starts 7 times slower in the VM than with the hypervisor backend on the same machine.

The guest has the CPU of the host, and so its instructions. The one of a Raspberry Pi 4 is an ARMv8.0 without the crypto extension, which is enough for Android. The libraries of iOS take the instructions of a phone: AES and SHA, LSE atomics, pointer authentication, half precision. The backend runs those that the host lacks, most in the guest itself, about 0.5 us each on the Raspberry Pi, and half precision outside, about 20 us each. [TODO.md](TODO.md) lists those that it does not run.

For the Raspberry Pi 4B:

1. Download [CentOS-7](https://mirrors.bfsu.edu.cn/centos-altarch/7.9.2009/isos/aarch64/images/CentOS-Userland-7-aarch64-RaspberryPI-Minimal-4-2009-sda.raw.xz) and flash to TF card.
2. Boot Raspberry Pi 4B into CentOS-7 with root password `centos`.
3. Resize/Expand the RootFS for the whole SD Card.
4. Install the tools: `yum install -y make gcc cmake java-1.8.0-openjdk-devel maven git`

## Test

The tests of the project run on this backend too, 64-bit code with `-Dtest.kvm=true`, and 32-bit code with `-Dtest.kvm32=true` on a CPU that runs it:

```bash
mvn -pl unidbg-android -am -Dmaven.test.skip=false -DfailIfNoTests=false -Dtest=FilesTest -Dtest.kvm=true -Dtest.kvm32=true test
```

## Build

All builds are performed via a single `build.sh` script located in `src/main/native/`:

```bash
cd backend/kvm/src/main/native

# Build via Docker (default, works on any host)
./build.sh docker

# Build natively (requires Linux ARM64 host)
./build.sh native

# Clean Docker build (--no-cache)
./build.sh --clean docker
```

Build artifacts are placed in `src/main/resources/natives/linux_arm64/`.
