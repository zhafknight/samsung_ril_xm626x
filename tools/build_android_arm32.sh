#!/bin/sh
# Build the reconstructed libsec-ril.so for ARM32 (Exynos4210 / GT-N7000)
# using only prebuilts of a LineageOS source tree (read-only, no `out/` needed):
#   - the tree's default Clang (build/soong ClangDefaultVersion)
#   - Bionic headers from bionic/
#   - CRT objects and libc/libdl stubs from prebuilts/runtime/mainline
set -eu

android_top=${1:-/media/asus/1fe8279b-70f7-47aa-9f0a-f4cb8f8d4a79/android/lineage}
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output_dir="$repo_dir/build-android"

clang_version=${CLANG_VERSION:-$(sed -n 's/^[[:space:]]*ClangDefaultVersion[[:space:]]*=[[:space:]]*"\(clang-[^"]*\)".*/\1/p' \
    "$android_top/build/soong/cc/config/global.go")}
clang_dir="$android_top/prebuilts/clang/host/linux-x86/$clang_version"
clang="$clang_dir/bin/clang"
builtins=$(ls "$clang_dir"/lib/clang/*/lib/linux/libclang_rt.builtins-arm-android.a | head -n1)
sdk="$android_top/prebuilts/runtime/mainline/runtime/sdk/android/arm/lib"

crtbegin="$sdk/crtbegin_so.o"
crtend="$sdk/crtend_so.o"
crtpad="$sdk/crt_pad_segment.o"
libc="$sdk/libc.so"
libdl="$sdk/libdl.so"

for required in "$clang" "$crtbegin" "$crtend" "$crtpad" "$libc" "$libdl" "$builtins"; do
    if [ ! -f "$required" ]; then
        echo "missing Lineage build input: $required" >&2
        exit 1
    fi
done

mkdir -p "$output_dir"
echo "clang: $clang_version"

# LineageOS 24 (Android 17) vendor build: stock rild + libril dlopen()s
# /vendor/lib/libsec-ril.so directly via vendor.rild.libpath (RIL v12, no shim).
"$clang" \
    -nostdlibinc \
    -DANDROID -D__ANDROID__ -DNDEBUG -D_GNU_SOURCE \
    -target armv7a-linux-androideabi${ANDROID_API:-33} \
    -mthumb -march=armv7-a -mfloat-abi=softfp -mfpu=neon -mcpu=cortex-a9 \
    -O2 -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections \
    -fstack-protector-strong -fno-short-enums -funwind-tables \
    -Wall -Wextra -Werror -std=c11 \
    -I"$repo_dir/include" \
    -isystem "$android_top/bionic/libc/include" \
    -isystem "$android_top/bionic/libc/kernel/uapi/asm-arm" \
    -isystem "$android_top/bionic/libc/kernel/uapi" \
    -isystem "$android_top/bionic/libc/kernel/android/scsi" \
    -isystem "$android_top/bionic/libc/kernel/android/uapi" \
    -isystem "$android_top/bionic/libdl/include" \
    "$crtbegin" \
    "$repo_dir/src/ril.c" \
    "$repo_dir/src/ril_registry.c" \
    "$repo_dir/src/ril_handlers.c" \
    "$repo_dir/src/ril_request.c" \
    "$repo_dir/src/ril_rfs.c" \
    "$repo_dir/src/sipc4.c" \
    "$repo_dir/src/ril_transport.c" \
    "$repo_dir/src/xmm6260_hsic.c" \
    "$repo_dir/src/ril_log.c" \
    "$repo_dir/src/ril_cb.c" \
    "$repo_dir/src/ril_nitz.c" \
    "$repo_dir/src/ril_sat.c" \
    "$repo_dir/src/ril_multiclient.c" \
    "$repo_dir/src/ril_pb.c" \
    "$builtins" "$libdl" "$libc" "$crtend" "$crtpad" \
    -o "$output_dir/libsec-ril.so" \
    -fuse-ld=lld -nostdlib -shared \
    -Wl,-soname,libsec-ril.so -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now \
    -Wl,--build-id=md5 -Wl,--fatal-warnings -Wl,--no-undefined \
    -Wl,--gc-sections -Wl,--hash-style=both \
    -Wl,--exclude-libs=libclang_rt.builtins-arm-android.a

echo "$output_dir/libsec-ril.so"
