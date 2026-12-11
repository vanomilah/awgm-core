#!/usr/bin/env bash
set -euo pipefail

# Build static awgm-core binaries for Keenetic routers:
#   - aarch64-unknown-linux-musl (ARM64 Keenetic, aws-lc ARMv8-CE/NEON/ML-KEM ASM or pure-Rust fallback)
#   - mipsel-unknown-linux-musl  (MIPS little-endian soft-float, pure-Rust)
#   - mips-unknown-linux-musl    (MIPS big-endian soft-float, pure-Rust)
#
# Optional env:
#   AWGM_PROFILE=full (default) | lite  (lite omits servers/scout for 16/32 MiB flash routers)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"
DIST_DIR="${ROOT_DIR}/dist"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/awgm-core-target}"
PROFILE="${AWGM_PROFILE:-full}"

case "${PROFILE}" in
    full)
        DIST_PREFIX="awgm-core"
        EXTRA_FEAT_FLAGS=()
        AARCH64_AWSLC_FLAGS=(--features aws-lc)
        ;;
    lite)
        DIST_PREFIX="awgm-core-lite"
        EXTRA_FEAT_FLAGS=(--no-default-features --features lite)
        AARCH64_AWSLC_FLAGS=(--no-default-features --features "lite,aws-lc")
        ;;
    *)
        echo "ERROR: unsupported AWGM_PROFILE='${PROFILE}' (expected 'full' or 'lite')" >&2
        exit 1
        ;;
esac

mkdir -p "${DIST_DIR}"

build_aarch64() {
    local cc_req="${AARCH64_CC:-$HOME/toolchains/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc}"
    local cc=""
    if [ "${AWGM_PURE_RUST:-0}" != "1" ]; then
        cc="$(command -v "${cc_req}" 2>/dev/null || true)"
        if [ -n "${AARCH64_CC:-}" ] && { [ -z "${cc}" ] || [ ! -x "${cc}" ]; }; then
            echo "ERROR: AARCH64_CC='${AARCH64_CC}' is not an executable compiler" >&2
            return 1
        fi
    fi
    if [ -n "${cc}" ] && [ -x "${cc}" ]; then
        local ar_req="${AARCH64_AR:-}"
        local ar=""
        if [ -n "${ar_req}" ]; then
            ar="$(command -v "${ar_req}" 2>/dev/null || true)"
        else
            local derived="${cc%-gcc}-ar"
            ar="$(command -v "${derived}" 2>/dev/null || command -v "$(dirname "${cc}")/aarch64-linux-musl-ar" 2>/dev/null || command -v aarch64-linux-musl-ar 2>/dev/null || true)"
        fi
        if [ -z "${ar}" ] || [ ! -x "${ar}" ]; then
            echo "ERROR: could not locate matching archiver (ar) for ${cc}; set AARCH64_AR" >&2
            return 1
        fi
        echo "==> Building aarch64-unknown-linux-musl (profile=${PROFILE}, release + aws-lc ARMv8-CE/NEON ASM) using ${cc}..."
        local shim_dir="${CARGO_TARGET_DIR}/aarch64-unwind-shim"
        mkdir -p "${shim_dir}"
        rm -f "${shim_dir}/libunwind.a"
        local libgcc_eh
        libgcc_eh="$("${cc}" -print-file-name=libgcc_eh.a)"
        if [ -f "${libgcc_eh}" ]; then
            ln -sf "${libgcc_eh}" "${shim_dir}/libunwind.a"
        fi
        CC_aarch64_unknown_linux_musl="${cc}" \
        AR_aarch64_unknown_linux_musl="${ar}" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${cc}" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -C linker-flavor=gcc -L native=${shim_dir} --cfg aes_armv8 --cfg polyval_armv8 --cfg chacha20_force_neon" \
        cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" \
            --release --target aarch64-unknown-linux-musl --bin awgm-core "${AARCH64_AWSLC_FLAGS[@]}"
    else
        echo "==> Building aarch64-unknown-linux-musl (profile=${PROFILE}, release, pure-rust fallback)..."
        cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" \
            --release --target aarch64-unknown-linux-musl --bin awgm-core "${EXTRA_FEAT_FLAGS[@]}"
    fi
    cp "${CARGO_TARGET_DIR}/aarch64-unknown-linux-musl/release/awgm-core" \
       "${DIST_DIR}/${DIST_PREFIX}-aarch64"
    ls -lh "${DIST_DIR}/${DIST_PREFIX}-aarch64"
}

build_mipsel() {
    local cc="${MIPSEL_CC:-$HOME/toolchains/mipsel-linux-muslsf-cross/bin/mipsel-linux-muslsf-gcc}"
    echo "==> Building mipsel-unknown-linux-musl (profile=${PROFILE}, release, soft-float) using ${cc}..."
    CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="${cc}" \
    cargo +nightly build --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -Z build-std=std,panic_abort \
        --release --target mipsel-unknown-linux-musl --bin awgm-core "${EXTRA_FEAT_FLAGS[@]}"
    cp "${CARGO_TARGET_DIR}/mipsel-unknown-linux-musl/release/awgm-core" \
       "${DIST_DIR}/${DIST_PREFIX}-mipsel"
    ls -lh "${DIST_DIR}/${DIST_PREFIX}-mipsel"
}

build_mips() {
    local cc="${MIPS_CC:-$HOME/toolchains/mips-linux-muslsf-cross/bin/mips-linux-muslsf-gcc}"
    echo "==> Building mips-unknown-linux-musl (profile=${PROFILE}, release, soft-float) using ${cc}..."
    local shim_dir="${CARGO_TARGET_DIR}/mips-unwind-shim"
    mkdir -p "${shim_dir}"
    rm -f "${shim_dir}/libunwind.a"
    local libgcc_eh
    libgcc_eh="$("${cc}" -print-file-name=libgcc_eh.a)"
    if [ -f "${libgcc_eh}" ]; then
        ln -sf "${libgcc_eh}" "${shim_dir}/libunwind.a"
    fi
    CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_LINKER="${cc}" \
    CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-cpu=mips32r2 -C target-feature=+crt-static,+soft-float -C link-self-contained=no -L native=${shim_dir}" \
    cargo +nightly build --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -Z build-std=std,panic_abort \
        --release --target mips-unknown-linux-musl --bin awgm-core "${EXTRA_FEAT_FLAGS[@]}"
    cp "${CARGO_TARGET_DIR}/mips-unknown-linux-musl/release/awgm-core" \
       "${DIST_DIR}/${DIST_PREFIX}-mips"
    ls -lh "${DIST_DIR}/${DIST_PREFIX}-mips"
}

TARGET="${1:-all}"
case "${TARGET}" in
    aarch64) build_aarch64 ;;
    mipsel)  build_mipsel ;;
    mips)    build_mips ;;
    all)
        build_aarch64
        build_mipsel
        build_mips
        ;;
    *)
        echo "Usage: $0 [aarch64|mipsel|mips|all]" >&2
        exit 1
        ;;
esac
