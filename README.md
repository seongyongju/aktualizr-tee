# aktualizr-tee

ARM TrustZone TA that protects Uptane ECU keys for [aktualizr](https://github.com/uptane/aktualizr).

## Architecture

```
Normal World (aktualizr)          Secure World (TA)
─────────────────────────         ──────────────────────────
TLS stack (OpenSSL)               ECU private key  (P-256)
Uptane protocol logic             TLS private key  (P-256)
Metadata verification             ─────────────────────────
Manifest construction             CMD_PROVISION_KEY
                                  CMD_GET_PUBLIC_KEY
      TEE Client API ────────►    CMD_SIGN_ECU_MANIFEST
      (libteec / SMC)  ◄────────  CMD_TLS_KEY_OP (ECDH)
```

**TCB boundary:** private keys never leave the Secure World.  
**Semantic signing:** the TA validates the Uptane manifest structure and ECU serial before signing.

## Prerequisites

- OP-TEE QEMU or hardware build (`optee_os`, `optee_client`)
- ARM cross-compiler (aarch64-linux-gnu-gcc)
- CMake ≥ 3.10, OpenSSL ≥ 1.1.1

## Build

### TA (Secure World — cross-compile for ARM target)

```bash
export TA_DEV_KIT_DIR=~/optee/optee_os/export-ta_arm64
make -C ta/
```

Install the resulting `.ta` file on the target:
```bash
cp ta/a6f79d6e-1b2c-4f8a-9bc3-d1e5f2a87b4c.ta <rootfs>/lib/optee_armtz/
```

### Host libraries (Normal World)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

## Test

Run inside the QEMU Normal World (or on target hardware) after the TA is installed:

```bash
./build/ta_unit_test
```

Expected output:
```
=== Aktualizr TA unit tests ===

[TEST] provision ECU key with serial               PASS
[TEST] provision TLS key                           PASS
[TEST] get ECU public key (65-byte uncompressed..  PASS
...
=== Results: 9 passed, 0 failed ===
```

## TA API

| Command | Input | Output |
|---------|-------|--------|
| `CMD_PROVISION_KEY` | key_type, ECU serial (optional) | — |
| `CMD_GET_PUBLIC_KEY` | key_type | 65-byte uncompressed EC point |
| `CMD_SIGN_ECU_MANIFEST` | manifest JSON | 64-byte raw ECDSA sig (r\|\|s) |
| `CMD_TLS_KEY_OP` | peer pub key (65 B), op_type | 32-byte ECDH shared secret |

## aktualizr integration

Two paths are available (see `trustzone_aktualizr_plan.md`):

1. **PKCS#11** — expose the TA via a custom `tee_pkcs11.so`, reuse aktualizr's existing `-DHARDWARE_PRESENT=ON` build path.
2. **Direct** — replace `KeyManager::signTuf()` in `src/crypto/keymanager.cc` with a call to `tee_keystore_sign_manifest()`.

## UUID

`a6f79d6e-1b2c-4f8a-9bc3-d1e5f2a87b4c`
