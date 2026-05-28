#ifndef AKTUALIZR_TA_H
#define AKTUALIZR_TA_H

/*
 * UUID: a6f79d6e-1b2c-4f8a-9bc3-d1e5f2a87b4c
 * Keep in sync with ta/Makefile BINARY and host CA UUID.
 */
#define TA_AKTUALIZR_UUID \
    { 0xa6f79d6e, 0x1b2c, 0x4f8a, \
      { 0x9b, 0xc3, 0xd1, 0xe5, 0xf2, 0xa8, 0x7b, 0x4c } }

/* ---------- Command IDs ---------- */
#define CMD_PROVISION_KEY       0x01
#define CMD_GET_PUBLIC_KEY      0x02
#define CMD_SIGN_ECU_MANIFEST   0x03
#define CMD_TLS_KEY_OP          0x04

/* ---------- Key types (params[0].value.a for PROVISION / GET_PUBLIC_KEY) ---------- */
#define KEY_TYPE_ECU    0
#define KEY_TYPE_TLS    1

/* ---------- Provision modes (params[0].value.b for PROVISION) ---------- */
#define PROV_MODE_GENERATE  0   /* generate key pair inside TA */
/* PROV_MODE_IMPORT = 1 : reserved, not yet implemented */

/* ---------- TLS key-op types (params[2].value.a for TLS_KEY_OP) ---------- */
#define TLS_OP_ECDH         0
#define TLS_OP_RSA_DECRYPT  1   /* reserved */

/* ---------- TEE Secure Storage object IDs ---------- */
#define ECU_KEY_ID          "aktualizr_ecu_key"
#define ECU_KEY_ID_LEN      (sizeof(ECU_KEY_ID) - 1)
#define TLS_KEY_ID          "aktualizr_tls_key"
#define TLS_KEY_ID_LEN      (sizeof(TLS_KEY_ID) - 1)
#define ECU_SERIAL_ID       "aktualizr_ecu_serial"
#define ECU_SERIAL_ID_LEN   (sizeof(ECU_SERIAL_ID) - 1)

/* ---------- Buffer size limits ---------- */
#define MAX_ECU_SERIAL_LEN  128
#define MAX_MANIFEST_LEN    (8 * 1024)
/* P-256: 0x04 || x(32) || y(32) */
#define EC_P256_PUB_LEN     65
/* ECDSA P-256 raw: r(32) || s(32) */
#define EC_P256_SIG_LEN     64
#define ECDH_SHARED_LEN     32

/* ---------- Forward declarations (implemented in separate .c files) ---------- */
#include <tee_internal_api.h>

TEE_Result cmd_provision_key(uint32_t param_types, TEE_Param params[4]);
TEE_Result cmd_get_public_key(uint32_t param_types, TEE_Param params[4]);
TEE_Result cmd_sign_ecu_manifest(uint32_t param_types, TEE_Param params[4]);
TEE_Result cmd_tls_key_op(uint32_t param_types, TEE_Param params[4]);

#endif /* AKTUALIZR_TA_H */
