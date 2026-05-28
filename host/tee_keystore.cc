#include "tee_keystore.h"

#include <tee_client_api.h>

/* TA header shared with the NW side for CMD_* constants and UUID */
#include "../ta/aktualizr_ta.h"

static TEEC_Context g_ctx;
static TEEC_Session g_sess;
static int          g_initialized;

int tee_keystore_init(void)
{
    TEEC_UUID   uuid = TA_AKTUALIZR_UUID;
    TEEC_Result res;
    uint32_t    err_origin;

    if (g_initialized)
        return 0;

    res = TEEC_InitializeContext(NULL, &g_ctx);
    if (res != TEEC_SUCCESS)
        return -1;

    res = TEEC_OpenSession(&g_ctx, &g_sess, &uuid,
                           TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS) {
        TEEC_FinalizeContext(&g_ctx);
        return -1;
    }

    g_initialized = 1;
    return 0;
}

void tee_keystore_cleanup(void)
{
    if (!g_initialized)
        return;
    TEEC_CloseSession(&g_sess);
    TEEC_FinalizeContext(&g_ctx);
    g_initialized = 0;
}

int tee_keystore_provision(uint32_t key_type,
                            const uint8_t *ecu_serial, size_t serial_len)
{
    TEEC_Operation op       = {0};
    uint32_t       err_orig;
    static uint8_t empty;   /* dummy non-NULL buffer when serial is absent */

    if (!g_initialized)
        return -1;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[0].value.a = key_type;
    op.params[0].value.b = PROV_MODE_GENERATE;

    if (ecu_serial && serial_len > 0) {
        op.params[1].tmpref.buffer = (void *)ecu_serial;
        op.params[1].tmpref.size   = serial_len;
    } else {
        /* OP-TEE requires a non-NULL buffer even for size=0 */
        op.params[1].tmpref.buffer = &empty;
        op.params[1].tmpref.size   = 0;
    }

    TEEC_Result res = TEEC_InvokeCommand(&g_sess, CMD_PROVISION_KEY,
                                          &op, &err_orig);
    return (res == TEEC_SUCCESS) ? 0 : -1;
}

int tee_keystore_get_pubkey(uint32_t key_type,
                             uint8_t *out, size_t *out_len)
{
    TEEC_Operation op      = {0};
    uint32_t       err_orig;

    if (!g_initialized)
        return -1;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[0].value.a       = key_type;
    op.params[1].tmpref.buffer = out;
    op.params[1].tmpref.size   = *out_len;

    TEEC_Result res = TEEC_InvokeCommand(&g_sess, CMD_GET_PUBLIC_KEY,
                                          &op, &err_orig);
    if (res == TEEC_SUCCESS)
        *out_len = op.params[1].tmpref.size;
    return (res == TEEC_SUCCESS) ? 0 : -1;
}

int tee_keystore_sign_manifest(const uint8_t *manifest, size_t mlen,
                                uint8_t *sig, size_t *sig_len)
{
    TEEC_Operation op      = {0};
    uint32_t       err_orig;

    if (!g_initialized)
        return -1;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)manifest;
    op.params[0].tmpref.size   = mlen;
    op.params[1].tmpref.buffer = sig;
    op.params[1].tmpref.size   = *sig_len;

    TEEC_Result res = TEEC_InvokeCommand(&g_sess, CMD_SIGN_ECU_MANIFEST,
                                          &op, &err_orig);
    if (res == TEEC_SUCCESS)
        *sig_len = op.params[1].tmpref.size;
    return (res == TEEC_SUCCESS) ? 0 : -1;
}

int tee_keystore_ecdh(const uint8_t *peer_pub, size_t peer_pub_len,
                       uint8_t *shared, size_t *shared_len)
{
    TEEC_Operation op      = {0};
    uint32_t       err_orig;

    if (!g_initialized)
        return -1;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_VALUE_INPUT,
                                     TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)peer_pub;
    op.params[0].tmpref.size   = peer_pub_len;
    op.params[1].tmpref.buffer = shared;
    op.params[1].tmpref.size   = *shared_len;
    op.params[2].value.a       = TLS_OP_ECDH;

    TEEC_Result res = TEEC_InvokeCommand(&g_sess, CMD_TLS_KEY_OP,
                                          &op, &err_orig);
    if (res == TEEC_SUCCESS)
        *shared_len = op.params[1].tmpref.size;
    return (res == TEEC_SUCCESS) ? 0 : -1;
}
