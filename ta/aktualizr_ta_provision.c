#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include "aktualizr_ta.h"

/*
 * Generate a fresh ECDSA P-256 key pair and store it in TEE Secure Storage.
 * An existing key at key_id is silently overwritten (TEE_DATA_FLAG_OVERWRITE).
 */
static TEE_Result generate_ec_p256_keypair(const char *key_id, size_t key_id_len)
{
    TEE_ObjectHandle transient  = TEE_HANDLE_NULL;
    TEE_ObjectHandle persistent = TEE_HANDLE_NULL;
    TEE_Attribute    attr;
    uint32_t         curve = TEE_ECC_CURVE_NIST_P256;
    TEE_Result       res;

    res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEY_PAIR, 256, &transient);
    if (res != TEE_SUCCESS) {
        EMSG("AllocateTransientObject: 0x%x", res);
        return res;
    }

    TEE_InitValueAttribute(&attr, TEE_ATTR_ECC_CURVE, curve, 0);
    res = TEE_GenerateKey(transient, 256, &attr, 1);
    if (res != TEE_SUCCESS) {
        EMSG("GenerateKey: 0x%x", res);
        goto out;
    }

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                     key_id, key_id_len,
                                     TEE_DATA_FLAG_ACCESS_WRITE |
                                     TEE_DATA_FLAG_OVERWRITE,
                                     transient,
                                     NULL, 0,
                                     &persistent);
    if (res != TEE_SUCCESS) {
        EMSG("CreatePersistentObject: 0x%x", res);
        goto out;
    }
    TEE_CloseObject(persistent);

out:
    TEE_FreeTransientObject(transient);
    return res;
}

/*
 * CMD_PROVISION_KEY
 *   params[0] VALUE_INPUT  : .a = key_type (KEY_TYPE_ECU / KEY_TYPE_TLS)
 *                            .b = gen_mode  (PROV_MODE_GENERATE only)
 *   params[1] MEMREF_INPUT : ECU serial string (optional, ECU key only)
 */
TEE_Result cmd_provision_key(uint32_t param_types, TEE_Param params[4])
{
    uint32_t    key_type;
    uint32_t    gen_mode;
    const char *key_id;
    size_t      key_id_len;
    TEE_Result  res;

    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (param_types != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    key_type = params[0].value.a;
    gen_mode = params[0].value.b;

    if (gen_mode != PROV_MODE_GENERATE)
        return TEE_ERROR_NOT_SUPPORTED;

    if (key_type == KEY_TYPE_ECU) {
        key_id     = ECU_KEY_ID;
        key_id_len = ECU_KEY_ID_LEN;
    } else if (key_type == KEY_TYPE_TLS) {
        key_id     = TLS_KEY_ID;
        key_id_len = TLS_KEY_ID_LEN;
    } else {
        return TEE_ERROR_BAD_PARAMETERS;
    }

    res = generate_ec_p256_keypair(key_id, key_id_len);
    if (res != TEE_SUCCESS)
        return res;

    /* Persist ECU serial when provided with an ECU key */
    if (key_type == KEY_TYPE_ECU &&
        params[1].memref.buffer != NULL &&
        params[1].memref.size > 0 &&
        params[1].memref.size <= MAX_ECU_SERIAL_LEN) {

        TEE_ObjectHandle serial_obj = TEE_HANDLE_NULL;

        res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                         ECU_SERIAL_ID, ECU_SERIAL_ID_LEN,
                                         TEE_DATA_FLAG_ACCESS_WRITE |
                                         TEE_DATA_FLAG_OVERWRITE,
                                         TEE_HANDLE_NULL,
                                         params[1].memref.buffer,
                                         params[1].memref.size,
                                         &serial_obj);
        if (res != TEE_SUCCESS) {
            EMSG("Store ECU serial: 0x%x", res);
            return res;
        }
        TEE_CloseObject(serial_obj);
        DMSG("ECU serial stored (%u bytes)", params[1].memref.size);
    }

    DMSG("Key provisioned: type=%u", key_type);
    return TEE_SUCCESS;
}

/*
 * CMD_GET_PUBLIC_KEY
 *   params[0] VALUE_INPUT   : .a = key_type
 *   params[1] MEMREF_OUTPUT : uncompressed EC point  0x04 || x(32) || y(32)
 */
TEE_Result cmd_get_public_key(uint32_t param_types, TEE_Param params[4])
{
    uint32_t        key_type;
    const char     *key_id;
    size_t          key_id_len;
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    uint8_t          x[32], y[32];
    size_t           x_len = sizeof(x), y_len = sizeof(y);
    uint8_t         *out;
    TEE_Result       res;

    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (param_types != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    key_type = params[0].value.a;
    if (key_type == KEY_TYPE_ECU) {
        key_id     = ECU_KEY_ID;
        key_id_len = ECU_KEY_ID_LEN;
    } else if (key_type == KEY_TYPE_TLS) {
        key_id     = TLS_KEY_ID;
        key_id_len = TLS_KEY_ID_LEN;
    } else {
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (params[1].memref.size < EC_P256_PUB_LEN)
        return TEE_ERROR_SHORT_BUFFER;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                   key_id, key_id_len,
                                   TEE_DATA_FLAG_ACCESS_READ,
                                   &key);
    if (res != TEE_SUCCESS) {
        EMSG("Key not found (type=%u): 0x%x", key_type, res);
        return res;
    }

    res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_ECC_PUBLIC_VALUE_X,
                                       x, &x_len);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_ECC_PUBLIC_VALUE_Y,
                                       y, &y_len);
    if (res != TEE_SUCCESS) goto out;

    out    = params[1].memref.buffer;
    out[0] = 0x04;                   /* uncompressed point prefix */
    TEE_MemMove(out + 1,  x, 32);
    TEE_MemMove(out + 33, y, 32);
    params[1].memref.size = EC_P256_PUB_LEN;

out:
    TEE_CloseObject(key);
    return res;
}
