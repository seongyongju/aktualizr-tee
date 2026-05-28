#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include "aktualizr_ta.h"

/*
 * Perform ECDH P-256 key agreement.
 *   peer_pub  : uncompressed EC point  0x04 || x(32) || y(32)  (65 bytes)
 *   shared    : output x-coordinate of the result point        (32 bytes)
 *
 * The TLS private key must have been provisioned via CMD_PROVISION_KEY.
 * The shared secret (x-coordinate) is the raw ECDH result; callers are
 * responsible for applying a KDF (HKDF, PRF, etc.) before use.
 */
static TEE_Result ecdh_p256(const uint8_t *peer_pub, size_t peer_pub_len,
                              uint8_t *shared, size_t *shared_len)
{
    TEE_ObjectHandle  priv_key = TEE_HANDLE_NULL;
    TEE_ObjectHandle  derived  = TEE_HANDLE_NULL;
    TEE_OperationHandle op     = TEE_HANDLE_NULL;
    TEE_Attribute     attrs[3];
    uint32_t          curve = TEE_ECC_CURVE_NIST_P256;
    TEE_Result        res;

    if (peer_pub_len != EC_P256_PUB_LEN || peer_pub[0] != 0x04)
        return TEE_ERROR_BAD_PARAMETERS;

    if (*shared_len < ECDH_SHARED_LEN)
        return TEE_ERROR_SHORT_BUFFER;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                   TLS_KEY_ID, TLS_KEY_ID_LEN,
                                   TEE_DATA_FLAG_ACCESS_READ, &priv_key);
    if (res != TEE_SUCCESS) {
        EMSG("TLS key not provisioned: 0x%x", res);
        return res;
    }

    res = TEE_AllocateOperation(&op, TEE_ALG_ECDH_P256, TEE_MODE_DERIVE, 256);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_SetOperationKey(op, priv_key);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET, 256, &derived);
    if (res != TEE_SUCCESS) goto out;

    /* Pass peer's public key coordinates and curve type */
    TEE_InitRefAttribute(&attrs[0], TEE_ATTR_ECC_PUBLIC_VALUE_X,
                         (void *)(peer_pub + 1), 32);
    TEE_InitRefAttribute(&attrs[1], TEE_ATTR_ECC_PUBLIC_VALUE_Y,
                         (void *)(peer_pub + 33), 32);
    TEE_InitValueAttribute(&attrs[2], TEE_ATTR_ECC_CURVE, curve, 0);

    TEE_DeriveKey(op, attrs, 3, derived);

    res = TEE_GetObjectBufferAttribute(derived, TEE_ATTR_SECRET_VALUE,
                                       shared, shared_len);

out:
    if (op      != TEE_HANDLE_NULL) TEE_FreeOperation(op);
    if (derived != TEE_HANDLE_NULL) TEE_FreeTransientObject(derived);
    if (priv_key!= TEE_HANDLE_NULL) TEE_CloseObject(priv_key);
    return res;
}

/*
 * CMD_TLS_KEY_OP
 *   params[0] MEMREF_INPUT  : peer public key (65-byte uncompressed EC point)
 *   params[1] MEMREF_OUTPUT : result (32-byte ECDH shared secret)
 *   params[2] VALUE_INPUT   : .a = op_type (TLS_OP_ECDH)
 */
TEE_Result cmd_tls_key_op(uint32_t param_types, TEE_Param params[4])
{
    uint32_t   op_type;
    TEE_Result res;

    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_VALUE_INPUT,
                                   TEE_PARAM_TYPE_NONE);
    if (param_types != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    op_type = params[2].value.a;

    switch (op_type) {
    case TLS_OP_ECDH:
        res = ecdh_p256(params[0].memref.buffer,
                        params[0].memref.size,
                        params[1].memref.buffer,
                        &params[1].memref.size);
        break;
    default:
        EMSG("Unsupported TLS op: %u", op_type);
        res = TEE_ERROR_NOT_SUPPORTED;
        break;
    }

    return res;
}
