#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include "aktualizr_ta.h"

/*
 * Minimal JSON field presence check without heap allocation.
 * Scans for the literal token  "field"  in the byte buffer.
 */
static bool json_contains_field(const uint8_t *json, size_t len,
                                 const char *field)
{
    size_t flen = 0;
    while (field[flen]) flen++;

    if (len < flen + 2)
        return false;

    for (size_t i = 0; i + flen + 2 <= len; i++) {
        if (json[i] == '"' &&
            TEE_MemCompare(json + i + 1, field, flen) == 0 &&
            json[i + 1 + flen] == '"')
            return true;
    }
    return false;
}

/*
 * Extract the string value of a JSON key from  "key": "value".
 * Writes at most (*out_len - 1) bytes to out and NUL-terminates.
 * Returns true and updates *out_len on success.
 */
static bool extract_json_string(const uint8_t *json, size_t len,
                                 const char *key,
                                 uint8_t *out, size_t *out_len)
{
    size_t klen = 0;
    while (key[klen]) klen++;

    for (size_t i = 0; i + klen + 4 <= len; i++) {
        if (json[i] != '"') continue;
        if (TEE_MemCompare(json + i + 1, key, klen) != 0) continue;
        if (json[i + 1 + klen] != '"') continue;

        /* skip ": " separators */
        size_t j = i + klen + 2;
        while (j < len && (json[j] == ' ' || json[j] == ':' || json[j] == '\t'))
            j++;
        if (j >= len || json[j] != '"') continue;
        j++;  /* skip opening quote */

        size_t start = j;
        while (j < len && json[j] != '"') j++;
        if (j >= len) continue;

        size_t vlen = j - start;
        if (vlen + 1 > *out_len) return false;
        TEE_MemMove(out, json + start, vlen);
        out[vlen] = '\0';
        *out_len = vlen;
        return true;
    }
    return false;
}

/*
 * Validate that the buffer is a plausible Uptane ECU Manifest:
 *   - not empty, not too large
 *   - contains "signed" object
 *   - contains "_type" field
 *   - contains at least one of the ECU serial fields
 */
static bool validate_uptane_manifest(const uint8_t *manifest, size_t mlen)
{
    if (mlen == 0 || mlen > MAX_MANIFEST_LEN)
        return false;

    if (!json_contains_field(manifest, mlen, "signed"))
        return false;

    if (!json_contains_field(manifest, mlen, "_type"))
        return false;

    if (!json_contains_field(manifest, mlen, "ecu_serial") &&
        !json_contains_field(manifest, mlen, "primary_ecu_serial"))
        return false;

    return true;
}

/*
 * Compare the ECU serial embedded in the manifest against the value
 * stored in TEE Secure Storage.  Returns true if:
 *   - no serial was stored during provisioning (skip check), OR
 *   - both serials match exactly.
 */
static bool manifest_ecu_serial_matches(const uint8_t *manifest, size_t mlen)
{
    TEE_ObjectHandle serial_obj = TEE_HANDLE_NULL;
    uint8_t          stored[MAX_ECU_SERIAL_LEN];
    uint32_t         read_len;
    TEE_Result       res;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                   ECU_SERIAL_ID, ECU_SERIAL_ID_LEN,
                                   TEE_DATA_FLAG_ACCESS_READ, &serial_obj);
    if (res != TEE_SUCCESS)
        return true;  /* no serial stored → skip check */

    res = TEE_ReadObjectData(serial_obj, stored,
                             sizeof(stored) - 1, &read_len);
    TEE_CloseObject(serial_obj);
    if (res != TEE_SUCCESS || read_len == 0)
        return true;

    stored[read_len] = '\0';

    /* Try primary_ecu_serial first, fall back to ecu_serial */
    uint8_t manifest_serial[MAX_ECU_SERIAL_LEN];
    size_t  serial_len = sizeof(manifest_serial);

    bool found = extract_json_string(manifest, mlen, "primary_ecu_serial",
                                     manifest_serial, &serial_len);
    if (!found) {
        serial_len = sizeof(manifest_serial);
        found = extract_json_string(manifest, mlen, "ecu_serial",
                                    manifest_serial, &serial_len);
    }
    if (!found)
        return false;

    if (serial_len != read_len)
        return false;

    return TEE_MemCompare(manifest_serial, stored, read_len) == 0;
}

/*
 * CMD_SIGN_ECU_MANIFEST
 *   params[0] MEMREF_INPUT  : Uptane manifest JSON bytes
 *   params[1] MEMREF_OUTPUT : ECDSA P-256 raw signature  r(32) || s(32)
 *
 * The TA hashes the manifest internally (SHA-256) and signs with the ECU
 * private key stored in TEE Secure Storage.  Signing is rejected if:
 *   - the buffer is not a valid Uptane manifest structure, or
 *   - the ECU serial does not match the provisioned value.
 */
TEE_Result cmd_sign_ecu_manifest(uint32_t param_types, TEE_Param params[4])
{
    const uint8_t   *manifest;
    size_t           mlen;
    uint8_t          hash[32];
    size_t           hash_len = sizeof(hash);
    TEE_OperationHandle hash_op = TEE_HANDLE_NULL;
    TEE_OperationHandle sign_op = TEE_HANDLE_NULL;
    TEE_ObjectHandle    key     = TEE_HANDLE_NULL;
    TEE_Result          res;

    uint32_t exp = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                   TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                   TEE_PARAM_TYPE_NONE,
                                   TEE_PARAM_TYPE_NONE);
    if (param_types != exp)
        return TEE_ERROR_BAD_PARAMETERS;

    manifest = params[0].memref.buffer;
    mlen     = params[0].memref.size;

    if (!validate_uptane_manifest(manifest, mlen)) {
        EMSG("Manifest validation failed");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!manifest_ecu_serial_matches(manifest, mlen)) {
        EMSG("ECU serial mismatch — refusing to sign");
        return TEE_ERROR_ACCESS_DENIED;
    }

    if (params[1].memref.size < EC_P256_SIG_LEN)
        return TEE_ERROR_SHORT_BUFFER;

    /* Hash the manifest */
    res = TEE_AllocateOperation(&hash_op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_DigestDoFinal(hash_op, manifest, mlen, hash, &hash_len);
    if (res != TEE_SUCCESS) goto out;

    /* Load ECU private key */
    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                   ECU_KEY_ID, ECU_KEY_ID_LEN,
                                   TEE_DATA_FLAG_ACCESS_READ, &key);
    if (res != TEE_SUCCESS) {
        EMSG("ECU key not provisioned: 0x%x", res);
        goto out;
    }

    /* ECDSA sign */
    res = TEE_AllocateOperation(&sign_op, TEE_ALG_ECDSA_P256,
                                TEE_MODE_SIGN, 256);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_SetOperationKey(sign_op, key);
    if (res != TEE_SUCCESS) goto out;

    res = TEE_AsymmetricSignDigest(sign_op, NULL, 0,
                                   hash, hash_len,
                                   params[1].memref.buffer,
                                   &params[1].memref.size);

out:
    if (hash_op != TEE_HANDLE_NULL) TEE_FreeOperation(hash_op);
    if (sign_op != TEE_HANDLE_NULL) TEE_FreeOperation(sign_op);
    if (key     != TEE_HANDLE_NULL) TEE_CloseObject(key);
    return res;
}
