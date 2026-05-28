#ifndef TEE_KEYSTORE_H
#define TEE_KEYSTORE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/* Key types */
#define TEE_KS_KEY_ECU  0
#define TEE_KS_KEY_TLS  1

/* TLS op types */
#define TEE_KS_TLS_ECDH 0

/*
 * Initialize the TEE context and open a session to the Aktualizr TA.
 * Must be called before any other tee_keystore_* function.
 * Returns 0 on success, -1 on failure.
 */
int tee_keystore_init(void);

/*
 * Close the session and release the TEE context.
 */
void tee_keystore_cleanup(void);

/*
 * Generate a fresh ECDSA P-256 key pair inside the TA and store it in
 * TEE Secure Storage.  For key_type == TEE_KS_KEY_ECU the ECU serial is
 * also stored (may be NULL / 0 to skip).
 * Returns 0 on success.
 */
int tee_keystore_provision(uint32_t key_type,
                            const uint8_t *ecu_serial, size_t serial_len);

/*
 * Retrieve the public key as an uncompressed EC point:
 *   0x04 || x(32) || y(32)   (65 bytes for P-256)
 * *out_len must be >= 65 on entry; set to actual size on return.
 * Returns 0 on success.
 */
int tee_keystore_get_pubkey(uint32_t key_type,
                             uint8_t *out, size_t *out_len);

/*
 * Sign a Uptane ECU manifest.  The TA validates the manifest structure
 * and ECU serial before signing.
 * Output is a raw ECDSA P-256 signature: r(32) || s(32) (64 bytes).
 * *sig_len must be >= 64 on entry; set to actual size on return.
 * Returns 0 on success.
 */
int tee_keystore_sign_manifest(const uint8_t *manifest, size_t mlen,
                                uint8_t *sig, size_t *sig_len);

/*
 * Perform ECDH P-256 key agreement with the TLS private key.
 *   peer_pub : 65-byte uncompressed EC point (0x04 || x || y)
 *   shared   : 32-byte output buffer (x-coordinate of result point)
 * Returns 0 on success.
 */
int tee_keystore_ecdh(const uint8_t *peer_pub, size_t peer_pub_len,
                       uint8_t *shared, size_t *shared_len);

#ifdef __cplusplus
}
#endif

#endif /* TEE_KEYSTORE_H */
