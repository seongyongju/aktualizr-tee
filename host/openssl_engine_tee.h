#ifndef OPENSSL_ENGINE_TEE_H
#define OPENSSL_ENGINE_TEE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/engine.h>

/*
 * Create and register an OpenSSL ENGINE that routes ECDSA signing
 * through the Aktualizr TA in the Secure World.
 *
 * Initializing the ENGINE opens a TEE session; call ENGINE_finish()
 * when done to release it.
 */
ENGINE *create_tee_engine(void);

#ifdef __cplusplus
}
#endif

#endif /* OPENSSL_ENGINE_TEE_H */
