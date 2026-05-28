/*
 * OpenSSL ENGINE adapter for the Aktualizr TEE keystore.
 *
 * Registers a custom EC_KEY_METHOD so that OpenSSL routes ECDSA signing
 * through the TA instead of using the in-memory private key.  The TLS
 * stack (OpenSSL) continues to run in the Normal World; only the private
 * key operation is delegated to the Secure World.
 *
 * Target: OpenSSL 1.1.x (ENGINE + EC_KEY_METHOD API).
 * For OpenSSL 3.x, migrate to the PROVIDER interface.
 */

#include "openssl_engine_tee.h"
#include "tee_keystore.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/engine.h>
#include <openssl/evp.h>

static const char ENGINE_ID[]   = "tee_aktualizr";
static const char ENGINE_NAME[] = "ARM TrustZone TEE Engine (Aktualizr)";

static EC_KEY_METHOD *g_ec_method;

/* ------------------------------------------------------------------ */
/* ECDSA callbacks                                                      */
/* ------------------------------------------------------------------ */

/*
 * sign() callback: dgst is already SHA-256 hashed by OpenSSL.
 * We forward it to the TA and convert the raw r||s output to DER.
 */
static int tee_ecdsa_sign(int          type __attribute__((unused)),
                           const unsigned char *dgst,
                           int                  dgst_len,
                           unsigned char       *sig_buf,
                           unsigned int        *sig_len,
                           const BIGNUM        *kinv __attribute__((unused)),
                           const BIGNUM        *r    __attribute__((unused)),
                           EC_KEY              *eckey __attribute__((unused)))
{
    uint8_t  raw[64];
    size_t   raw_len = sizeof(raw);
    BIGNUM  *bn_r = NULL, *bn_s = NULL;
    ECDSA_SIG *ecdsa_sig = NULL;
    unsigned char *p = sig_buf;
    int ret = -1;

    if (tee_keystore_sign_manifest(dgst, (size_t)dgst_len,
                                   raw, &raw_len) != 0)
        return -1;

    if (raw_len != 64)
        return -1;

    bn_r = BN_bin2bn(raw,      32, NULL);
    bn_s = BN_bin2bn(raw + 32, 32, NULL);
    if (!bn_r || !bn_s)
        goto out;

    ecdsa_sig = ECDSA_SIG_new();
    if (!ecdsa_sig)
        goto out;

    /* ECDSA_SIG_set0 takes ownership of bn_r and bn_s */
    if (ECDSA_SIG_set0(ecdsa_sig, bn_r, bn_s) != 1) {
        ECDSA_SIG_free(ecdsa_sig);
        ecdsa_sig = NULL;
        goto out;
    }
    bn_r = bn_s = NULL;

    int der_len = i2d_ECDSA_SIG(ecdsa_sig, &p);
    if (der_len > 0) {
        *sig_len = (unsigned int)der_len;
        ret = 1;
    }
    ECDSA_SIG_free(ecdsa_sig);
    return ret;

out:
    BN_free(bn_r);
    BN_free(bn_s);
    return -1;
}

static int tee_ecdsa_sign_setup(EC_KEY *eckey __attribute__((unused)),
                                  BN_CTX *ctx   __attribute__((unused)),
                                  BIGNUM **kinvp __attribute__((unused)),
                                  BIGNUM **rp    __attribute__((unused)))
{
    return 1;
}

/*
 * sign_sig() callback: alternative path returning ECDSA_SIG* directly.
 * OpenSSL may call either sign() or sign_sig(); implement both for safety.
 */
static ECDSA_SIG *tee_ecdsa_sign_sig(const unsigned char *dgst,
                                      int                  dgst_len,
                                      const BIGNUM        *kinv __attribute__((unused)),
                                      const BIGNUM        *rp   __attribute__((unused)),
                                      EC_KEY              *eckey __attribute__((unused)))
{
    uint8_t    raw[64];
    size_t     raw_len = sizeof(raw);
    BIGNUM    *bn_r = NULL, *bn_s = NULL;
    ECDSA_SIG *sig  = NULL;

    if (tee_keystore_sign_manifest(dgst, (size_t)dgst_len,
                                   raw, &raw_len) != 0)
        return NULL;

    if (raw_len != 64)
        return NULL;

    bn_r = BN_bin2bn(raw,      32, NULL);
    bn_s = BN_bin2bn(raw + 32, 32, NULL);
    if (!bn_r || !bn_s)
        goto err;

    sig = ECDSA_SIG_new();
    if (!sig)
        goto err;

    if (ECDSA_SIG_set0(sig, bn_r, bn_s) != 1) {
        ECDSA_SIG_free(sig);
        sig = NULL;
        goto err;
    }
    return sig;

err:
    BN_free(bn_r);
    BN_free(bn_s);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* ENGINE lifecycle                                                     */
/* ------------------------------------------------------------------ */

static int tee_engine_init(ENGINE *e __attribute__((unused)))
{
    return (tee_keystore_init() == 0) ? 1 : 0;
}

static int tee_engine_finish(ENGINE *e __attribute__((unused)))
{
    tee_keystore_cleanup();
    return 1;
}

static int tee_engine_destroy(ENGINE *e __attribute__((unused)))
{
    if (g_ec_method) {
        EC_KEY_METHOD_free(g_ec_method);
        g_ec_method = NULL;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Public: create and register the ENGINE                              */
/* ------------------------------------------------------------------ */

ENGINE *create_tee_engine(void)
{
    ENGINE *e = ENGINE_new();
    if (!e)
        return NULL;

    if (!ENGINE_set_id(e, ENGINE_ID)                              ||
        !ENGINE_set_name(e, ENGINE_NAME)                          ||
        !ENGINE_set_init_function(e,    tee_engine_init)          ||
        !ENGINE_set_finish_function(e,  tee_engine_finish)        ||
        !ENGINE_set_destroy_function(e, tee_engine_destroy)) {
        ENGINE_free(e);
        return NULL;
    }

    /* Build EC_KEY_METHOD wrapping the default and overriding sign ops */
    g_ec_method = EC_KEY_METHOD_new(EC_KEY_OpenSSL());
    if (!g_ec_method) {
        ENGINE_free(e);
        return NULL;
    }

    EC_KEY_METHOD_set_sign(g_ec_method,
                           tee_ecdsa_sign,
                           tee_ecdsa_sign_setup,
                           tee_ecdsa_sign_sig);

    if (!ENGINE_set_EC(e, g_ec_method)) {
        EC_KEY_METHOD_free(g_ec_method);
        g_ec_method = NULL;
        ENGINE_free(e);
        return NULL;
    }

    ENGINE_add(e);
    ENGINE_free(e);  /* ENGINE_add increments refcount; release our handle */
    return ENGINE_by_id(ENGINE_ID);
}
