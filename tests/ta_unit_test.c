/*
 * Host-side integration tests for the Aktualizr TA.
 * Runs against a live OP-TEE instance (QEMU or hardware).
 *
 * Build:
 *   gcc -o ta_unit_test ta_unit_test.c \
 *       ../host/tee_keystore.cc \
 *       -I.. -lteec -lstdc++ -o ta_unit_test
 *
 * Run (inside QEMU Normal World or on target):
 *   ./ta_unit_test
 */

#include <stdio.h>
#include <string.h>

#include "../host/tee_keystore.h"

static int g_pass, g_fail;

#define TEST(name)   do { printf("[TEST] %-45s", name); fflush(stdout); } while (0)
#define PASS()       do { g_pass++; printf("PASS\n"); } while (0)
#define FAIL(reason) do { g_fail++; printf("FAIL  (%s)\n", reason); } while (0)
#define ASSERT_EQ(a, b, reason) \
    do { if ((a) != (b)) { FAIL(reason); return; } } while (0)

/* ------------------------------------------------------------------ */

static void test_provision_ecu_key(void)
{
    TEST("provision ECU key with serial");
    int ret = tee_keystore_provision(TEE_KS_KEY_ECU,
                                     (const uint8_t *)"test-ecu-001", 12);
    if (ret == 0) PASS(); else FAIL("provision returned non-zero");
}

static void test_provision_tls_key(void)
{
    TEST("provision TLS key");
    int ret = tee_keystore_provision(TEE_KS_KEY_TLS, NULL, 0);
    if (ret == 0) PASS(); else FAIL("provision returned non-zero");
}

static void test_get_ecu_pubkey(void)
{
    TEST("get ECU public key (65-byte uncompressed point)");
    uint8_t pub[65];
    size_t  pub_len = sizeof(pub);
    int ret = tee_keystore_get_pubkey(TEE_KS_KEY_ECU, pub, &pub_len);
    ASSERT_EQ(ret, 0, "get_pubkey failed");
    ASSERT_EQ((int)pub_len, 65, "wrong public key length");
    ASSERT_EQ((int)pub[0], 0x04, "not an uncompressed point");
    PASS();
}

static void test_get_tls_pubkey(void)
{
    TEST("get TLS public key (65-byte uncompressed point)");
    uint8_t pub[65];
    size_t  pub_len = sizeof(pub);
    int ret = tee_keystore_get_pubkey(TEE_KS_KEY_TLS, pub, &pub_len);
    ASSERT_EQ(ret, 0, "get_pubkey failed");
    ASSERT_EQ((int)pub_len, 65, "wrong public key length");
    ASSERT_EQ((int)pub[0], 0x04, "not an uncompressed point");
    PASS();
}

static void test_sign_valid_manifest(void)
{
    TEST("sign valid Uptane manifest (matching ECU serial)");
    const char *manifest =
        "{\"signed\":{"
            "\"_type\":\"Manifest\","
            "\"ecu_serial\":\"test-ecu-001\","
            "\"installed_image\":{\"filepath\":\"/firmware.bin\"},"
            "\"timeserver_time\":\"2024-01-01T00:00:00Z\","
            "\"report_counter\":1"
        "},\"signatures\":[]}";

    uint8_t sig[64];
    size_t  sig_len = sizeof(sig);
    int ret = tee_keystore_sign_manifest(
                  (const uint8_t *)manifest, strlen(manifest),
                  sig, &sig_len);
    ASSERT_EQ(ret, 0, "sign_manifest failed");
    ASSERT_EQ((int)sig_len, 64, "signature length != 64");
    PASS();
}

static void test_sign_invalid_data(void)
{
    TEST("reject signing non-manifest data");
    const uint8_t data[] = "this is not a manifest";
    uint8_t sig[64];
    size_t  sig_len = sizeof(sig);
    int ret = tee_keystore_sign_manifest(data, sizeof(data) - 1,
                                          sig, &sig_len);
    if (ret != 0) PASS(); else FAIL("TA should have rejected non-manifest");
}

static void test_sign_missing_type(void)
{
    TEST("reject manifest missing _type field");
    const char *manifest =
        "{\"signed\":{"
            "\"ecu_serial\":\"test-ecu-001\","
            "\"installed_image\":{}"
        "},\"signatures\":[]}";

    uint8_t sig[64];
    size_t  sig_len = sizeof(sig);
    int ret = tee_keystore_sign_manifest(
                  (const uint8_t *)manifest, strlen(manifest),
                  sig, &sig_len);
    if (ret != 0) PASS(); else FAIL("TA should have rejected manifest without _type");
}

static void test_sign_wrong_ecu_serial(void)
{
    TEST("reject manifest with wrong ECU serial");
    const char *manifest =
        "{\"signed\":{"
            "\"_type\":\"Manifest\","
            "\"ecu_serial\":\"attacker-ecu-999\","
            "\"installed_image\":{}"
        "},\"signatures\":[]}";

    uint8_t sig[64];
    size_t  sig_len = sizeof(sig);
    int ret = tee_keystore_sign_manifest(
                  (const uint8_t *)manifest, strlen(manifest),
                  sig, &sig_len);
    if (ret != 0) PASS(); else FAIL("TA should have rejected wrong ECU serial");
}

static void test_tls_ecdh(void)
{
    TEST("ECDH with TLS key (self-ECDH sanity check)");

    /* Use our own TLS public key as the peer key — not a realistic TLS
     * handshake, but confirms the ECDH code path works end-to-end. */
    uint8_t peer_pub[65];
    size_t  peer_pub_len = sizeof(peer_pub);
    int ret = tee_keystore_get_pubkey(TEE_KS_KEY_TLS, peer_pub, &peer_pub_len);
    ASSERT_EQ(ret, 0, "get TLS pubkey failed");

    uint8_t shared[32];
    size_t  shared_len = sizeof(shared);
    ret = tee_keystore_ecdh(peer_pub, peer_pub_len, shared, &shared_len);
    ASSERT_EQ(ret, 0, "ECDH failed");
    ASSERT_EQ((int)shared_len, 32, "shared secret length != 32");
    PASS();
}

/* ------------------------------------------------------------------ */

int main(void)
{
    printf("=== Aktualizr TA unit tests ===\n\n");

    if (tee_keystore_init() != 0) {
        fprintf(stderr, "ERROR: failed to open TEE session\n");
        return 1;
    }

    /* Provisioning must run first */
    test_provision_ecu_key();
    test_provision_tls_key();

    /* Public key retrieval */
    test_get_ecu_pubkey();
    test_get_tls_pubkey();

    /* Manifest signing */
    test_sign_valid_manifest();
    test_sign_invalid_data();
    test_sign_missing_type();
    test_sign_wrong_ecu_serial();

    /* TLS key operation */
    test_tls_ecdh();

    tee_keystore_cleanup();

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
