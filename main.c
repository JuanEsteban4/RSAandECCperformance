#include <stdio.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>

double now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

void bench_rsa(int bits) {
    printf("\n=== RSA-%d ===\n", bits);

    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);

    double t0 = now_ms();
    RSA_generate_key_ex(rsa, bits, e, NULL);
    double t1 = now_ms();
    printf("KeyGen: %.3f ms\n", t1 - t0);

    unsigned char msg[32] = {1,2,3};
    unsigned char sig[8192];
    unsigned int siglen;

    t0 = now_ms();
    RSA_sign(NID_sha256, msg, 32, sig, &siglen, rsa);
    t1 = now_ms();
    printf("Sign : %.3f ms\n", t1 - t0);

    t0 = now_ms();
    int ok = RSA_verify(NID_sha256, msg, 32, sig, siglen, rsa);
    t1 = now_ms();
    printf("Verify: %.3f ms\n", t1 - t0);

    RSA_free(rsa);
    BN_free(e);
}

void bench_ecc(int nid) {
    printf("\n=== ECC curve NID %d ===\n", nid);

    EC_KEY *ec = EC_KEY_new_by_curve_name(nid);

    double t0 = now_ms();
    EC_KEY_generate_key(ec);
    double t1 = now_ms();
    printf("KeyGen: %.3f ms\n", t1 - t0);

    unsigned char msg[32] = {1,2,3};
    unsigned char sig[256];
    unsigned int siglen;

    t0 = now_ms();
    ECDSA_sign(0, msg, 32, sig, &siglen, ec);
    t1 = now_ms();
    printf("Sign : %.3f ms\n", t1 - t0);

    t0 = now_ms();
    int ok = ECDSA_verify(0, msg, 32, sig, siglen, ec);
    t1 = now_ms();
    printf("Verify: %.3f ms\n", t1 - t0);

    EC_KEY_free(ec);
}

int main() {
    // RSA según NIST
    // bench_rsa(2048);
    // bench_rsa(3072);
    // bench_rsa(7680);

    // // ECC según NIST
    // bench_ecc(NID_X9_62_prime256v1); // P-256
    // bench_ecc(NID_secp384r1);       // P-384
    // bench_ecc(NID_secp521r1);       // P-521

    bench_rsa(2048);
    bench_ecc(NID_X9_62_prime256v1); // P-256

    return 0;
}
