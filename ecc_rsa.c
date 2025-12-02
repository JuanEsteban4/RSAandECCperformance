#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#define MESSAGE "Mensaje para test :)"
#define ITER 1000
#define TESTS 5

const int security[] = {   80,  112,  128,  192,   256 };
const int RSA_bits_test[] = { 1024, 2048, 3072, 7680, 15360 };
const int ECC_bits_test[] = {  160,  224,  256,  384,   512 };

double now() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

EVP_PKEY* generate_rsa_key(int bits) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0) return NULL;
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) return NULL;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0) return NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* generate_ecc_key(const char *curve_name) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0) return NULL;
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, OBJ_sn2nid(curve_name)) <= 0) return NULL;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0) return NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

size_t sign_message(EVP_PKEY *pkey, unsigned char **sig) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pkey);
    EVP_DigestSignUpdate(ctx, MESSAGE, strlen(MESSAGE));
    size_t sig_len = 0;
    EVP_DigestSignFinal(ctx, NULL, &sig_len);
    *sig = malloc(sig_len);
    EVP_DigestSignFinal(ctx, *sig, &sig_len);
    EVP_MD_CTX_free(ctx);
    return sig_len;
}

int verify_message(EVP_PKEY *pkey, unsigned char *sig, size_t sig_len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pkey);
    EVP_DigestVerifyUpdate(ctx, MESSAGE, strlen(MESSAGE));
    int ret = EVP_DigestVerifyFinal(ctx, sig, sig_len);
    EVP_MD_CTX_free(ctx);
    return ret;
}

int compare_rsa_ecc(int bitsRSA, int bitsECC, int secLevel) {
    OpenSSL_add_all_algorithms();

    double rsa_keygen, rsa_sign, rsa_verify;
    double ecc_keygen, ecc_sign, ecc_verify;

    /* RSA */
    double t0 = now();
    EVP_PKEY *rsa = generate_rsa_key(bitsRSA);
    double t1 = now();
    rsa_keygen = t1 - t0;

    unsigned char *sig = NULL;
    size_t sig_len = 0;

    t0 = now();
    for (int i = 0; i < ITER; i++)
        sig_len = sign_message(rsa, &sig);
    t1 = now();
    rsa_sign = t1 - t0;

    t0 = now();
    for (int i = 0; i < ITER; i++)
        verify_message(rsa, sig, sig_len);
    t1 = now();
    rsa_verify = t1 - t0;

    free(sig);

    /* ECC */
    char curve_name[20];
    sprintf(curve_name, "brainpoolP%dt1", bitsECC);

    t0 = now();
    EVP_PKEY *ec = generate_ecc_key(curve_name);
    t1 = now();
    ecc_keygen = t1 - t0;

    t0 = now();
    for (int i = 0; i < ITER; i++)
        sig_len = sign_message(ec, &sig);
    t1 = now();
    ecc_sign = t1 - t0;

    t0 = now();
    for (int i = 0; i < ITER; i++)
        verify_message(ec, sig, sig_len);
    t1 = now();
    ecc_verify = t1 - t0;

    free(sig);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);

    /* CSV OUTPUT */
    char filename[64];
    sprintf(filename, "RSAvsECC_%dbits.csv", secLevel);
    FILE *fp = fopen(filename, "w");

    fprintf(fp, "Operacion,RSA (s),ECC (s)\n");
    fprintf(fp, "Keygen,%.6f,%.6f\n", rsa_keygen, ecc_keygen);
    fprintf(fp, "Firma (%d ops),%.6f,%.6f\n", ITER, rsa_sign, ecc_sign);
    fprintf(fp, "Verificacion (%d ops),%.6f,%.6f\n", ITER, rsa_verify, ecc_verify);

    fclose(fp);

    printf("\nOperacion     RSA (s)      ECC (s)\n");
    printf("Keygen       ,%.6f,  %.6f\n", rsa_keygen, ecc_keygen);
    printf("Firma        ,%.6f,  %.6f\n", rsa_sign, ecc_sign);
    printf("Verificacion ,%.6f,  %.6f\n", rsa_verify, ecc_verify);

    printf("\n -> CSV generado: %s\n", filename);
    return 0;
}

int main() {
    for(int i = 0; i < TESTS; i++)
        compare_rsa_ecc(RSA_bits_test[i], ECC_bits_test[i], security[i]);
}
