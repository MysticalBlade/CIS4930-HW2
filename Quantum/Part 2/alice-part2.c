//
// Created by ampharos
//

#include <stdint.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "PQTLSfunctions.c"

int main(int argc, char *argv[])
{


    // Inputs
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_512);
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_dilithium_2);
    size_t bob_pk_len = 0;
    size_t alice_sk_len = 0;
    size_t sig_len = 0;
    size_t ct_len = 0;
    size_t k1_len = 0;
    uint8_t *bob_pk = Read_Hex_File(argv[1], &bob_pk_len);
    uint8_t *alice_sk = Read_Hex_File(argv[2], &alice_sk_len);
    uint8_t *sig_buffer = Read_Hex_File(argv[3], &sig_len);
    uint8_t *ctb = Read_Hex_File(argv[4], &ct_len);
    uint8_t *k1 = Read_Hex_File(argv[5], &k1_len);

    // Verify Bob's signature on CTB — MUST abort on failure (non-zero exit)
    if (OQS_SIG_verify(sig, ctb, ct_len, sig_buffer, sig_len, bob_pk) != OQS_SUCCESS) {
        // minimal cleanup consistent with your style
        free(bob_pk);
        free(alice_sk);
        free(sig_buffer);
        free(ctb);
        free(k1);
        OQS_SIG_free(sig);
        OQS_KEM_free(kem);
        return 1;
    }

    // Decapsulate
    uint8_t *k2a = (uint8_t*)malloc(kem->length_shared_secret);
    OQS_KEM_decaps(kem, k2a, ctb, alice_sk);

    // Output for k2a
    Write_Hex_File("alice_k2.txt", k2a, kem->length_shared_secret);

    // SHA256( K1 XOR K2A )
    uint8_t *xor_buffer = (uint8_t*)malloc(kem->length_shared_secret);
    uint8_t final_key[SHA256_DIGEST_LENGTH];
    XOR_Bytes(xor_buffer, k1, k2a, kem->length_shared_secret);
    Compute_SHA256(xor_buffer, kem->length_shared_secret, final_key);

    // Output
    Write_Hex_File("alice_final_key.txt", final_key, SHA256_DIGEST_LENGTH);

    // The purge
    free(xor_buffer);
    free(k2a);
    free(bob_pk);
    free(alice_sk);
    free(sig_buffer);
    free(ctb);
    free(k1);
    OQS_SIG_free(sig);
    OQS_KEM_free(kem);
    return 0;
}