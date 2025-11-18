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
    // Input
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_512);
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_dilithium_2);
    size_t k1_len = 0;
    size_t alice_pk_len = 0;
    size_t bob_sk_len = 0;
    uint8_t *k1 = Read_Hex_File(argv[3], &k1_len);
    uint8_t *alice_pk = Read_Hex_File(argv[2], &alice_pk_len);
    uint8_t *bob_sk = Read_Hex_File(argv[1], &bob_sk_len);

    // Encapsulate
    uint8_t *ctb = (uint8_t*)malloc(kem->length_ciphertext);
    uint8_t *k2b = (uint8_t*)malloc(kem->length_shared_secret);
    OQS_KEM_encaps(kem, ctb, k2b, alice_pk);

    // Sign
    uint8_t *sig_buffer = (uint8_t*)malloc(OQS_SIG_dilithium_2_length_signature);
    size_t sig_len = 0;
    OQS_SIG_sign(sig, sig_buffer, &sig_len, ctb, kem->length_ciphertext, bob_sk);

    // SHA256(k1 XOR k2b)
    uint8_t *xor_buffer = (uint8_t*)malloc(kem->length_shared_secret);
    uint8_t final_key[SHA256_DIGEST_LENGTH];
    XOR_Bytes(xor_buffer, k1, k2b, kem->length_shared_secret);
    Compute_SHA256(xor_buffer, kem->length_shared_secret, final_key);

    // Output
    Write_Hex_File("bob_kyber_ciphertext.txt", ctb, kem->length_ciphertext);
    Write_Hex_File("bob_dilithium_signature.txt", sig_buffer, sig_len);
    Write_Hex_File("bob_k2.txt", k2b, kem->length_shared_secret);
    Write_Hex_File("bob_final_key.txt", final_key, SHA256_DIGEST_LENGTH);

    // The purge
    free(xor_buffer);
    free(sig_buffer);
    free(ctb);
    free(k2b);
    free(bob_sk);
    free(alice_pk);
    free(k1);
    OQS_SIG_free(sig);
    OQS_KEM_free(kem);
    return 0;
}
