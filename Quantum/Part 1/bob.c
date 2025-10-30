//
// Created by ampharos on 10/29/25.
//

#include <oqs/oqs.h>
#include <stdint.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "PQTLSfunctions.c"

int main(int argc, char *argv[])
{
    // Input
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_512);
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_dilithium_2);
    const char *alice_pk_path = argv[1];
    const char *bob_sk_path   = argv[2];
    size_t alice_pk_len = 0;
    size_t bob_sk_len = 0;
    uint8_t *alice_pk = Read_Hex_File(alice_pk_path, &alice_pk_len);
    uint8_t *bob_sk   = Read_Hex_File(bob_sk_path, &bob_sk_len);
    size_t cipher_len = 0;
    size_t sig_len = 0;
    uint8_t *cipher = Read_Hex_File("kyber_ciphertext.txt", &cipher_len);     // length == kem->length_ciphertext
    uint8_t *sig_buffer = Read_Hex_File("dilithium_signature.txt", &sig_len);

    // Verify signature over cipher
    if (OQS_SIG_verify(sig, cipher, cipher_len, sig_buffer, sig_len, alice_pk) != OQS_SUCCESS)
    {
        fprintf(stderr, "Failed signature verification");
        free(cipher);
        free(sig_buffer);
        free(alice_pk);
        free(bob_sk);
        OQS_KEM_free(kem);
        OQS_SIG_free(sig);
        return 1;
    }

    // Decapsulate using bobs kyber key
    uint8_t *ssb = (uint8_t *)malloc(kem->length_shared_secret);
    OQS_KEM_decaps(kem, ssb, cipher, bob_sk);

    // Output
    Write_Hex_File("bob_shared_secret.txt", ssb, kem->length_shared_secret);
    free(ssb);
    free(cipher);
    free(sig_buffer);
    free(alice_pk);
    free(bob_sk);
    OQS_KEM_free(kem);
    OQS_SIG_free(sig);
    return 0;
}