//
// Created by ampharos
//


#include <oqs/oqs.h>
#include <stdint.h>
#include <uchar.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "PQTLSfunctions.c"

int main(int argc, char* argv[] )
{
    // Input
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_512);
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_dilithium_2);
    const char *bob_pk_path = argv[1];
    const char *alice_sk_path = argv[2];
    size_t alice_sk_len = 0;
    size_t bob_pk_len = 0;
    uint8_t *alice_sk = Read_Hex_File(alice_sk_path, &alice_sk_len);
    uint8_t *bob_pk = Read_Hex_File(bob_pk_path, &bob_pk_len);

    // Encapsulate
    uint8_t *cipher = (uint8_t*)malloc(kem->length_ciphertext);
    uint8_t *ssa = (uint8_t*)malloc(kem->length_shared_secret);
    OQS_KEM_encaps(kem, cipher, ssa, bob_pk);

    // Sign with dilithium
    uint8_t *sig_buffer = (uint8_t*)malloc(sig->length_signature);
    size_t sig_len = 0;
    OQS_SIG_sign(sig, sig_buffer, &sig_len, cipher, kem->length_ciphertext, alice_sk);

    // Output as uppercase hex
    Write_Hex_File("kyber_ciphertext.txt", cipher, kem->length_ciphertext);
    Write_Hex_File("dilithium_signature.txt", sig_buffer, sig_len);
    Write_Hex_File("alice_shared_secret.txt", ssa, kem->length_shared_secret);

    free(cipher);
    free(sig_buffer);
    free(alice_sk);
    free(bob_pk);
    free(ssa);
    OQS_KEM_free(kem);
    OQS_SIG_free(sig);
    return 0;
}
