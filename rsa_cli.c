/* RSA_CLI.C - Windows CLI utility for RSAREF
 * Based on RSAREF cryptographic toolkit from Bruce Schneier's "Applied Cryptography"
 *
 * Usage:
 *   rsa_cli generate <keybits> <pubkey_file> <privkey_file>
 *   rsa_cli encrypt <pubkey_file> <input_file> <output_file>
 *   rsa_cli decrypt <privkey_file> <input_file> <output_file>
 *   rsa_cli sign <privkey_file> <input_file> <signature_file>
 *   rsa_cli verify <pubkey_file> <input_file> <signature_file>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>
#include "global.h"
#include "rsaref.h"
#include "r_random.h"
#include "rsa.h"

#define MAX_FILE_SIZE (10 * 1024 * 1024)  /* 10MB max file size */

/* Calculate max chunk size for RSA encryption (modulus_len - 11 bytes for PKCS#1 padding) */
static int get_chunk_size(int key_bits) {
    int modulus_len = (key_bits + 7) / 8;
    return modulus_len - 11;  /* PKCS#1 padding requires 11 bytes */
}

/* Error messages */
const char* error_strings[] = {
    "Success",
    "Content encoding error",
    "Data error",
    "Digest algorithm error",
    "Encoding error",
    "Key error",
    "Key encoding error",
    "Length error",
    "Modulus length error",
    "Need random",
    "Private key error",
    "Public key error",
    "Signature error",
    "Signature encoding error",
    "Encryption algorithm error"
};

const char* get_error_string(int code) {
    if (code == 0) return "Success";
    if (code >= 0x0400 && code <= 0x040d) {
        return error_strings[code - 0x0400 + 1];
    }
    return "Unknown error";
}

/* Initialize random number generator with system entropy */
int init_random(R_RANDOM_STRUCT *randomStruct) {
    int status;
    unsigned char seed[256];
    FILE *urand;
    int i, bytes_read = 0;
    
    if (status = R_RandomInit(randomStruct))
        return status;
    
    /* Try to gather entropy from various sources */
    /* Use current time */
    time_t now = time(NULL);
    R_RandomUpdate(randomStruct, (unsigned char*)&now, sizeof(now));
    
    /* Use process ID */
    DWORD pid = GetCurrentProcessId();
    R_RandomUpdate(randomStruct, (unsigned char*)&pid, sizeof(pid));
    
    /* Use tick count */
    DWORD ticks = GetTickCount();
    R_RandomUpdate(randomStruct, (unsigned char*)&ticks, sizeof(ticks));
    
    /* Try to read from /dev/urandom equivalent (not available on Windows, but try anyway) */
    /* On Windows, we'll use more system calls for entropy */
    for (i = 0; i < 16; i++) {
        unsigned int rand_val = rand();
        R_RandomUpdate(randomStruct, (unsigned char*)&rand_val, sizeof(rand_val));
        Sleep(1);  /* Add some timing variation */
        LARGE_INTEGER perf_count;
        QueryPerformanceCounter(&perf_count);
        R_RandomUpdate(randomStruct, (unsigned char*)&perf_count, sizeof(perf_count));
    }
    
    /* Check if we have enough randomness */
    unsigned int bytes_needed;
    R_GetRandomBytesNeeded(&bytes_needed, randomStruct);
    if (bytes_needed > 0) {
        /* Generate some more entropy */
        for (i = 0; i < bytes_needed + 32; i++) {
            unsigned char byte = (unsigned char)(GetTickCount() ^ rand());
            R_RandomUpdate(randomStruct, &byte, 1);
        }
    }
    
    return 0;
}

/* Save public key to file */
int save_public_key(const char *filename, R_RSA_PUBLIC_KEY *key) {
    FILE *fp;
    fp = fopen(filename, "wb");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open file %s for writing\n", filename);
        return -1;
    }
    
    fwrite(&key->bits, sizeof(key->bits), 1, fp);
    fwrite(key->modulus, 1, MAX_RSA_MODULUS_LEN, fp);
    fwrite(key->exponent, 1, MAX_RSA_MODULUS_LEN, fp);
    
    fclose(fp);
    return 0;
}

/* Load public key from file */
int load_public_key(const char *filename, R_RSA_PUBLIC_KEY *key) {
    FILE *fp;
    fp = fopen(filename, "rb");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open file %s for reading\n", filename);
        return -1;
    }
    
    if (fread(&key->bits, sizeof(key->bits), 1, fp) != 1) {
        fprintf(stderr, "Error: Cannot read key bits\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->modulus, 1, MAX_RSA_MODULUS_LEN, fp) != MAX_RSA_MODULUS_LEN) {
        fprintf(stderr, "Error: Cannot read modulus\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->exponent, 1, MAX_RSA_MODULUS_LEN, fp) != MAX_RSA_MODULUS_LEN) {
        fprintf(stderr, "Error: Cannot read exponent\n");
        fclose(fp);
        return -1;
    }
    
    fclose(fp);
    return 0;
}

/* Save private key to file */
int save_private_key(const char *filename, R_RSA_PRIVATE_KEY *key) {
    FILE *fp;
    fp = fopen(filename, "wb");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open file %s for writing\n", filename);
        return -1;
    }
    
    fwrite(&key->bits, sizeof(key->bits), 1, fp);
    fwrite(key->modulus, 1, MAX_RSA_MODULUS_LEN, fp);
    fwrite(key->publicExponent, 1, MAX_RSA_MODULUS_LEN, fp);
    fwrite(key->exponent, 1, MAX_RSA_MODULUS_LEN, fp);
    fwrite(key->prime[0], 1, MAX_RSA_PRIME_LEN, fp);
    fwrite(key->prime[1], 1, MAX_RSA_PRIME_LEN, fp);
    fwrite(key->primeExponent[0], 1, MAX_RSA_PRIME_LEN, fp);
    fwrite(key->primeExponent[1], 1, MAX_RSA_PRIME_LEN, fp);
    fwrite(key->coefficient, 1, MAX_RSA_PRIME_LEN, fp);
    
    fclose(fp);
    return 0;
}

/* Load private key from file */
int load_private_key(const char *filename, R_RSA_PRIVATE_KEY *key) {
    FILE *fp;
    fp = fopen(filename, "rb");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open file %s for reading\n", filename);
        return -1;
    }
    
    if (fread(&key->bits, sizeof(key->bits), 1, fp) != 1) {
        fprintf(stderr, "Error: Cannot read key bits\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->modulus, 1, MAX_RSA_MODULUS_LEN, fp) != MAX_RSA_MODULUS_LEN) {
        fprintf(stderr, "Error: Cannot read modulus\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->publicExponent, 1, MAX_RSA_MODULUS_LEN, fp) != MAX_RSA_MODULUS_LEN) {
        fprintf(stderr, "Error: Cannot read public exponent\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->exponent, 1, MAX_RSA_MODULUS_LEN, fp) != MAX_RSA_MODULUS_LEN) {
        fprintf(stderr, "Error: Cannot read private exponent\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->prime[0], 1, MAX_RSA_PRIME_LEN, fp) != MAX_RSA_PRIME_LEN) {
        fprintf(stderr, "Error: Cannot read prime[0]\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->prime[1], 1, MAX_RSA_PRIME_LEN, fp) != MAX_RSA_PRIME_LEN) {
        fprintf(stderr, "Error: Cannot read prime[1]\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->primeExponent[0], 1, MAX_RSA_PRIME_LEN, fp) != MAX_RSA_PRIME_LEN) {
        fprintf(stderr, "Error: Cannot read primeExponent[0]\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->primeExponent[1], 1, MAX_RSA_PRIME_LEN, fp) != MAX_RSA_PRIME_LEN) {
        fprintf(stderr, "Error: Cannot read primeExponent[1]\n");
        fclose(fp);
        return -1;
    }
    
    if (fread(key->coefficient, 1, MAX_RSA_PRIME_LEN, fp) != MAX_RSA_PRIME_LEN) {
        fprintf(stderr, "Error: Cannot read coefficient\n");
        fclose(fp);
        return -1;
    }
    
    fclose(fp);
    return 0;
}

/* Command: generate key pair */
int cmd_generate(int argc, char *argv[]) {
    R_RSA_PUBLIC_KEY publicKey;
    R_RSA_PRIVATE_KEY privateKey;
    R_RSA_PROTO_KEY protoKey;
    R_RANDOM_STRUCT randomStruct;
    int status;
    int keyBits;
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli generate <keybits> <pubkey_file> <privkey_file>\n");
        return 1;
    }
    
    keyBits = atoi(argv[2]);
    if (keyBits < MIN_RSA_MODULUS_BITS || keyBits > MAX_RSA_MODULUS_BITS) {
        fprintf(stderr, "Error: Key size must be between %d and %d bits\n", 
                MIN_RSA_MODULUS_BITS, MAX_RSA_MODULUS_BITS);
        return 1;
    }
    
    printf("Generating %d-bit RSA key pair...\n", keyBits);
    printf("This may take a while...\n");
    
    protoKey.bits = keyBits;
    protoKey.useFermat4 = 1;  /* Use 65537 as public exponent */
    
    if (status = init_random(&randomStruct)) {
        fprintf(stderr, "Error initializing random generator: %s\n", get_error_string(status));
        return 1;
    }
    
    if (status = R_GeneratePEMKeys(&publicKey, &privateKey, &protoKey, &randomStruct)) {
        fprintf(stderr, "Error generating keys: %s\n", get_error_string(status));
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    R_RandomFinal(&randomStruct);
    
    if (save_public_key(argv[3], &publicKey)) {
        return 1;
    }
    
    if (save_private_key(argv[4], &privateKey)) {
        return 1;
    }
    
    printf("Key pair generated successfully!\n");
    printf("Public key saved to: %s\n", argv[3]);
    printf("Private key saved to: %s\n", argv[4]);
    
    return 0;
}

/* Command: encrypt file */
int cmd_encrypt(int argc, char *argv[]) {
    R_RSA_PUBLIC_KEY publicKey;
    R_RANDOM_STRUCT randomStruct;
    FILE *input_fp, *output_fp;
    unsigned char *input_data, *output_data;
    long input_size;
    unsigned int output_len;
    int status;
    unsigned int modulus_len;
    int chunks, i;
    unsigned char *chunk_in, *chunk_out;
    unsigned int chunk_out_len;
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli encrypt <pubkey_file> <input_file> <output_file>\n");
        return 1;
    }
    
    if (load_public_key(argv[2], &publicKey)) {
        return 1;
    }
    
    modulus_len = (publicKey.bits + 7) / 8;
    
    if (status = init_random(&randomStruct)) {
        fprintf(stderr, "Error initializing random generator: %s\n", get_error_string(status));
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    if (input_size > MAX_FILE_SIZE) {
        fprintf(stderr, "Error: File too large (max %d bytes)\n", MAX_FILE_SIZE);
        fclose(input_fp);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Calculate number of chunks needed */
    int chunk_size = get_chunk_size(publicKey.bits);
    chunks = (input_size + chunk_size - 1) / chunk_size;
    
    /* Allocate output buffer (each chunk becomes modulus_len bytes) */
    output_data = (unsigned char*)malloc(chunks * modulus_len + sizeof(unsigned int));
    if (!output_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        free(input_data);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    /* Write number of chunks first */
    ((unsigned int*)output_data)[0] = chunks;
    
    /* Encrypt each chunk */
    chunk_in = input_data;
    chunk_out = output_data + sizeof(unsigned int);
    
    printf("Encrypting %ld bytes in %d chunks...\n", input_size, chunks);
    
    for (i = 0; i < chunks; i++) {
        unsigned int current_chunk_size = (i == chunks - 1) ? 
            (input_size - i * chunk_size) : chunk_size;
        
        if (status = RSAPublicEncrypt(chunk_out, &chunk_out_len, 
                                      chunk_in, current_chunk_size, 
                                      &publicKey, &randomStruct)) {
            fprintf(stderr, "Error encrypting chunk %d: %s\n", i, get_error_string(status));
            free(input_data);
            free(output_data);
            R_RandomFinal(&randomStruct);
            return 1;
        }
        
        chunk_in += current_chunk_size;
        chunk_out += modulus_len;
    }
    
    /* Write output file */
    output_fp = fopen(argv[4], "wb");
    if (!output_fp) {
        fprintf(stderr, "Error: Cannot open output file %s\n", argv[4]);
        free(input_data);
        free(output_data);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fwrite(output_data, 1, chunks * modulus_len + sizeof(unsigned int), output_fp);
    fclose(output_fp);
    
    free(input_data);
    free(output_data);
    R_RandomFinal(&randomStruct);
    
    printf("File encrypted successfully!\n");
    printf("Output written to: %s\n", argv[4]);
    
    return 0;
}

/* Command: decrypt file */
int cmd_decrypt(int argc, char *argv[]) {
    R_RSA_PRIVATE_KEY privateKey;
    FILE *input_fp, *output_fp;
    unsigned char *input_data, *output_data;
    long input_size;
    int status;
    unsigned int modulus_len;
    int chunks, i;
    unsigned char *chunk_in, *chunk_out;
    unsigned int chunk_out_len;
    unsigned int total_output = 0;
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli decrypt <privkey_file> <input_file> <output_file>\n");
        return 1;
    }
    
    if (load_private_key(argv[2], &privateKey)) {
        return 1;
    }
    
    modulus_len = (privateKey.bits + 7) / 8;
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Read number of chunks */
    chunks = ((unsigned int*)input_data)[0];
    
    if (chunks * modulus_len + sizeof(unsigned int) > input_size) {
        fprintf(stderr, "Error: Invalid encrypted file format\n");
        free(input_data);
        return 1;
    }
    
    /* Allocate output buffer (estimate max size) */
    int chunk_size = get_chunk_size(privateKey.bits);
    output_data = (unsigned char*)malloc(chunks * chunk_size);
    if (!output_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        free(input_data);
        return 1;
    }
    
    /* Decrypt each chunk */
    chunk_in = input_data + sizeof(unsigned int);
    chunk_out = output_data;
    
    printf("Decrypting %d chunks...\n", chunks);
    
    for (i = 0; i < chunks; i++) {
        if (status = RSAPrivateDecrypt(chunk_out, &chunk_out_len, 
                                       chunk_in, modulus_len, 
                                       &privateKey)) {
            fprintf(stderr, "Error decrypting chunk %d: %s\n", i, get_error_string(status));
            free(input_data);
            free(output_data);
            return 1;
        }
        
        total_output += chunk_out_len;
        chunk_in += modulus_len;
        chunk_out += chunk_out_len;
    }
    
    /* Write output file */
    output_fp = fopen(argv[4], "wb");
    if (!output_fp) {
        fprintf(stderr, "Error: Cannot open output file %s\n", argv[4]);
        free(input_data);
        free(output_data);
        return 1;
    }
    
    fwrite(output_data, 1, total_output, output_fp);
    fclose(output_fp);
    
    free(input_data);
    free(output_data);
    
    printf("File decrypted successfully!\n");
    printf("Output written to: %s\n", argv[4]);
    
    return 0;
}

/* Command: sign file */
int cmd_sign(int argc, char *argv[]) {
    R_RSA_PRIVATE_KEY privateKey;
    R_SIGNATURE_CTX signatureContext;
    FILE *input_fp;
    unsigned char *input_data;
    unsigned char signature[MAX_SIGNATURE_LEN];
    unsigned int signature_len;
    long input_size;
    int status;
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli sign <privkey_file> <input_file> <signature_file>\n");
        return 1;
    }
    
    if (load_private_key(argv[2], &privateKey)) {
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    if (input_size > MAX_FILE_SIZE) {
        fprintf(stderr, "Error: File too large (max %d bytes)\n", MAX_FILE_SIZE);
        fclose(input_fp);
        return 1;
    }
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Sign the data */
    if (status = R_SignInit(&signatureContext, DA_MD5)) {
        fprintf(stderr, "Error initializing signature: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    if (status = R_SignUpdate(&signatureContext, input_data, input_size)) {
        fprintf(stderr, "Error updating signature: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    if (status = R_SignFinal(&signatureContext, signature, &signature_len, &privateKey)) {
        fprintf(stderr, "Error finalizing signature: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    /* Write signature file */
    input_fp = fopen(argv[4], "wb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open signature file %s\n", argv[4]);
        free(input_data);
        return 1;
    }
    
    fwrite(signature, 1, signature_len, input_fp);
    fclose(input_fp);
    
    free(input_data);
    
    printf("File signed successfully!\n");
    printf("Signature written to: %s\n", argv[4]);
    
    return 0;
}

/* Command: verify signature */
int cmd_verify(int argc, char *argv[]) {
    R_RSA_PUBLIC_KEY publicKey;
    R_SIGNATURE_CTX signatureContext;
    FILE *input_fp, *sig_fp;
    unsigned char *input_data, *signature_data;
    unsigned char signature[MAX_SIGNATURE_LEN];
    long input_size, sig_size;
    int status;
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli verify <pubkey_file> <input_file> <signature_file>\n");
        return 1;
    }
    
    if (load_public_key(argv[2], &publicKey)) {
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    if (input_size > MAX_FILE_SIZE) {
        fprintf(stderr, "Error: File too large (max %d bytes)\n", MAX_FILE_SIZE);
        fclose(input_fp);
        return 1;
    }
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Read signature file */
    sig_fp = fopen(argv[4], "rb");
    if (!sig_fp) {
        fprintf(stderr, "Error: Cannot open signature file %s\n", argv[4]);
        free(input_data);
        return 1;
    }
    
    fseek(sig_fp, 0, SEEK_END);
    sig_size = ftell(sig_fp);
    fseek(sig_fp, 0, SEEK_SET);
    
    if (sig_size > MAX_SIGNATURE_LEN) {
        fprintf(stderr, "Error: Signature file too large\n");
        fclose(sig_fp);
        free(input_data);
        return 1;
    }
    
    signature_data = (unsigned char*)malloc(sig_size);
    if (!signature_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(sig_fp);
        free(input_data);
        return 1;
    }
    
    fread(signature_data, 1, sig_size, sig_fp);
    fclose(sig_fp);
    
    /* Verify the signature */
    if (status = R_VerifyInit(&signatureContext, DA_MD5)) {
        fprintf(stderr, "Error initializing verification: %s\n", get_error_string(status));
        free(input_data);
        free(signature_data);
        return 1;
    }
    
    if (status = R_VerifyUpdate(&signatureContext, input_data, input_size)) {
        fprintf(stderr, "Error updating verification: %s\n", get_error_string(status));
        free(input_data);
        free(signature_data);
        return 1;
    }
    
    if (status = R_VerifyFinal(&signatureContext, signature_data, sig_size, &publicKey)) {
        fprintf(stderr, "Signature verification FAILED: %s\n", get_error_string(status));
        free(input_data);
        free(signature_data);
        return 1;
    }
    
    free(input_data);
    free(signature_data);
    
    printf("Signature verification SUCCEEDED!\n");
    
    return 0;
}

/* Command: hash file with MD2 or MD5 */
int cmd_hash(int argc, char *argv[]) {
    R_DIGEST_CTX digestContext;
    FILE *input_fp;
    unsigned char *input_data;
    unsigned char digest[16];
    unsigned int digest_len;
    long input_size;
    int status;
    int use_md5 = 1;  /* Default to MD5 */
    
    if (argc < 4) {
        fprintf(stderr, "Usage: rsa_cli hash <algorithm> <input_file> [output_file]\n");
        fprintf(stderr, "  algorithm: md2 or md5\n");
        fprintf(stderr, "  output_file: optional, if not specified, hash is printed to stdout\n");
        return 1;
    }
    
    if (strcmp(argv[2], "md2") == 0) {
        use_md5 = 0;
    } else if (strcmp(argv[2], "md5") == 0) {
        use_md5 = 1;
    } else {
        fprintf(stderr, "Error: Algorithm must be 'md2' or 'md5'\n");
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    if (input_size > MAX_FILE_SIZE) {
        fprintf(stderr, "Error: File too large (max %d bytes)\n", MAX_FILE_SIZE);
        fclose(input_fp);
        return 1;
    }
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Initialize digest */
    if (status = R_DigestInit(&digestContext, use_md5 ? DA_MD5 : DA_MD2)) {
        fprintf(stderr, "Error initializing digest: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    /* Update digest */
    if (status = R_DigestUpdate(&digestContext, input_data, input_size)) {
        fprintf(stderr, "Error updating digest: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    /* Finalize digest */
    if (status = R_DigestFinal(&digestContext, digest, &digest_len)) {
        fprintf(stderr, "Error finalizing digest: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    free(input_data);
    
    /* Output hash */
    if (argc >= 5) {
        /* Write to file */
        input_fp = fopen(argv[4], "wb");
        if (!input_fp) {
            fprintf(stderr, "Error: Cannot open output file %s\n", argv[4]);
            return 1;
        }
        fwrite(digest, 1, digest_len, input_fp);
        fclose(input_fp);
        printf("%s hash saved to: %s\n", use_md5 ? "MD5" : "MD2", argv[4]);
    } else {
        /* Print to stdout */
        unsigned int i;
        printf("%s hash of %s: ", use_md5 ? "MD5" : "MD2", argv[3]);
        for (i = 0; i < digest_len; i++) {
            printf("%02x", digest[i]);
        }
        printf("\n");
    }
    
    return 0;
}

/* Command: hybrid encrypt (RSA + DES3) */
int cmd_hybrid_encrypt(int argc, char *argv[]) {
    R_RSA_PUBLIC_KEY publicKey;
    R_ENVELOPE_CTX envelopeContext;
    R_RANDOM_STRUCT randomStruct;
    FILE *input_fp, *output_fp;
    unsigned char *input_data;
    unsigned char encryptedKey[MAX_ENCRYPTED_KEY_LEN];
    unsigned int encryptedKeyLen;
    unsigned char iv[8];
    unsigned char *output_data;
    long input_size;
    unsigned int output_len = 0;
    int status;
    unsigned int total_output = 0;
    const int BUFFER_SIZE = 8192;
    unsigned char buffer[8192];
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli hybrid-encrypt <pubkey_file> <input_file> <output_file>\n");
        return 1;
    }
    
    if (load_public_key(argv[2], &publicKey)) {
        return 1;
    }
    
    if (status = init_random(&randomStruct)) {
        fprintf(stderr, "Error initializing random generator: %s\n", get_error_string(status));
        return 1;
    }
    
    /* Initialize envelope (RSA + DES3) */
    unsigned char *encryptedKeyPtr = encryptedKey;
    R_RSA_PUBLIC_KEY *publicKeyPtr = &publicKey;
    if (status = R_SealInit(&envelopeContext, &encryptedKeyPtr, &encryptedKeyLen,
                            iv, 1, &publicKeyPtr, EA_DES_EDE3_CBC, &randomStruct)) {
        fprintf(stderr, "Error initializing hybrid encryption: %s\n", get_error_string(status));
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    if (input_size > MAX_FILE_SIZE) {
        fprintf(stderr, "Error: File too large (max %d bytes)\n", MAX_FILE_SIZE);
        fclose(input_fp);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    /* Allocate output buffer (encrypted data + encrypted key + IV + overhead) */
    output_data = (unsigned char*)malloc(input_size + 256);
    if (!output_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        free(input_data);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    unsigned char *output_ptr = output_data;
    
    /* Write encrypted key length and key */
    *((unsigned int*)output_ptr) = encryptedKeyLen;
    output_ptr += sizeof(unsigned int);
    memcpy(output_ptr, encryptedKey, encryptedKeyLen);
    output_ptr += encryptedKeyLen;
    total_output += sizeof(unsigned int) + encryptedKeyLen;
    
    /* Write IV */
    memcpy(output_ptr, iv, 8);
    output_ptr += 8;
    total_output += 8;
    
    /* Encrypt data in chunks */
    unsigned char *data_ptr = input_data;
    unsigned int remaining = input_size;
    
    printf("Hybrid encrypting %ld bytes (RSA + DES3)...\n", input_size);
    
    while (remaining > 0) {
        unsigned int chunk_size = (remaining > BUFFER_SIZE) ? BUFFER_SIZE : remaining;
        unsigned int encrypted_chunk_size;
        
        if (status = R_SealUpdate(&envelopeContext, output_ptr, &encrypted_chunk_size,
                                   data_ptr, chunk_size)) {
            fprintf(stderr, "Error encrypting chunk: %s\n", get_error_string(status));
            free(input_data);
            free(output_data);
            R_RandomFinal(&randomStruct);
            return 1;
        }
        
        output_ptr += encrypted_chunk_size;
        total_output += encrypted_chunk_size;
        data_ptr += chunk_size;
        remaining -= chunk_size;
    }
    
    /* Finalize encryption */
    unsigned int final_len;
    if (status = R_SealFinal(&envelopeContext, output_ptr, &final_len)) {
        fprintf(stderr, "Error finalizing encryption: %s\n", get_error_string(status));
        free(input_data);
        free(output_data);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    total_output += final_len;
    
    /* Write output file */
    output_fp = fopen(argv[4], "wb");
    if (!output_fp) {
        fprintf(stderr, "Error: Cannot open output file %s\n", argv[4]);
        free(input_data);
        free(output_data);
        R_RandomFinal(&randomStruct);
        return 1;
    }
    
    fwrite(output_data, 1, total_output, output_fp);
    fclose(output_fp);
    
    free(input_data);
    free(output_data);
    R_RandomFinal(&randomStruct);
    
    printf("File encrypted successfully!\n");
    printf("Output written to: %s\n", argv[4]);
    
    return 0;
}

/* Command: hybrid decrypt (RSA + DES3) */
int cmd_hybrid_decrypt(int argc, char *argv[]) {
    R_RSA_PRIVATE_KEY privateKey;
    R_ENVELOPE_CTX envelopeContext;
    FILE *input_fp, *output_fp;
    unsigned char *input_data;
    unsigned char encryptedKey[MAX_ENCRYPTED_KEY_LEN];
    unsigned int encryptedKeyLen;
    unsigned char iv[8];
    unsigned char *output_data;
    long input_size;
    int status;
    unsigned int total_output = 0;
    const int BUFFER_SIZE = 8192;
    unsigned char buffer[8192];
    
    if (argc < 5) {
        fprintf(stderr, "Usage: rsa_cli hybrid-decrypt <privkey_file> <input_file> <output_file>\n");
        return 1;
    }
    
    if (load_private_key(argv[2], &privateKey)) {
        return 1;
    }
    
    /* Read input file */
    input_fp = fopen(argv[3], "rb");
    if (!input_fp) {
        fprintf(stderr, "Error: Cannot open input file %s\n", argv[3]);
        return 1;
    }
    
    fseek(input_fp, 0, SEEK_END);
    input_size = ftell(input_fp);
    fseek(input_fp, 0, SEEK_SET);
    
    input_data = (unsigned char*)malloc(input_size);
    if (!input_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        fclose(input_fp);
        return 1;
    }
    
    fread(input_data, 1, input_size, input_fp);
    fclose(input_fp);
    
    unsigned char *input_ptr = input_data;
    
    /* Read encrypted key length and key */
    encryptedKeyLen = *((unsigned int*)input_ptr);
    input_ptr += sizeof(unsigned int);
    
    if (encryptedKeyLen > MAX_ENCRYPTED_KEY_LEN) {
        fprintf(stderr, "Error: Invalid encrypted key length\n");
        free(input_data);
        return 1;
    }
    
    memcpy(encryptedKey, input_ptr, encryptedKeyLen);
    input_ptr += encryptedKeyLen;
    
    /* Read IV */
    memcpy(iv, input_ptr, 8);
    input_ptr += 8;
    
    unsigned int encrypted_data_size = input_size - sizeof(unsigned int) - encryptedKeyLen - 8;
    
    /* Initialize envelope decryption */
    if (status = R_OpenInit(&envelopeContext, EA_DES_EDE3_CBC, encryptedKey, encryptedKeyLen,
                            iv, &privateKey)) {
        fprintf(stderr, "Error initializing hybrid decryption: %s\n", get_error_string(status));
        free(input_data);
        return 1;
    }
    
    /* Allocate output buffer */
    output_data = (unsigned char*)malloc(encrypted_data_size + 256);
    if (!output_data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        free(input_data);
        return 1;
    }
    
    unsigned char *output_ptr = output_data;
    
    /* Decrypt data in chunks */
    unsigned char *data_ptr = input_ptr;
    unsigned int remaining = encrypted_data_size;
    
    printf("Hybrid decrypting %u bytes (RSA + DES3)...\n", encrypted_data_size);
    
    while (remaining > 8) {  /* Need at least 8 bytes for a block */
        unsigned int chunk_size = (remaining > BUFFER_SIZE) ? BUFFER_SIZE : remaining;
        unsigned int decrypted_chunk_size;
        
        if (status = R_OpenUpdate(&envelopeContext, output_ptr, &decrypted_chunk_size,
                                   data_ptr, chunk_size)) {
            fprintf(stderr, "Error decrypting chunk: %s\n", get_error_string(status));
            free(input_data);
            free(output_data);
            return 1;
        }
        
        output_ptr += decrypted_chunk_size;
        total_output += decrypted_chunk_size;
        data_ptr += chunk_size;
        remaining -= chunk_size;
    }
    
    /* Finalize decryption */
    unsigned int final_len;
    if (status = R_OpenFinal(&envelopeContext, output_ptr, &final_len)) {
        fprintf(stderr, "Error finalizing decryption: %s\n", get_error_string(status));
        free(input_data);
        free(output_data);
        return 1;
    }
    
    total_output += final_len;
    
    /* Write output file */
    output_fp = fopen(argv[4], "wb");
    if (!output_fp) {
        fprintf(stderr, "Error: Cannot open output file %s\n", argv[4]);
        free(input_data);
        free(output_data);
        return 1;
    }
    
    fwrite(output_data, 1, total_output, output_fp);
    fclose(output_fp);
    
    free(input_data);
    free(output_data);
    
    printf("File decrypted successfully!\n");
    printf("Output written to: %s\n", argv[4]);
    
    return 0;
}

/* Print usage information */
void print_usage(const char *prog_name) {
    printf("RSA CLI Tool - Windows utility for RSAREF cryptographic toolkit\n");
    printf("Based on Bruce Schneier's \"Applied Cryptography\"\n\n");
    printf("Usage:\n");
    printf("  %s generate <keybits> <pubkey_file> <privkey_file>\n", prog_name);
    printf("  %s encrypt <pubkey_file> <input_file> <output_file>\n", prog_name);
    printf("  %s decrypt <privkey_file> <input_file> <output_file>\n", prog_name);
    printf("  %s sign <privkey_file> <input_file> <signature_file>\n", prog_name);
    printf("  %s verify <pubkey_file> <input_file> <signature_file>\n", prog_name);
    printf("  %s hash <algorithm> <input_file> [output_file]\n", prog_name);
    printf("  %s hybrid-encrypt <pubkey_file> <input_file> <output_file>\n", prog_name);
    printf("  %s hybrid-decrypt <privkey_file> <input_file> <output_file>\n", prog_name);
    printf("\n");
    printf("Examples:\n");
    printf("  %s generate 512 public.key private.key\n", prog_name);
    printf("  %s encrypt public.key message.txt encrypted.bin\n", prog_name);
    printf("  %s decrypt private.key encrypted.bin decrypted.txt\n", prog_name);
    printf("  %s sign private.key document.txt signature.bin\n", prog_name);
    printf("  %s verify public.key document.txt signature.bin\n", prog_name);
    printf("  %s hash md5 document.txt\n", prog_name);
    printf("  %s hybrid-encrypt public.key largefile.dat encrypted.dat\n", prog_name);
    printf("  %s hybrid-decrypt private.key encrypted.dat decrypted.dat\n", prog_name);
}

/* Main function */
int main(int argc, char *argv[]) {
    srand((unsigned int)time(NULL) ^ GetCurrentProcessId());
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    if (strcmp(argv[1], "generate") == 0) {
        return cmd_generate(argc, argv);
    } else if (strcmp(argv[1], "encrypt") == 0) {
        return cmd_encrypt(argc, argv);
    } else if (strcmp(argv[1], "decrypt") == 0) {
        return cmd_decrypt(argc, argv);
    } else if (strcmp(argv[1], "sign") == 0) {
        return cmd_sign(argc, argv);
    } else if (strcmp(argv[1], "verify") == 0) {
        return cmd_verify(argc, argv);
    } else if (strcmp(argv[1], "hash") == 0) {
        return cmd_hash(argc, argv);
    } else if (strcmp(argv[1], "hybrid-encrypt") == 0) {
        return cmd_hybrid_encrypt(argc, argv);
    } else if (strcmp(argv[1], "hybrid-decrypt") == 0) {
        return cmd_hybrid_decrypt(argc, argv);
    } else if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(argv[0]);
        return 0;
    } else {
        fprintf(stderr, "Unknown command: %s\n\n", argv[1]);
        print_usage(argv[0]);
        return 1;
    }
    
    return 0;
}

