#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <unistd.h>
#include <fcntl.h>
#endif

#include "params.h"
#include "utils.h"
#include "rand.h"
#include "pbkdf2.h"

// Get Random Bytes (Main Entroy Source)
static int get_random_bytes(void *buf, size_t len) {
#ifdef _WIN32
    HCRYPTPROV hProvider = 0;
    if (!CryptAcquireContext(&hProvider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return -1;
    }
    if (!CryptGenRandom(hProvider, (DWORD)len, (BYTE*)buf)) {
        CryptReleaseContext(hProvider, 0);
        return -1;
    }
    CryptReleaseContext(hProvider, 0);
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd == -1) return -1;
    ssize_t result = read(fd, buf, len);
    close(fd);
    if (result != len) return -1;
#endif
    return 0;
}
int secure_random(void* buf, size_t len) {
    if (len == 0) return 0;

    unsigned char entropy_pool[ENTROPY_POOL_SIZE_SLOTH];
    unsigned char hmac_key[HMAC_WHIRLPOOL_KEY_SIZE_SLOTH];

    // Collect Entroy fro System: HMAC key + Buffer
    if (get_random_bytes(hmac_key, HMAC_WHIRLPOOL_KEY_SIZE_SLOTH) != 0) return -1;
    if (get_random_bytes(entropy_pool, ENTROPY_POOL_SIZE_SLOTH) != 0) return -1;

    size_t generated = 0;
    uint64_t counter = 0;
    unsigned char round_input[ENTROPY_POOL_SIZE_SLOTH + sizeof(counter)];
    unsigned char round_output[OUTPUT_SIZE_SLOTH];

    while (generated < len) {
        // Make: entropy_pool || counter
        memcpy(round_input, entropy_pool, ENTROPY_POOL_SIZE_SLOTH);
        memcpy(round_input + ENTROPY_POOL_SIZE_SLOTH, &counter, sizeof(counter));

        HMAC_Whirlpool(hmac_key, HMAC_WHIRLPOOL_KEY_SIZE_SLOTH, round_input,
            sizeof(round_input), round_output);

        size_t to_copy = (len - generated < OUTPUT_SIZE_SLOTH) ? (len - generated) : OUTPUT_SIZE_SLOTH;
        memcpy((unsigned char*)buf + generated, round_output, to_copy);

        generated += to_copy;
        counter++;
    }

    // Zero Memmory
    secure_memzero_sloth(entropy_pool, sizeof(entropy_pool));
    secure_memzero_sloth(hmac_key, sizeof(hmac_key));
    secure_memzero_sloth(round_input, sizeof(round_input));
    secure_memzero_sloth(round_output, sizeof(round_output));

    return 0;
}