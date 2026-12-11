#include "../../scrambler.h"
#include <string.h>
#include <stdint.h>

#define BITS (BLEN * 8)
#define PLAINTEXTS 1000
#define SAMPLES (PLAINTEXTS * BITS)


uint8_t hamming_dist (char *a, char *b)
{
  uint8_t dist = 0;
  for (int i = 0; i < BLEN; i++) {
    char val = a[i] ^ b[i];
    for (int j = 0; j < 8; j++)
      dist += (val >> j) & 1;
  }
  return dist;
}


uint8_t flip_one_bit (crypt_t *C, char *orig_cipher, char *plain, int bit)
{
  char copy[BLEN];
  memcpy(copy, plain, BLEN);
  copy[bit / 8] ^= 1 << (bit % 8);
  enc_buf(C, copy);
  return hamming_dist(orig_cipher, copy);
}


void sample_one_plaintext (crypt_t *C, uint8_t *samples)
{
  char plain[BLEN];
  char cipher[BLEN];

  gen_random_vals(plain, BLEN);
  memcpy(cipher, plain, BLEN);
  enc_buf(C, cipher);

  for (int i = 0; i < BITS; i++)
    samples[i] = flip_one_bit(C, cipher, plain, i);
}



static uint8_t samplebuf[SAMPLES];
static char keybuf[KEYSIZE];
static crypt_t C;


int main (int argc, char **argv)
{
  FILE *out = fopen("hmdist_samples.bin", "wb");
  if (!out) {
    perror("fopen");
    return 1;
  }

  gen_key(keybuf);
  load_key(&C, keybuf);
  for (int i = 0; i < PLAINTEXTS; i++)
    sample_one_plaintext(&C, samplebuf + i * BITS);

  fwrite(samplebuf, 1, SAMPLES, out);
  fclose(out);
  return 0;
}
