#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "scrambler.h"



void gen_initvec (char *buf)
{
  if (getrandom(buf, KLEN, 0) != KLEN) {
    perror("getrandom failed");
    exit(1);
  }
}

/* encrypt if there's available; returns how much is processed */
size_t enc_blocks (crypt_t *C, char *buf, char *out, size_t size)
{
  char *last_cipher = C->last_cipher;
  size -= size % KLEN;   /* make sure size is a multiple of KLEN */
  size_t pos = 0;
  while (pos < size) {
    for (int i = 0; i < KLEN; i++)
      out[pos + i] = last_cipher[i] ^ buf[pos + i];
    enc_buf(C, out + pos);
    memcpy(last_cipher, out + pos, KLEN);
    pos += KLEN;
  }
  return pos;
}

/* decrypt if there's available; returns how much is processed */
size_t dec_blocks (crypt_t *C, char *buf, char *out, size_t size)
{
  char *last_cipher = C->last_cipher;
  size -= size % KLEN;
  size_t pos = 0;
  while (pos < size) {
    memcpy(out + pos, buf + pos, KLEN);
    dec_buf(C, out + pos);
    for (int i = 0; i < KLEN; i++)
      out[pos + i] ^= last_cipher[i];
    memcpy(last_cipher, buf + pos, KLEN);
    pos += KLEN;
  }
  return pos;
}
