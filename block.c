#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "scrambler.h"



void gen_initvec (char *buf)
{
#ifdef DISABLE_IV
  memset(buf, 0, BLEN);
#else
  if (getrandom(buf, BLEN, 0) != BLEN) {
    perror("getrandom failed");
    exit(1);
  }
#endif
}

/* encrypt if there's available; returns how much is processed */
size_t enc_blocks (crypt_t *C, char *buf, char *out, size_t size)
{
  char *last_cipher = C->last_cipher;
  size -= size % BLEN;   /* make sure size is a multiple of BLEN */

  size_t pos = 0;
  while (pos < size) {
    memcpy(out + pos, buf + pos, BLEN);
#ifndef DISABLE_CBC
    for (int i = 0; i < BLEN; i++)
      out[pos + i] ^= last_cipher[i];
#endif
    enc_buf(C, out + pos);
    memcpy(last_cipher, out + pos, BLEN);
    pos += BLEN;
  }

  return pos;
}

/* decrypt if there's available; returns how much is processed */
size_t dec_blocks (crypt_t *C, char *buf, char *out, size_t size)
{
  char *last_cipher = C->last_cipher;
  size -= size % BLEN;

  size_t pos = 0;
  while (pos < size) {
    memcpy(out + pos, buf + pos, BLEN);
    dec_buf(C, out + pos);
#ifndef DISABLE_CBC
    for (int i = 0; i < BLEN; i++)
      out[pos + i] ^= last_cipher[i];
#endif
    memcpy(last_cipher, buf + pos, BLEN);
    pos += BLEN;
  }

  return pos;
}
