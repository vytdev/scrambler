#include <string.h>

#include "scrambler.h"


/* TODO: improve bit randomness */


/* ============================= SUBSTITUTE VALS */

void sub_buf (char *buf, char *stab)
{
  for (int i = 0; i < BLEN; i++)
    buf[i] = stab[(unsigned int)buf[i]];
}



/* ============================= DELTA ENCODING */

char diff_buf (char *buf)
{
  char curr, last = 0;
  for (int i = 0; i < BLEN; i++) {
    curr = buf[i];
    buf[i] = curr - last;
    last = curr;
  }
  return last;
}

char add_buf (char *buf)
{
  char last = 0;
  for (int i = 0; i < BLEN; i++) {
    last = buf[i] + last;
    buf[i] = last;
  }
  return last;
}



/* ============================= INDEX SHUFFLING */

void permute_buffer (crypt_t *C, char *buf)
{
  char *ftab = C->ftab;
  char tmpbuf[BLEN];
  memcpy(tmpbuf, buf, BLEN);
  for (int k = 0; k < BLEN; k++)
    buf[(int)ftab[k]] = tmpbuf[k];
}

void resolve_buffer (crypt_t *C, char *buf)
{
  char *ftab = C->ftab;
  char tmpbuf[BLEN];
  memcpy(tmpbuf, buf, BLEN);
  for (int k = 0; k < BLEN; k++)
    buf[k] = tmpbuf[(int)ftab[k]];
}



/* ============================= APPLY PER-BYTE BIT ROTATION */

void lrotbits_buf (char *buf, int count)
{
  count &= 127;
  if (count == 0)
    return;

  int bytes = count / 8;
  int bits = count % 8;

  char tmpbuf[BLEN];
  int src, next;

  for (int i = 0; i < BLEN; i++) {
    src = (i + bytes) % BLEN;
    tmpbuf[i] = buf[src];
    if (!bits)
      continue;
    next = (src + 1) % BLEN;
    tmpbuf[i] = (buf[src]  <<      bits ) |
                (buf[next] >> (8 - bits));
  }

  for (int i = 0; i < BLEN; i++)
    buf[i] = tmpbuf[i];
}



/* ============================= XOR RANDOM BYTES */

void apply_xor (crypt_t *C, char *buf, int shift)
{
  for (int i = 0; i < BLEN; i++)
    buf[i] ^= C->xtab[(i + shift * 4) % XTAB_SIZE];
}




/* ============================= ENCODE/DECODE FUNCTIONS */

void enc_buf (crypt_t *C, char *buf)
{
  for (int i = 0; i < ROUNDS; i++) {
    apply_xor(C, buf, i);
    diff_buf(buf);
    permute_buffer(C, buf);
    lrotbits_buf(buf, i);
    sub_buf(buf, C->stab);
  }
}

void dec_buf (crypt_t *C, char *buf)
{
  for (int i = ROUNDS - 1; i >= 0; i--) {
    sub_buf(buf, C->inv_stab);
    rrotbits_buf(buf, i);
    resolve_buffer(C, buf);
    add_buf(buf);
    apply_xor(C, buf, i);
  }
}
