#include <string.h>

#include "scrambler.h"


/* TODO: improve bit randomness */


/* ============================= SUBSTITUTE VALS */

void sub_buf (crypt_t *C, char *buf)
{
  for (int i = 0; i < BLEN; i++)
    buf[i] = C->stab[(int)buf[i]];
}

void invsub_buf (crypt_t *C, char *buf)
{
  for (int i = 0; i < BLEN; i++)
    buf[i] = C->inv_stab[(int)buf[i]];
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
  count &= 7;
  for (int i = 0; i < BLEN; i++) {
    char og = buf[i];
    buf[i] = (og << count) | (og >> (8 - count));
  }
}

void rrotbits_buf (char *buf, int count)
{
  count &= 7;
  for (int i = 0; i < BLEN; i++) {
    char og = buf[i];
    buf[i] = (og >> count) | (og << (8 - count));
  }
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
    if (i & 1) rrotbits_buf(buf, i);
    else       lrotbits_buf(buf, i);
    sub_buf(C, buf);
  }
}

void dec_buf (crypt_t *C, char *buf)
{
  for (int i = ROUNDS - 1; i >= 0; i--) {
    invsub_buf(C, buf);
    if (i & 1) lrotbits_buf(buf, i);
    else       rrotbits_buf(buf, i);
    resolve_buffer(C, buf);
    add_buf(buf);
    apply_xor(C, buf, i);
  }
}
