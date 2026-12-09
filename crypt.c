#include <string.h>

#include "scrambler.h"



/* ============================= DELTA ENCODING */

char diff_buf (char *buf)
{
  char curr, last = 0;
  for (int i = 0; i < KLEN; i++) {
    curr = buf[i];
    buf[i] = curr - last;
    last = curr;
  }
  return last;
}

char add_buf (char *buf)
{
  char last = 0;
  for (int i = 0; i < KLEN; i++) {
    last = buf[i] + last;
    buf[i] = last;
  }
  return last;
}



/* ============================= INDEX SHUFFLING */

void gen_idxmap (char *idxmap, int a, int b)
{
  for (int idx = 0; idx < KLEN; idx++) {
    int new_idx = (a * idx + b) % KLEN;
    idxmap[new_idx] = idx;
  }
}

void permute_buffer (crypt_t *C, char *buf)
{
  char *idxmap = C->idxmap;
  static char tmpbuf[KLEN];
  memcpy(tmpbuf, buf, KLEN);
  for (int k = 0; k < KLEN; k++)
    buf[(int)idxmap[k]] = tmpbuf[k];
}

void resolve_buffer (crypt_t *C, char *buf)
{
  char *idxmap = C->idxmap;
  static char tmpbuf[KLEN];
  memcpy(tmpbuf, buf, KLEN);
  for (int k = 0; k < KLEN; k++)
    buf[k] = tmpbuf[(int)idxmap[k]];
}



/* ============================= XOR RANDOM BYTES */

void load_key (crypt_t *C, char *key)
{
  // TODO: improve this
  memcpy(C->key, key, KEYSIZE);
}

void apply_key (crypt_t *C, char *buf, int shift)
{
  for (int i = 0; i < KLEN; i++)
    buf[i] ^= C->key[(i + shift * 4) % KEYSIZE];
}



/* ============================= APPLY PER-BYTE BIT ROTATION */

void lrotbits_buf (char *buf, int count)
{
  count &= 7;
  for (int i = 0; i < KLEN; i++) {
    char og = buf[i];
    buf[i] = (og << count) | (og >> (8 - count));
  }
}

void rrotbits_buf (char *buf, int count)
{
  count &= 7;
  for (int i = 0; i < KLEN; i++) {
    char og = buf[i];
    buf[i] = (og >> count) | (og << (8 - count));
  }
}



/* ============================= ENCODE/DECODE FUNCTIONS */

void enc_buf (crypt_t *C, char *buf)
{
  for (int i = 0; i < ROUNDS; i++) {
    apply_key(C, buf, i);
    diff_buf(buf);
    permute_buffer(C, buf);
    if (i & 1) rrotbits_buf(buf, i);
    else       lrotbits_buf(buf, i);
  }
}

void dec_buf (crypt_t *C, char *buf)
{
  for (int i = ROUNDS - 1; i >= 0; i--) {
    if (i & 1) lrotbits_buf(buf, i);
    else       rrotbits_buf(buf, i);
    resolve_buffer(C, buf);
    add_buf(buf);
    apply_key(C, buf, i);
  }
}
