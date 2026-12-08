#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define KLEN 4096




/* ============================= DELTA ENCODING */

char diff_buf (char *buf, char last)
{
  char curr;
  for (int i = 0; i < KLEN; i++) {
    curr = buf[i];
    buf[i] = curr - last;
    last = curr;
  }
  return last;
}

char add_buf (char *buf, char last)
{
  for (int i = 0; i < KLEN; i++) {
    last = buf[i] + last;
    buf[i] = last;
  }
  return last;
}






/* ============================= INDEX SHUFFLING */


#ifndef VAL_A
#define VAL_A 1431   /* odd number   < KLEN */
#endif

#ifndef VAL_B
#define VAL_B 2684   /* any num in [0, KLEN-1] */
#endif

int idxmap[KLEN];

void gen_idxmap (void)
{
  for (int idx = 0; idx < KLEN; idx++) {
    int new_idx = (VAL_A * idx + VAL_B) % KLEN;
    idxmap[new_idx] = idx;
  }
}

void permute_buffer (char *buf)
{
  static char tmpbuf[KLEN];
  memcpy(tmpbuf, buf, KLEN);
  for (int k = 0; k < KLEN; k++)
    buf[idxmap[k]] = tmpbuf[k];
}

void resolve_buffer (char *buf)
{
  static char tmpbuf[KLEN];
  memcpy(tmpbuf, buf, KLEN);
  for (int k = 0; k < KLEN; k++)
    buf[k] = tmpbuf[idxmap[k]];
}







/* ============================= XOR RANDOM BYTES */

char rmap[KLEN];

void load_rmap (void)
{
  FILE *f = fopen("rmap.rand", "rb");
  if (!f) {
    perror("Could not open rmap.rand");
    exit(1);
  }
  if (fread(rmap, 1, KLEN, f) != KLEN) {
    perror("Could not read rmap.rand");
    exit(1);
  }
}

void apply_xor (char *buf)
{
  for (int i = 0; i < KLEN; i++)
    buf[i] ^= rmap[i];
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

#define ROUNDS 11

char enc_buf (char *buf, char last)
{
  char this_last, curr_last;
  for (int i = 0; i < ROUNDS; i++) {
    apply_xor(buf);
    curr_last = diff_buf(buf, last);
    if (i == 0) this_last = curr_last;
    permute_buffer(buf);
    if (i & 1) rrotbits_buf(buf, i);
    else       lrotbits_buf(buf, i);
  }
  return this_last;
}

char dec_buf (char *buf, char last)
{
  char this_last, curr_last;
  for (int i = ROUNDS - 1; i >= 0; i--) {
    if (i & 1) lrotbits_buf(buf, i);
    else       rrotbits_buf(buf, i);
    resolve_buffer(buf);
    curr_last = add_buf(buf, last);
    if (i == 0) this_last = curr_last;
    apply_xor(buf);
  }
  return this_last;
}







/* ============================= FILE-LEVEL ENCODE/DECODE */

char magic[8] = "SCRAMBLE"; // first 8 bytes

void encode_file (char *fname, FILE *out)
{
  char last = 0; // for cross-block avalanche

  FILE *f = fopen(fname, "rb");
  if (!f) {
    perror("fopen");
    exit(1);
  }

  // initial random bytes for metadata buffer
  char meta_buf[KLEN];
  if (getrandom(meta_buf, KLEN, 0) != KLEN) {
    perror("getrandom failed");
    exit(1);
  }

  // magic bytes, to verify successful decoding
  memcpy(meta_buf, magic, 8);

  // get size
  fseek(f, 0, SEEK_END);
  uint64_t size = ftell(f);
  fseek(f, 0, SEEK_SET);
  meta_buf[8]  =  size        & 0xff;
  meta_buf[9]  = (size >> 8)  & 0xff;
  meta_buf[10] = (size >> 16) & 0xff;
  meta_buf[11] = (size >> 24) & 0xff;
  meta_buf[12] = (size >> 32) & 0xff;
  meta_buf[13] = (size >> 40) & 0xff;
  meta_buf[14] = (size >> 48) & 0xff;
  meta_buf[15] = (size >> 56) & 0xff;

  // get file basename
  char *basename = strrchr(fname, '/');
  basename = basename ? basename + 1 : fname;
  char *c = basename;
  for (int i = 16; i < KLEN - 16; i++) {
                          // ^^^ include at least 16 random bytes
    char ch = *c++;
    meta_buf[i] = ch;
    if (ch == '\0')
      break;
    // truncate name if too long
    if (i == (KLEN - 1))
      meta_buf[i] = '\0';
  }

  fprintf(stderr, "%s (%"PRIu64" bytes)\n", basename, size);

  last = enc_buf(meta_buf, last);
  if (fwrite(meta_buf, 1, KLEN, out) != KLEN) {
    perror("fwrite");
    exit(1);
  }


  char buf[KLEN];
  while (1) {
    fread(buf, 1, KLEN, f);
    if (ferror(f)) {
      perror("fread");
      exit(1);
    }
    last = enc_buf(buf, last);
    if (fwrite(buf, 1, KLEN, out) != KLEN) {
      perror("fwrite");
      exit(1);
    }
    if (feof(f))
      break;
  }
}




void decode_file (char *fname, FILE *out)
{
  char last = 0; // for cross-block avalanche

  FILE *f = fopen(fname, "rb");
  if (!f) {
    perror("fopen");
    exit(1);
  }

  char meta_buf[KLEN];
  if (fread(meta_buf, 1, KLEN, f) != KLEN) {
    fprintf(stderr, "meta: not enough bytes\n");
    perror("fread");
    exit(1);
  }

  last = dec_buf(meta_buf, last);
  if (memcmp(meta_buf, magic, 8) != 0) {
    fprintf(stderr, "decode failed; maybe wrong keys?\n");
    exit(1);
  }

  uint64_t size = 0;
  size |=           meta_buf[8];
  size |=           meta_buf[9]  << 8;
  size |=           meta_buf[10] << 16;
  size |=           meta_buf[11] << 24;
  size |= (uint64_t)meta_buf[12] << 32;
  size |= (uint64_t)meta_buf[13] << 40;
  size |= (uint64_t)meta_buf[14] << 48;
  size |= (uint64_t)meta_buf[15] << 56;
  char *basename = meta_buf + 16;

  fprintf(stderr, "%s (%"PRIu64" bytes)\n", basename, size);


  char buf[KLEN];
  size_t pos = 0;
  while (pos < size) {
    if (fread(buf, 1, KLEN, f) != KLEN) {
      fprintf(stderr, "not enough bytes\n");
      perror("fread");
      exit(1);
    }
    // only write up to the original size
    size_t write_size = size - pos;
    if (write_size > KLEN)
      write_size = KLEN;
    last = dec_buf(buf, last);
    if (fwrite(buf, 1, write_size, out) != write_size) {
      perror("fwrite");
      exit(1);
    }
    pos += write_size;
    if (feof(f))
      break;
  }
}










int main (int argc, char **argv)
{
  if (argc < 3) {
    fprintf(stderr, "%s",
        "usage: scrambler E FILE\n"
        "       scrambler D FILE\n");
    return 1;
  }

  int is_encode = strcmp(argv[1], "E") == 0;
  int is_decode = strcmp(argv[1], "D") == 0;
  if (!is_encode && !is_decode) {
    fprintf(stderr, "scrambler: Unknown command: %s\n", argv[1]);
    return 1;
  }

  gen_idxmap();
  load_rmap();

  if (is_encode) encode_file(argv[2], stdout);
  if (is_decode) decode_file(argv[2], stdout);

  return 0;
}
