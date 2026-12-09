#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#ifndef KLEN
#define KLEN 16
#endif

#ifndef BUFFSIZE
#define BUFFSIZE 16384
#endif




/* ============================= DELTA ENCODING */

void diff_buf (char *buf)
{
  char curr, last = 0;
  for (int i = 0; i < KLEN; i++) {
    curr = buf[i];
    buf[i] = curr - last;
    last = curr;
  }
}

void add_buf (char *buf)
{
  char last = 0;
  for (int i = 0; i < KLEN; i++) {
    last = buf[i] + last;
    buf[i] = last;
  }
}






/* ============================= INDEX SHUFFLING */


#ifndef VAL_A
#define VAL_A 9   /* coprime of KLEN (or odd num if KLEN is a power of 2) */
#endif

#ifndef VAL_B
#define VAL_B 11   /* any num in [0, KLEN) */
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

#ifndef ROUNDS
#define ROUNDS 15
#endif

void enc_buf (char *buf)
{
  for (int i = 0; i < ROUNDS; i++) {
    apply_xor(buf);
    diff_buf(buf);
    permute_buffer(buf);
    if (i & 1) rrotbits_buf(buf, i);
    else       lrotbits_buf(buf, i);
  }
}

void dec_buf (char *buf)
{
  for (int i = ROUNDS - 1; i >= 0; i--) {
    if (i & 1) lrotbits_buf(buf, i);
    else       rrotbits_buf(buf, i);
    resolve_buffer(buf);
    add_buf(buf);
    apply_xor(buf);
  }
}






/* ============================= CBC-LIKE THINGY */

void gen_initvec (char *buf)
{
  if (getrandom(buf, KLEN, 0) != KLEN) {
    perror("getrandom failed");
    exit(1);
  }
}

/* encrypt if there's available; returns how much is processed */
size_t enc_block (char *buf, char *out, size_t size, char *last_cipher)
{
  size -= size % KLEN;   /* make sure size is a multiple of KLEN */
  size_t pos = 0;
  while (pos < size) {
    for (int i = 0; i < KLEN; i++)
      out[pos + i] = last_cipher[i] ^ buf[pos + i];
    enc_buf(out + pos);
    memcpy(last_cipher, out + pos, KLEN);
    pos += KLEN;
  }
  return pos;
}

/* decrypt if there's available; returns how much is processed */
size_t dec_block (char *buf, char *out, size_t size, char *last_cipher)
{
  size -= size % KLEN;
  size_t pos = 0;
  while (pos < size) {
    memcpy(out + pos, buf + pos, KLEN);
    dec_buf(out + pos);
    for (int i = 0; i < KLEN; i++)
      out[pos + i] ^= last_cipher[i];
    memcpy(last_cipher, buf + pos, KLEN);
    pos += KLEN;
  }
  return pos;
}












/* ============================= METADATA */

char magic[8] = "SCRAMBLE"; // first 8 bytes


size_t copy_meta (char *meta_buf, size_t size, char *name)
{
  memcpy(meta_buf, magic, 8);
  meta_buf[8]  =  size        & 0xff;
  meta_buf[9]  = (size >> 8)  & 0xff;
  meta_buf[10] = (size >> 16) & 0xff;
  meta_buf[11] = (size >> 24) & 0xff;
  meta_buf[12] = (size >> 32) & 0xff;
  meta_buf[13] = (size >> 40) & 0xff;
  meta_buf[14] = (size >> 48) & 0xff;
  meta_buf[15] = (size >> 56) & 0xff;
  // write name
  char *c = name;
  size_t i;
  for (i = 16; i < BUFFSIZE; i++) {
    char ch = *c++;
    meta_buf[i] = ch;
    if (ch == '\0') {
      i++;
      break;
    }
    // truncate name if too long
    if (i == (BUFFSIZE - 1))
      meta_buf[i] = '\0';
  }
  fprintf(stderr, "%s (%"PRIu64" bytes)\n", name, size);
  return i;
}

size_t read_meta (char *meta_buf, size_t *size_v, char **name_v)
{
  if (memcmp(meta_buf, magic, 8) != 0) {
    fprintf(stderr, "decrypt failed; maybe wrong keys?\n");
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
  char *name = meta_buf + 16;
  // copy to pointers
  if (size_v) *size_v = size;
  if (name_v) *name_v = name;
  fprintf(stderr, "%s (%"PRIu64" bytes)\n", name, size);
  size_t meta_size = 16 + strlen(name) + 1;
  return meta_size;
}









/* ============================= FILE-LEVEL HANDLING */

#define aligndx(val, bound) \
    (((val) + ((bound) - ((val) % (bound))) % (bound)))


/* write to f, from buffer; error on incomplete write */
static inline size_t dumpbuf (char *buf, size_t size, FILE *f)
{
  size_t got = fwrite(buf, 1, size, f);
  if (ferror(f) || got != size) {
    perror("fwrite");
    exit(1);
  }
  return got;
}

/* read into buffer */
static inline size_t readbuf (char *buf, size_t size, FILE *f,
                            int require_exact)
{
  size_t got = fread(buf, 1, size, f);
  if (ferror(f)) {
    perror("fread");
    exit(1);
  }
  if (require_exact && got != size) {
    fprintf(stderr, "readbuf: insufficient bytes\n");
    exit(1);
  }
  return got;
}




void encode_file (char *fname, FILE *out)
{
  FILE *f = fopen(fname, "rb");
  if (!f) {
    perror("fopen");
    exit(1);
  }

  char plain[BUFFSIZE];
  char cipher[BUFFSIZE];
  size_t pending;

  /* metadata */
  fseek(f, 0, SEEK_END);
  size_t size = ftell(f);
  fseek(f, 0, SEEK_SET);
  char *basename = strrchr(fname, '/');
  basename = basename ? basename + 1 : fname;
  pending = copy_meta(plain, size, basename);

  /* prev ciphertext; initialized as random bytes */
  char last[KLEN];
  gen_initvec(last);
  dumpbuf(last, KLEN, out);

  size_t pos = 0;
  while (1) {
    pending = aligndx(pending, KLEN);
    enc_block(plain, cipher, pending, last);
    dumpbuf(cipher, pending, out);

    pending = size - pos;
    if (pending > BUFFSIZE)
      pending = BUFFSIZE;
    pos += pending;

    if (pending == 0)
      break;
    readbuf(plain, pending, f, 1);
  }
}




void decode_file (char *fname, FILE *out)
{
  FILE *f = fopen(fname, "rb");
  if (!f) {
    perror("fopen");
    exit(1);
  }

  char meta_buf[BUFFSIZE];
  char plain[BUFFSIZE];
  char cipher[BUFFSIZE];
  size_t pending;

  /* metadata */
  size_t size = BUFFSIZE; /* initial value; changed after reading meta */
  char *basename;

  /* first block is the IV */
  char last[KLEN];
  readbuf(last, KLEN, f, 1);

  size_t pos = 0;

  /* parse metadata */
  pending = readbuf(cipher, BUFFSIZE, f, 0);
  dec_block(cipher, meta_buf, pending, last);
  size_t meta_size = read_meta(meta_buf, &size, &basename);
  meta_size = aligndx(meta_size, KLEN);
  if (pending > meta_size) {
    pending -= meta_size;
    if (pending > size)
      pending = size;
    pos += pending;
    dumpbuf(meta_buf + meta_size, pending, out);
  }

  while (1) {
    pending = size - pos;
    if (pending > BUFFSIZE)
      pending = BUFFSIZE;
    pos += pending;

    if (pending == 0)
      break;
    size_t padded = aligndx(pending, KLEN);
    readbuf(cipher, padded, f, 1);
    dec_block(cipher, plain, padded, last);
    dumpbuf(plain, pending, out);
  }
}









#define STR_(x) #x
#define STR(x) STR_(x)


int main (int argc, char **argv)
{
  if (argc < 3) {
    fprintf(stderr, "%s",
        "usage: scrambler E FILE\n"
        "       scrambler D FILE\n"
        "\n"
        "KLEN=     " STR(KLEN)     "\n"
        "BUFFSIZE= " STR(BUFFSIZE) "\n"
        "VAL_A=    " STR(VAL_A)    "\n"
        "VAL_B=    " STR(VAL_B)    "\n"
        "ROUNDS=   " STR(ROUNDS)   "\n"
        "\n"
        "Not a replacement to AES.\n"
        "DO NOT EXPOSE THIS TO THE PUBLIC\n"
        ""
    );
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
