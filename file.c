#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrambler.h"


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




void encode_file (crypt_t *C, char *fname, FILE *out)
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
  gen_initvec(C->last_cipher);
  dumpbuf(C->last_cipher, KLEN, out);

  size_t pos = 0;
  while (1) {
    pending = aligndx(pending, KLEN);
    enc_blocks(C, plain, cipher, pending);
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




void decode_file (crypt_t *C, char *fname, FILE *out)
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
  readbuf(C->last_cipher, KLEN, f, 1);

  size_t pos = 0;

  /* parse metadata */
  pending = readbuf(cipher, BUFFSIZE, f, 0);
  dec_blocks(C, cipher, meta_buf, pending);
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
    dec_blocks(C, cipher, plain, padded);
    dumpbuf(plain, pending, out);
  }
}
