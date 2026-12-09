#ifndef SCRAMBLER_
#define SCRAMBLER_ 1

#include <stddef.h>
#include <stdio.h>


#ifndef BUFFSIZE
#define BUFFSIZE 32768
#endif

#ifndef KLEN
#define KLEN 16
#endif

#ifndef VAL_A
#define VAL_A 9   /* coprime of KLEN (or odd num if KLEN is a power of 2) */
#endif

#ifndef VAL_B
#define VAL_B 11   /* any num in [0, KLEN) */
#endif

#ifndef ROUNDS
#define ROUNDS 15
#endif

#ifndef KEYSIZE
#define KEYSIZE 64
#endif


/* encryption/decryption context */
typedef struct {
  char key[KEYSIZE];
  char idxmap[KLEN];
  char last_cipher[KLEN];
} crypt_t;


/* see: crypt.c */
char diff_buf (char *buf);
char add_buf (char *buf);

void gen_idxmap (char *idxmap, int a, int b);
void permute_buffer (crypt_t *C, char *buf);
void resolve_buffer (crypt_t *C, char *buf);

void load_key (crypt_t *C, char *key);
void apply_key (crypt_t *C, char *buf, int shift);

void lrotbits_buf (char *buf, int count);
void rrotbits_buf (char *buf, int count);

void enc_buf (crypt_t *C, char *buf);
void dec_buf (crypt_t *C, char *buf);


/* see: block.c */
void gen_initvec (char *buf);
size_t enc_blocks (crypt_t *C, char *buf, char *out, size_t size);
size_t dec_blocks (crypt_t *C, char *buf, char *out, size_t size);


/* see: metadata.c */
size_t copy_meta (char *meta_buf, size_t size, char *name);
size_t read_meta (char *meta_buf, size_t *size_v, char **name_v);


/* see: file.c */
void encode_file (crypt_t *C, char *fname, FILE *out);
void decode_file (crypt_t *C, char *fname, FILE *out);


#endif /* SCRAMBLER_ */
