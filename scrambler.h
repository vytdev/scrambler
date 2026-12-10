#ifndef SCRAMBLER_
#define SCRAMBLER_ 1

#include <stddef.h>
#include <stdio.h>


#ifndef BUFFSIZE
#define BUFFSIZE 32768
#endif

#define BLEN 16
#define VAL_A 9   /* coprime of BLEN (or odd num if BLEN is a power of 2) */
#define VAL_B 11   /* any num in [0, BLEN) */
#define ROUNDS 15

#define STAB_SIZE 256
#define XTAB_SIZE 64
#define FTAB_SIZE 16
#define KEYSIZE (STAB_SIZE + XTAB_SIZE + FTAB_SIZE)




/* encryption/decryption context */
typedef struct {
  char stab[STAB_SIZE];
  char inv_stab[STAB_SIZE];
  char xtab[XTAB_SIZE];
  char ftab[FTAB_SIZE];
  char last_cipher[BLEN];
} crypt_t;


/* see: crypt.c */
void sub_buf (crypt_t *C, char *buf);
void invsub_buf (crypt_t *C, char *buf);
char diff_buf (char *buf);
char add_buf (char *buf);
void permute_buffer (crypt_t *C, char *buf);
void resolve_buffer (crypt_t *C, char *buf);
void lrotbits_buf (char *buf, int count);
void rrotbits_buf (char *buf, int count);
void apply_xor (crypt_t *C, char *buf, int shift);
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


/* see: key.c */
void gen_random_vals (char *buf, int len);
void gen_bijective_permutation (char *buf, int len);
void gen_key (char *keybuf);
void load_key (crypt_t *C, char *keybuf);


#endif /* SCRAMBLER_ */
