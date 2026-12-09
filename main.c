#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrambler.h"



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


  /* TODO: better handling */
  char rmap[KLEN];
  FILE *f = fopen("rmap.rand", "rb");
  if (!f) {
    perror("Could not open rmap.rand");
    return 1;
  }
  if (fread(rmap, 1, KLEN, f) != KLEN) {
    perror("Could not read rmap.rand");
    return 1;
  }


  crypt_t *C = (crypt_t*)malloc(sizeof(crypt_t));
  if (!C) {
    perror("Could not allocate memory");
    return 1;
  }
  gen_idxmap(C->idxmap, VAL_A, VAL_B);
  load_key(C, rmap);


  if (is_encode) encode_file(C, argv[2], stdout);
  if (is_decode) decode_file(C, argv[2], stdout);

  return 0;
}
