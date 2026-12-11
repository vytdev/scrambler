#include <stdio.h>
#include <stdlib.h>
#include <getopt.h>

#include "scrambler.h"



void print_usage (char *progname);
void show_help (char *progname);


#define STR_(x) #x
#define STR(x) STR_(x)


int main (int argc, char **argv)
{
  int encrypt = 0, genkey = 0;
  char *outfile = NULL;
  char *keyfile = "key.vkey";


  struct option long_options[] = {
    {"help",      no_argument,        NULL, 'h'},
    {"encrypt",   no_argument,        NULL, 'e'},
    {"output",    required_argument,  NULL, 'o'},
    {"key",       required_argument,  NULL, 'k'},
    {"gen-key",   no_argument,        &genkey, 1},
    {0,0,0,0},
  };

  int option_index = 0;
  int opt;
  while ((opt = getopt_long(argc, argv, "heo:k:",
              long_options, &option_index)) != -1)
  {
    switch (opt) {
      case 0:
        break;
      case 'h':
        show_help(argv[0]);
        return 0;
      case 'e':
        encrypt = 1;
        break;
      case 'o':
        outfile = optarg;
        break;
      case 'k':
        keyfile = optarg;
        break;
      case '?':
        return 1;
    }
  }

  /* open output file */
  FILE *out = stdout;
  if (outfile) {
    out = fopen(outfile, "wb");
    if (!out) {
      perror("fopen");
      return 1;
    }
  }

  static char keybuf[KEYSIZE];

  if (genkey) {
    gen_key(keybuf);
    if (fwrite(keybuf, 1, KEYSIZE, out) != KEYSIZE) {
      perror("fwrite");
      return 1;
    }
    fprintf(stderr, "generated key\n");
    return 0;
  }


  /* encrypt/decrypt */
  if (optind >= argc) {
    fprintf(stderr, "%s: please specify a file.\n", argv[0]);
    print_usage(argv[0]);
    return 1;
  }
  char *fname = argv[optind];

  /* read keyfile */
  FILE *keyfp = fopen(keyfile, "rb");
  if (!keyfp) {
    perror("could not open keyfile");
    return 1;
  }
  if (fread(keybuf, 1, KEYSIZE, keyfp) != KEYSIZE) {
    if (ferror(keyfp))
      perror("fread");
    else
      fprintf(stderr, "insufficient key bytes\n");
    return 1;
  }
  fclose(keyfp);

  /* setup */
  crypt_t *C = (crypt_t*)malloc(sizeof(crypt_t));
  if (!C) {
    perror("could not allocate memory");
    return 1;
  }
  if (load_key(C, keybuf)) {
    fprintf(stderr, "invalid key format\n");
    return 1;
  }


  if (encrypt) encode_file(C, fname, out);
  else         decode_file(C, fname, out);

  fclose(out);
  return 0;
}



void print_usage (char *progname)
{
  fprintf(stderr,
      "usage: %s [-k|--key KEY] [-o|--output OUTPUT] [-e] FILE\n"
      "       %s --gen-key [-o|--output OUTPUT]\n",
      progname, progname);
}


void show_help (char *progname)
{
  print_usage(progname);
  fprintf(stderr, "%s",
      "  -h  --help            Show this help and exit.\n"
      "  -e  --encrypt         Encrypt file. (default is decrypt)\n"
      "  -o  --output OUTPUT   Write to OUTPUT instead of stdout.\n"
      "  -k  --key KEY         The key to use. A 64-byte binary.\n"
      "      --gen-key         Generates a key.\n"
      "\n"
      "Build info:\n"
      "BUFFSIZE= " STR(BUFFSIZE) "\n"
      "VAL_A=    " STR(VAL_A)    "\n"
      "VAL_B=    " STR(VAL_B)    "\n"
      "ROUNDS=   " STR(ROUNDS)   "\n"

#ifdef DISABLE_IV
"DISABLE_IV\n"
#endif

#ifdef DISABLE_CBC
"DISABLE_CBC\n"
#endif

      "\n"
      "Not a replacement for vetted algos.\n"
      "Report bugs to https://github.com/vytdev/scrambler\n"
      );
}
