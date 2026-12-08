#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFF_SIZE 4096


char diff_buf (char *buf, char *newbuf, size_t len, char last)
{
  char curr;
  for (int i = 0; i < len; i++) {
    curr = buf[i];
    newbuf[i] = curr - last;
    last = curr;
  }
  return last;
}

char add_buf (char *buf, char *newbuf, size_t len, char last)
{
  for (int i = 0; i < len; i++) {
    last = buf[i] + last;
    newbuf[i] = last;
  }
  return last;
}





void gen_idxmap (int *idxmap, int a, int b, int n)
{
  for (int idx = 0; idx < n; idx++) {
    int new_idx = (a * idx + b) % n;
    idxmap[new_idx] = idx;
  }
}

void permute_buffer (int *idxmap, int n, char *old, char *new)
{
    for (int k = 0; k < n; k++)
      new[idxmap[k]] = old[k];
}

void resolve_buffer (int *idxmap, int n, char *old, char *new)
{
    for (int k = 0; k < n; k++)
      new[k] = old[idxmap[k]];
}



void apply_xor (char *rmap, int n, char *old, char *new)
{
  for (int i = 0; i < n; i++)
    new[i] = old[i] ^ rmap[i];
}



#define KLEN 4096


char rmap[KLEN];




#ifndef VAL_A
#define VAL_A 1431
#endif

#ifndef VAL_B
#define VAL_B 2684
#endif



size_t process_fn (FILE *in, FILE *out, int inverse)
{
  int idxmap[KLEN];
  gen_idxmap(idxmap, VAL_A, VAL_B, KLEN);


  char buf1[BUFF_SIZE], buf2[BUFF_SIZE];
  memset(buf1, 0, BUFF_SIZE);
  memset(buf2, 0, BUFF_SIZE);

  char *old = buf1, *new = buf2;

  size_t total_len = 0, in_len, out_len;
  char last;

  while (1) {
    in_len = fread(old, 1, BUFF_SIZE, in);
    if (in_len == 0) {
      if (ferror(in))
        perror("fread");
      break;
    }

    if (inverse) {
      resolve_buffer(idxmap, KLEN, old, new);
      old = buf2; new = buf1;
      last = add_buf(old, new, KLEN, last);
      old = buf1; new = buf2;
      apply_xor(rmap, KLEN, old, new);
    }
    else {
      apply_xor(rmap, KLEN, old, new);
      old = buf2; new = buf1;
      last = diff_buf(old, new, KLEN, last);
      old = buf1; new = buf2;
      permute_buffer(idxmap, KLEN, old, new);
    }

    out_len = fwrite(new, 1, BUFF_SIZE, out);
    total_len += in_len;

    if (out_len != BUFF_SIZE) {
      perror("fwrite");
      break;
    }
  }

  return total_len;
}


char *get_usage (void)
{
  return (
    "usage: scrambler E FILE\n"
    "       scrambler D FILE\n");
}


int main (int argc, char **argv)
{
  if (argc < 3) {
    fprintf(stderr, "%s", get_usage());
    return 1;
  }

  int is_encode = strcmp(argv[1], "E") == 0;
  int is_decode = strcmp(argv[1], "D") == 0;
  if (!is_encode && !is_decode) {
    fprintf(stderr, "scrambler: Unknown command: %s\n", argv[1]);
    fprintf(stderr, "%s", get_usage());
    return 1;
  }


  FILE *f = fopen("rmap.rand", "rb");
  fread(rmap, 1, KLEN, f);
  fclose(f);



  FILE *infile = fopen(argv[2], "rb");
  if (!infile) {
    perror(argv[2]);
    return 1;
  }

  size_t bytes;
  if (is_encode)
    bytes = process_fn(infile, stdout, 0);
  if (is_decode)
    bytes = process_fn(infile, stdout, 1);

  fclose(infile);
  fprintf(stderr, "%zu\n", bytes);
  return 0;
}
