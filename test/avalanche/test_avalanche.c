#include "../../scrambler.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

#define BITS (BLEN * 8)
#define PLAINTEXTS 12000

#define HD_SAMPSIZE (PLAINTEXTS * BITS)
#define SAC_MAPSIZE (BITS * BITS)

#define sac_pos(i,j) (((i) * BITS) + (j))


void sample_plaintext (crypt_t *C,
        uint8_t *hmdists, int *sac_map)
{
  char plain[BLEN];
  char cipher[BLEN];
  char copy[BLEN];

  gen_random_vals(plain, BLEN);
  memcpy(cipher, plain, BLEN);
  enc_buf(C, cipher);

  /* flip each bit, individually, from plain */
  for (int inbit = 0; inbit < BITS; inbit++) {
    memcpy(copy, plain, BLEN);
    copy[inbit / 8] ^= 1 << (inbit % 8);
    enc_buf(C, copy);

    /* record how many bits has changed */
    for (int byte = 0; byte < BLEN; byte++) {
      char xored = cipher[byte] ^ copy[byte];

      for (int ch_bit = 0; ch_bit < 8; ch_bit++) {
        char val = (xored >> ch_bit) & 1;
        int outbit = byte * 8 + ch_bit;

        hmdists[inbit] += val;
        sac_map[sac_pos(inbit, outbit)] += val;
      }
    }
  }
}




static char keybuf[KEYSIZE];
static crypt_t C;
static int key_is_from_file = 0;

crypt_t *new_test_key (char *fname, int index)
{
  if (fname) {
    FILE *f = fopen(fname, "rb");
    fseek(f, index * KEYSIZE, SEEK_SET);
    if (fread(keybuf, 1, KEYSIZE, f) != KEYSIZE) {
      if (ferror(f))
        perror("fread");
      else
        fprintf(stderr, "insufficient key bytes at idx:%d (pos:%d)\n",
                  index, index * KEYSIZE);
      exit(1);
    }
    fclose(f);
    key_is_from_file = 1;
    printf("loaded key: %s idx:%d (pos:%d)\n\n",
          fname, index, index * KEYSIZE);
  }
  else
    gen_key(keybuf);
  if (load_key(&C, keybuf) != 0) {
    fprintf(stderr, "malformed key\n");
    exit(1);
  }
  return &C;
}

void save_weird_key (void)
{
  if (key_is_from_file)
    return;
  FILE *f = fopen("anomalous_key.vkey", "ab");
  if (!f) {
    perror("fopen");
    exit(1);
  }
  if (fwrite(keybuf, 1, KEYSIZE, f) != KEYSIZE) {
    perror("fwrite");
    exit(1);
  }
  printf("weird key saved!\n");
}





void hmdist_stats (uint8_t *hdbuf)
{
  printf("plaintexts:          %u\n", PLAINTEXTS);
  printf("bit flip samples:    %u\n", HD_SAMPSIZE);
  fputc('\n', stdout);


  double mean = .0;
  double stdev = .0;

  uint8_t min_hd = 255;
  uint8_t max_hd = 0;


  /* general stats */
  for (int i = 0; i < HD_SAMPSIZE; i++)
    mean += hdbuf[i];
  mean /= HD_SAMPSIZE;
  printf("mean HD:             %.5lf\n", mean);

  for (int i = 0; i < HD_SAMPSIZE; i++)
    stdev += pow(hdbuf[i] - mean, 2.0);
  stdev /= HD_SAMPSIZE;
  stdev = sqrt(stdev);
  printf("stdev. HD:           %.5lf\n", stdev);

  fputc('\n', stdout);

  for (int i = 0; i < HD_SAMPSIZE; i++) {
    uint8_t val = hdbuf[i];
    if (val > max_hd) max_hd = val;
    if (val < min_hd) min_hd = val;
  }
  printf("min HD:              %u\n", min_hd);
  printf("max HD:              %u\n", max_hd);

  fputc('\n', stdout);


  double ptext_stdev = .0;
  double std_error;

  const double confidence = 95.0;
  double t_critical = 1.9601617;    /* 95% confidence, (two-tailed)
                                    df = PLAINTEXTS - 1 */

  double margin;
  double ci_low;
  double ci_high;


  for (int i = 0; i < HD_SAMPSIZE; ) {
    double part_mean = .0;
    for (int k = 0; k < BITS; k++)
      part_mean += hdbuf[i++];
    part_mean /= BITS;
    /* append to ptext_stdev */
    ptext_stdev += pow(part_mean - mean, 2.0);
  }
  ptext_stdev /= PLAINTEXTS - 1;
  ptext_stdev  = sqrt(ptext_stdev);
  printf("stdev ptext means:   %.9lf\n", ptext_stdev);

  std_error  = ptext_stdev / sqrt(PLAINTEXTS);
  printf("std. error:          %.9lf\n", std_error);

  margin  = t_critical * std_error;
  ci_low  = mean - margin;
  ci_high = mean + margin;

  printf("%.1lf%% conf. CI:      [%.5lf, %.5lf]\n",
        confidence, ci_low, ci_high);

  fputc('\n', stdout);
}



#define is_within(val, basis, margin) \
  (((basis) - (margin)) <= (val) && (val) <= ((basis) + (margin)))

static float sac[SAC_MAPSIZE];

void sac_stats (int *sac_map)
{
  /* am i even correct?? */
  float min = INFINITY;
  float max = .0f;

  double mean = .0f;

  for (int i = 0; i < SAC_MAPSIZE; i++) {
    float val = (float)sac_map[i] / PLAINTEXTS;
    if (val < min) min = val;
    if (val > max) max = val;
    sac[i] = val;
    mean += val;
  }

  mean /= SAC_MAPSIZE;

  double stdev = .0f;
  double mad = .0f;
  double rmsd = .0f;

  for (int i = 0; i < SAC_MAPSIZE; i++) {
    double diff_mean = sac[i] - mean;
    double diff_ideal = sac[i] - 0.5;

    stdev += diff_mean * diff_mean;
    mad += fabs(diff_mean);
    rmsd += diff_ideal * diff_ideal;
  }

  stdev = sqrt(stdev / SAC_MAPSIZE);
  mad /= SAC_MAPSIZE;
  rmsd = sqrt(rmsd / SAC_MAPSIZE);

  printf("mean SAC:            %.5lf\n", mean);
  printf("stdev. SAC:          %.5lf\n", stdev);
  printf("mad. SAC:            %.5lf\n", mad);
  printf("rmsd. SAC (ideal):   %.5lf\n", rmsd);
  fputc('\n', stdout);

  printf("min SAC:             %.5f\n", min);
  printf("max SAC:             %.5f\n", max);
  fputc('\n', stdout);


  /* find weird parts */
  int weird = 0;
  const float margin = 0.04f;
  printf("listing weird parts...\n"
         "non weird interval:   [%.5f, %.5f]\n",
         0.5f - margin, 0.5f + margin);
  fputc('\n', stdout);

  printf("  index   inbit   outbit   percent\n"
         "  -----   -----   ------   -------\n");

  for (int i = 0; i < SAC_MAPSIZE; i++) {
    float val = sac[i];
    if (is_within(val, 0.5f, margin))
      continue;
    int inbit = i / BITS;
    int outbit = i % BITS;
    printf("   %04x    %3d     %3d     %.5f\n",
        i, inbit, outbit, val);
    weird++;
  }

  fputc('\n', stdout);
  printf("found %d weird parts!\n", weird);

  /* weird key */
  if (weird)
    save_weird_key();
}



int main (int argc, char **argv)
{
  char *keyfile = NULL;
  int index = 0;

  int opt;
  while ((opt = getopt(argc, argv, "k:i:")) != -1) {
    switch (opt) {
      case 'k':
        keyfile = optarg;
        break;
      case 'i':
        index = strtol(optarg, NULL, 10);
        break;
      case '?':
        fprintf(stderr, "usage: %s [-k KEYFILE] [-i INDEX]\n",
              argv[0]);
        return 1;
    }
  }


  uint8_t *hdbuf = (uint8_t*)malloc(HD_SAMPSIZE);
  int *sacbuf = (int*)malloc(SAC_MAPSIZE * sizeof(int));

  if (!hdbuf || !sacbuf) {
    perror("malloc");
    return 1;
  }

  memset(hdbuf,  0, HD_SAMPSIZE);
  memset(sacbuf, 0, SAC_MAPSIZE * sizeof(int));

  crypt_t *C = new_test_key(keyfile, index);
  for (int i = 0; i < PLAINTEXTS; i++) {
    sample_plaintext(C, hdbuf + i * BITS, sacbuf);
    if ((i+1) % 8 == 0)
      fprintf(stderr, "[done  %5d/%-5d]\r", i+1, PLAINTEXTS);
  }

  hmdist_stats(hdbuf);
  sac_stats(sacbuf);

  return 0;
}
