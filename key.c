#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "scrambler.h"


/* key format:

   index      size    purpose
   -----      ----    -------

     0-255    256B    sub-table
   256-319    64B     xor-ing table
   320-335    16B     shuffling table

*/


void gen_random_vals (char *buf, int len)
{
  if (getrandom(buf, len, 0) != len) {
    perror("getrandom failed");
    exit(1);
  }
}


void gen_bijective_permutation (char *buf, int len)
{
  if (len > 256) /* up to 256 bytes only */
    return;

  static char randbuf[BUFFSIZE]; /* big enough so we dont have
                             to syscall everytime */
  int curr_idx = 0;
  int rand_idx = 0;

  /* rejection sampling; i guess it avoids bias */
  while (len > curr_idx) {
    gen_random_vals(randbuf, BUFFSIZE);

    while (rand_idx < BUFFSIZE && curr_idx < len) {
      int already_has = 0;
      char val = randbuf[rand_idx++];
      /* must be within len */
      if (val >= len)
        continue;

      /* val shouldn't be already in buf */
      for (int i = 0; i < curr_idx; i++)
        if (buf[i] == val) {
          already_has = 1;
          break;
        }

      if (already_has)
        continue;
      buf[curr_idx++] = val;
    }
  }
}


void gen_key (char *keybuf)
{
  gen_bijective_permutation(keybuf, STAB_SIZE);
  gen_random_vals(keybuf + STAB_SIZE, XTAB_SIZE);
  gen_bijective_permutation(
        keybuf + STAB_SIZE + XTAB_SIZE, FTAB_SIZE);
}


void load_key (crypt_t *C, char *keybuf)
{
  memcpy(C->stab,   keybuf + 0,                       STAB_SIZE);
  memcpy(C->xtab,   keybuf + STAB_SIZE,               XTAB_SIZE);
  memcpy(C->ftab,   keybuf + STAB_SIZE + XTAB_SIZE,   FTAB_SIZE);

  for (int i = 0; i < STAB_SIZE; i++)
    C->inv_stab[(int)C->stab[i]] = i;
}
