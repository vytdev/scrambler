#include <inttypes.h> /* for PRIu64 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrambler.h"



#define MAGICSZ 16
char magic[MAGICSZ] = "\x01VYT\x03\x7fSCRAMBLE\xff\xfe";
// first 16 bytes


size_t copy_meta (char *meta_buf, size_t size, char *name)
{
  size_t i = 0;
  memcpy(meta_buf, magic, MAGICSZ);
  i += MAGICSZ;

  meta_buf[i+0] =  size        & 0xff;
  meta_buf[i+1] = (size >> 8)  & 0xff;
  meta_buf[i+2] = (size >> 16) & 0xff;
  meta_buf[i+3] = (size >> 24) & 0xff;
  meta_buf[i+4] = (size >> 32) & 0xff;
  meta_buf[i+5] = (size >> 40) & 0xff;
  meta_buf[i+6] = (size >> 48) & 0xff;
  meta_buf[i+7] = (size >> 56) & 0xff;
  i += 8;

  // write name
  char *c = name;
  for ( ; i < BUFFSIZE; i++) {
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
  size_t i = 0;
  if (memcmp(meta_buf, magic, MAGICSZ) != 0) {
    fprintf(stderr, "decrypt failed; maybe wrong keys?\n");
    exit(1);
  }
  i += MAGICSZ;

  uint64_t size = 0;
  size |=           meta_buf[i+0];
  size |=           meta_buf[i+1] << 8;
  size |=           meta_buf[i+2] << 16;
  size |=           meta_buf[i+3] << 24;
  size |= (uint64_t)meta_buf[i+4] << 32;
  size |= (uint64_t)meta_buf[i+5] << 40;
  size |= (uint64_t)meta_buf[i+6] << 48;
  size |= (uint64_t)meta_buf[i+7] << 56;
  if (size_v) *size_v = size;
  i += 8;

  char *name = meta_buf + i;
  i += strlen(name) + 1;
  if (name_v) *name_v = name;

  fprintf(stderr, "%s (%"PRIu64" bytes)\n", name, size);
  return i;
}
