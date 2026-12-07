/* getopt() and optind are POSIX, not ISO C. */
#define _POSIX_C_SOURCE 200809L

#include "lab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *out)
{
  fprintf(out, "Usage: myapp [-s] <capture>\n"
               "\n"
               "  -s         print only the flow summary\n"
               "  <capture>  a pcap file of Ethernet frames\n");
}

/**
 * Read a whole file into memory. The caller frees *data. Returns false and
 * prints a message when the file cannot be read.
 */
static bool read_file(const char *path, uint8_t **data, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(errno));
    return false;
  }

  uint8_t *buf = NULL;
  size_t size = 0;
  size_t capacity = 0;
  for (;;) {
    if (size == capacity) {
      size_t grown = capacity == 0 ? 65536 : capacity * 2;
      uint8_t *bigger = realloc(buf, grown);
      if (bigger == NULL) {
        fprintf(stderr, "myapp: %s: out of memory\n", path);
        free(buf);
        fclose(f);
        return false;
      }
      buf = bigger;
      capacity = grown;
    }
    size_t n = fread(buf + size, 1, capacity - size, f);
    size += n;
    if (n == 0) {
      break;
    }
  }

  if (ferror(f)) {
    fprintf(stderr, "myapp: %s: read error\n", path);
    free(buf);
    fclose(f);
    return false;
  }
  fclose(f);
  *data = buf;
  *len = size;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc == 1) {
    usage(stdout);
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1) {
    switch (opt) {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return EXIT_USAGE;
    }
  }
  if (optind != argc - 1) {
    usage(stderr);
    return EXIT_USAGE;
  }

  uint8_t *data = NULL;
  size_t len = 0;
  if (!read_file(argv[optind], &data, &len)) {
    return EXIT_BAD_FILE;
  }
  int status = report_run(data, len, summary_only, stdout, stderr);
  free(data);
  return status;
}
