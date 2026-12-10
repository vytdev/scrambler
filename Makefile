CC=       gcc
CFLAGS=   -Wall -Werror $(MYCFLAGS)
LDFLAGS=

SRC= main.c block.c crypt.c file.c metadata.c key.c
OBJ= $(SRC:.c=.o)
TRG= scrambler

$(TRG): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

perf: $(TRG)
perf: CFLAGS+= -O3 -march=native

debug: $(TRG)
debug: CFLAGS+= -Og -g
debug: LDFLAGS+= -g

clean:
	$(RM) $(TRG) $(OBJ)

.PHONY: clean perf debug
