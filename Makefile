CC=       gcc
CFLAGS=   -Wall -Werror $(MYCFLAGS)
LDFLAGS=

SRC= scrambler.c
OBJ= $(SRC:.c=.o)
TRG= scrambler

$(TRG): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	$(RM) $(TRG) $(OBJ)

.PHONY: clean
