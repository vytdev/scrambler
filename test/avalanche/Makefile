CC=  gcc
RM= rm -rf

BASE= ../..

EXEC= test_avalanche


default: $(EXEC)
	./$^

.PHONY: default clean

clean:
	$(RM) $(EXEC)

$(EXEC): test_avalanche.o $(BASE)/crypt.o $(BASE)/key.o
	$(CC) $(LDFLAGS) -o $@ $^ -lm

$(BASE)/%.o:
	$(MAKE) -C$(BASE) $(@F)
