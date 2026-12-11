CC=  gcc
RM= rm -rf

BASE= ../..

EXEC= test_avalanche
HMDIST_SAMPLES= hmdist_samples.bin


default: $(HMDIST_SAMPLES)
	./hmdist_stats.py

.PHONY: default clean

clean:
	$(RM) $(EXEC) $(HMDIST_SAMPLES)

$(HMDIST_SAMPLES): $(EXEC)
	./$^

$(EXEC): test_avalanche.o $(BASE)/crypt.o $(BASE)/key.o
	$(CC) $(LDFLAGS) -o $@ $^ -lm

$(BASE)/%.o:
	$(MAKE) -C$(BASE) $(@F)
