CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

all: mult

mult: mult.c
	$(CC) $(CFLAGS) -o mult mult.c

debug: mult.c
	$(CC) -g -O0 -Wall -Wextra -o mult mult.c

fuzz_config: fuzz_config.c mult.c
	$(CC) $(CFLAGS) -o fuzz_config fuzz_config.c

fuzz: fuzz_config
	./fuzz_config 1000000

clean:
	rm -f mult fuzz_config mult.exe fuzz_config.exe core core.*
