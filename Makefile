CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -Iinclude
LDFLAGS ?=

SRC := src/recwave.c src/isolation.c
OBJ := $(SRC:.c=.o)

.PHONY: all test bench clean

all: test bin/bench_decoder

bin/test_decoder: tests/test_decoder.c $(SRC) include/recwave.h include/isolation.h | bin
	$(CC) $(CFLAGS) tests/test_decoder.c $(SRC) -o $@ $(LDFLAGS)

bin/bench_decoder: tests/bench_decoder.c $(SRC) include/recwave.h | bin
	$(CC) $(CFLAGS) tests/bench_decoder.c src/recwave.c -o $@ $(LDFLAGS)

bin:
	mkdir -p bin

test: bin/test_decoder
	./bin/test_decoder

bench: bin/bench_decoder
	./bin/bench_decoder

clean:
	rm -rf bin src/*.o
