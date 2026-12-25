CC=gcc
CFLAGS=-O3 -std=c99 -Wall -Wextra

all: bdt_aead

bdt_aead: bdt_aead.c
	$(CC) $(CFLAGS) bdt_aead.c -o bdt_aead

run: bdt_aead
	./bdt_aead

clean:
	rm -f bdt_aead bdt_aead.exe
