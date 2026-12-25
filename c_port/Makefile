CC=gcc
CFLAGS=-O3 -std=c99 -Wall -Wextra

all: rubik_aead

rubik_aead: rubik_aead.c
	$(CC) $(CFLAGS) rubik_aead.c -o rubik_aead

run: rubik_aead
	./rubik_aead

clean:
	rm -f rubik_aead rubik_aead.exe
