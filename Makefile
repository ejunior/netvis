CC ?= cc
VERSION ?= 1.0.1-alpha
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -DNETVIS_VERSION=\"$(VERSION)\"
SRCS = src/main.c src/ifaces.c src/scan.c src/enrich.c src/tree.c
OBJS = $(patsubst src/%.c,build/%.o,$(SRCS))
TARGET = netvis

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

build/%.o: src/%.c src/netvis.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf build $(TARGET)

PREFIX ?= /usr/local
install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	install -m755 $(TARGET) $(DESTDIR)$(PREFIX)/bin
	install -m644 man/netvis.1 $(DESTDIR)$(PREFIX)/share/man/man1

.PHONY: all clean install
