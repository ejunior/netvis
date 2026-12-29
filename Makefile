CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11
PROGS = build/netvis-ifaces build/netvis-scan build/netvis-enrich build/netvis-tree
all: $(PROGS)
build/%: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $<
clean:
	rm -rf build
.PHONY: all clean

PREFIX ?= /usr/local
install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	install -m755 $(PROGS) $(DESTDIR)$(PREFIX)/bin
	sed 's|^d=.*|d=$(PREFIX)/bin|; s|/build||' netvis > netvis.inst
	sed -i 's|"\$$d/|"$$d/|' netvis.inst
	install -m755 netvis.inst $(DESTDIR)$(PREFIX)/bin/netvis
	rm -f netvis.inst
	install -m644 man/*.1 $(DESTDIR)$(PREFIX)/share/man/man1
.PHONY: install
