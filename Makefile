CC ?= cc
VERSION ?= 1.3.0
CFLAGS ?= -O2 -Wall -Wextra -Wshadow -Wstrict-prototypes -std=gnu23 -pthread -DNETVIS_VERSION=\"$(VERSION)\"
LIB_SRCS = src/util.c src/ifaces.c src/scan.c src/enrich.c src/tree.c
SRCS = src/main.c $(LIB_SRCS)
OBJS = $(patsubst src/%.c,build/%.o,$(SRCS))
TARGET = netvis
ASAN_CC ?= clang
ASAN_FLAGS = -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wshadow -Wstrict-prototypes -std=gnu23 -DNETVIS_VERSION=\"$(VERSION)\"
PROF_FLAGS = -O2 -g -pg -fno-omit-frame-pointer -std=gnu23 -DNETVIS_VERSION=\"$(VERSION)\"

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

build/%.o: src/%.c src/netvis.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<

build/test_unit: tests/test_unit.c $(LIB_SRCS) src/netvis.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_unit.c $(LIB_SRCS)

test: $(TARGET) build/test_unit
	./build/test_unit
	sh tests/test_cli.sh ./$(TARGET)

test-asan:
	@mkdir -p build/asan
	$(ASAN_CC) $(ASAN_FLAGS) -o build/asan/netvis $(SRCS)
	$(ASAN_CC) $(ASAN_FLAGS) -o build/asan/test_unit tests/test_unit.c $(LIB_SRCS)
	./build/asan/test_unit
	sh tests/test_cli.sh ./build/asan/netvis

memcheck: $(TARGET) build/test_unit
	valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./build/test_unit
	printf 'eth0\tlan\t192.168.1.0/24\t192.168.1.1\t00:11:22:33:44:55\trouter\t-\tExample Corp\tssh\n' | \
		valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./$(TARGET) -t >/dev/null

lint:
	clang-tidy $(SRCS) -- -std=gnu23 -Wall -Wextra -Wshadow -Wstrict-prototypes -DNETVIS_VERSION=\"$(VERSION)\"

profile:
	@mkdir -p build
	$(CC) $(PROF_FLAGS) -o build/netvis-prof $(SRCS)
	@awk 'BEGIN { for (s = 0; s < 250; s++) for (h = 1; h <= 40; h++) printf "wg0\tvpn\t10.%d.%d.0/24\t10.%d.%d.%d\t-\thost-%d-%d\t-\t-\tssh\n", int(s/256), s%256, int(s/256), s%256, h, s, h }' > build/profile_input.tsv
	./build/netvis-prof -t < build/profile_input.tsv >/dev/null
	gprof -b build/netvis-prof gmon.out > build/profile.txt
	@head -n 25 build/profile.txt
	@rm -f gmon.out

compile_commands.json: Makefile
	@mkdir -p build/cdb
	@for f in $(SRCS) tests/test_unit.c; do \
		clang -std=gnu23 -Wall -Wextra -Wshadow -Wstrict-prototypes -DNETVIS_VERSION=\"$(VERSION)\" \
			-MJ "build/cdb/$$(basename $$f).json" -fsyntax-only "$$f"; \
	done
	@printf '[\n' > $@
	@cat build/cdb/*.json | sed '$$s/,$$//' >> $@
	@printf ']\n' >> $@

clean:
	rm -rf build $(TARGET) gmon.out perf.data perf.data.old compile_commands.json

XDG_DATA_HOME ?= $(HOME)/.local/share
ifeq ($(origin PREFIX),undefined)
  ifeq ($(DESTDIR),)
    ifneq ($(shell id -u),0)
      BINDIR := $(HOME)/.local/bin
      MANDIR := $(XDG_DATA_HOME)/man/man1
    endif
  endif
endif
PREFIX ?= /usr/local
BINDIR ?= $(DESTDIR)$(PREFIX)/bin
MANDIR ?= $(DESTDIR)$(PREFIX)/share/man/man1

install: all
	install -d $(BINDIR) $(MANDIR)
	install -m755 $(TARGET) $(BINDIR)
	install -m644 man/netvis.1 $(MANDIR)

remove:
	rm -f $(BINDIR)/$(TARGET) $(MANDIR)/netvis.1

.PHONY: all test test-asan memcheck lint profile clean install remove
