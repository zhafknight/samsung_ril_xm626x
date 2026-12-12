CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE
INC = -Iinclude
CORE = src/ril.c src/ril_registry.c src/ril_handlers.c src/ril_request.c src/ril_rfs.c src/sipc4.c src/ril_transport.c src/xmm6260_hsic.c src/ril_log.c src/ril_cb.c src/ril_nitz.c src/ril_sat.c src/ril_multiclient.c src/ril_pb.c
.PHONY: all test clean
all: build/libsec-ril-host.so build/sipc4-dump build/test_sipc4
build:
	mkdir -p build
build/libsec-ril-host.so: $(CORE) | build
	$(CC) $(CFLAGS) -fPIC -shared $(INC) $^ -o $@ -pthread
build/sipc4-dump: tools/sipc4_dump.c src/sipc4.c | build
	$(CC) $(CFLAGS) $(INC) $^ -o $@
build/test_sipc4: tests/test_sipc4.c $(CORE) | build
	$(CC) $(CFLAGS) $(INC) $^ -o $@ -pthread
test: all
	./build/test_sipc4
clean:
	rm -rf build
