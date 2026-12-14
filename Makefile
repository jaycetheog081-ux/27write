# Logic tests: pure C, no Apple headers, runs on any POSIX host (CI: ubuntu).
CC     ?= cc
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -Wpedantic -Werror
INC    := -IEngine

LOGIC_SRC := Engine/Chain.c Engine/Offsets.c Engine/Krw.c Engine/Sim.c

logic: build
	$(CC) $(CFLAGS) $(INC) $(LOGIC_SRC) tests/stub_engine.c tests/sim_test.c -o build/sim_test
	./build/sim_test

build:
	@mkdir -p build

clean:
	rm -rf build

.PHONY: logic build clean
