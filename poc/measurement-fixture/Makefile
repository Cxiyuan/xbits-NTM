CC ?= cc
VERSION ?= 0.1.0
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
BUILD_DIR ?= build

CPPFLAGS += -D_GNU_SOURCE \
            -DFIXTURE_VERSION=\"$(VERSION)\" \
            -DFIXTURE_COMMIT=\"$(COMMIT)\"
CFLAGS ?= -std=c11 -O2 -g
CFLAGS += -Wall -Wextra -Wpedantic -Werror -Wshadow -Wstrict-prototypes \
          -Wmissing-prototypes -Wformat=2 -Wundef
LDLIBS += -lm

SANITIZE ?= 0
ifeq ($(SANITIZE),1)
CFLAGS += -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined
endif

CORE_SOURCES := src/options.c src/stats.c src/ring.c src/jsonl.c src/report.c \
                src/platform.c src/util.c
CORE_OBJECTS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(CORE_SOURCES))
TEST_SOURCES := tests/test_main.c tests/test_options.c tests/test_stats.c \
                tests/test_ring.c tests/test_jsonl.c tests/test_report.c \
                tests/test_platform.c tests/test_util.c
TEST_OBJECTS := $(patsubst tests/%.c,$(BUILD_DIR)/tests/%.o,$(TEST_SOURCES))

.PHONY: all test clean selftest

all: $(BUILD_DIR)/measurement-fixture $(BUILD_DIR)/loadgen

$(BUILD_DIR)/measurement-fixture: $(BUILD_DIR)/main.o $(CORE_OBJECTS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/unit-tests: $(CORE_OBJECTS) $(TEST_OBJECTS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/loadgen: $(BUILD_DIR)/tests/loadgen.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/%.o: src/%.c src/fixture.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/tests/%.o: tests/%.c tests/tests.h src/fixture.h | $(BUILD_DIR)/tests
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR) $(BUILD_DIR)/tests:
	mkdir -p $@

test: $(BUILD_DIR)/unit-tests
	$(BUILD_DIR)/unit-tests

selftest: all
	./tests/netns_selftest.sh

clean:
	rm -rf $(BUILD_DIR)
