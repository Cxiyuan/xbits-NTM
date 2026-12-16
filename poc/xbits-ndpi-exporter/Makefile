# xbits-ndpi-exporter build (links the pinned libndpi 6.0 install tree).
# No ndpiReader -k/-K file output and no filesystem FIFO are used.
NDPI_PREFIX ?= /opt/xbits/ndpi
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror=implicit-function-declaration -std=c11 \
          -I$(NDPI_PREFIX)/include/ndpi -I$(NDPI_PREFIX)/include
LDFLAGS ?= -L$(NDPI_PREFIX)/lib -Wl,-rpath,$(NDPI_PREFIX)/lib
LDLIBS ?= -lndpi -lpcap -lm -ldl

TARGET := xbits-ndpi-exporter

$(TARGET): xbits_ndpi_exporter.c xbits_flow_lifecycle.h xbits_sha256.h xbits_normalization.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

.PHONY: clean
clean:
	rm -f $(TARGET)
