# Draft skeleton Makefile for xbits-ndpi-exporter.
# TODO(impl): verify against the frozen nDPI 6.0 image build chain; do not use
# ndpiReader -k/-K file output and do not add a filesystem FIFO.
NDPI_PREFIX ?= /opt/xbits/ndpi
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -std=c11 -I$(NDPI_PREFIX)/include
LDFLAGS ?= -L$(NDPI_PREFIX)/lib -Wl,-rpath,$(NDPI_PREFIX)/lib
LDLIBS ?= -lndpi -lm -ldl -lpcap

TARGET := xbits-ndpi-exporter

$(TARGET): xbits_ndpi_exporter.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

.PHONY: clean
clean:
	rm -f $(TARGET)
